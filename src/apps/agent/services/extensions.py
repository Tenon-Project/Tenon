"""个人与全局扩展的归属、权限和事务边界。"""
from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from typing import Literal

from django.db import IntegrityError, transaction

from src.apps.agent import repositories as repo
from src.apps.agent.models import AgentMcpServer, AgentSkill
from src.apps.agent.services.tool_catalog import configuration_tools
from src.apps.core.authz.service import default_authorization_service
from src.apps.user_manager.models import User

ExtensionKind = Literal["skill", "mcp"]
ExtensionRecord = AgentSkill | AgentMcpServer


def management_permission(kind: ExtensionKind) -> str:
    """取得扩展类型对应的全局管理权限。"""
    return "agent.skill.manage" if kind == "skill" else "agent.mcp.manage"


def can_manage_global(user: User, kind: ExtensionKind) -> bool:
    """权限由最终用户当前身份计算。"""
    return default_authorization_service.check_user_permission(user, management_permission(kind))


def scope_owner(user: User, kind: ExtensionKind, scope: str) -> User | None:
    """仅允许本人范围或明确授权的全局范围。"""
    if scope == "global":
        default_authorization_service.require_user_permission(user, management_permission(kind))
        return None
    if scope == "user":
        default_authorization_service.require_user_permission(user, "agent.use")
        return user
    raise ValueError("扩展作用域无效")


def list_extensions(user: User, kind: ExtensionKind, scope: str) -> list[AgentSkill] | list[AgentMcpServer]:
    """管理目录不显示没有对应范围权限的内容。"""
    owner = scope_owner(user, kind, scope)
    return repo.list_skills(owner=owner) if kind == "skill" else repo.list_mcp_servers(owner=owner)


def available_skills(user: User) -> list[AgentSkill]:
    """个人技能始终按本人筛选，全局技能需要对应使用权限。"""
    default_authorization_service.require_user_permission(user, "agent.use")
    shared = default_authorization_service.check_user_permission(user, "agent.skill.use")
    return repo.list_skills(owner=user, include_global=shared, only_enabled=True)


def available_mcp_servers(user: User) -> list[AgentMcpServer]:
    """个人连接只归本人，调用全局连接仍需原调用权限。"""
    default_authorization_service.require_user_permission(user, "agent.use")
    shared = default_authorization_service.check_user_permission(user, "agent.mcp.invoke")
    return repo.list_mcp_servers(owner=user, include_global=shared, only_enabled=True)


def get_extension(user: User, kind: ExtensionKind, record_id: str, *, available: bool = False) -> ExtensionRecord:
    """私人标识只归本人，全局读取取决于使用或管理权限。"""
    if not str(record_id).isascii() or not str(record_id).isdecimal() or len(str(record_id)) > 19 or not 0 < int(record_id) <= 9223372036854775807:
        raise repo.NotFound("扩展不存在或无权访问")
    if available or not can_manage_global(user, kind):
        default_authorization_service.require_user_permission(user, "agent.use")
    permission = "agent.skill.use" if kind == "skill" else "agent.mcp.invoke"
    include_global = default_authorization_service.check_user_permission(user, permission) if available else can_manage_global(user, kind)
    record = repo.get_skill(record_id, owner=user, include_global=include_global) if kind == "skill" else repo.get_mcp_server(record_id, owner=user, include_global=include_global)
    if record is None or available and not record.enabled:
        raise repo.NotFound("扩展不存在或无权访问")
    if not available:
        scope_owner(user, kind, record.scope)
    return record


def _validate_skill_tools(user: User, selected: object) -> tuple[str, ...]:
    """技能的工具范围只能收窄当前用户的授权。"""
    if not isinstance(selected, list) or any(not isinstance(name, str) for name in selected) or len(set(selected)) != len(selected):
        raise ValueError("技能工具列表无效")
    if not selected:
        return ()
    names = {spec.name for spec in configuration_tools(user)}
    if any(name not in names for name in selected):
        raise PermissionError("技能包含无权使用的工具")
    return tuple(selected)


def _apply_mcp_credential(server: AgentMcpServer, data: Mapping[str, object]) -> None:
    """在同一事务内应用 MCP 凭据三态：不传保留、填写替换、显式清除。

    必须在 `transaction.atomic()` 块内调用：凭据写入失败要让整个
    创建/更新回滚，避免留下"连接已建、凭据没写"的半安装态。
    白名单与明文约束在 `mcp_credentials.store_credential` 复核，
    失败抛 `McpCredentialError`（ValueError 子类）。
    """
    from src.apps.agent.services.mcp_credentials import McpCredentialError, clear_credential, store_credential

    if "credential" not in data and not data.get("clear_credential"):
        return
    try:
        if data.get("clear_credential"):
            clear_credential(server)
            return
        credential = data.get("credential")
        if isinstance(credential, Mapping) and str(credential.get("value") or "").strip():
            store_credential(
                server,
                str(credential["value"]),
                header_name=str(credential.get("header_name") or "Authorization"),
                header_prefix=str(credential.get("header_prefix", "Bearer")),
            )
    except McpCredentialError as error:
        raise ValueError(str(error)) from error


def _audit(user: User, record: ExtensionRecord, kind: ExtensionKind) -> None:
    """只记录归属与版本，不记录提示词或连接参数。"""
    from src.apps.core.audit.publisher import default_audit_publisher

    default_audit_publisher.write(action_id="agent.config.change", actor=user, payload={"kind": kind, "scope": record.scope, "version": record.version}, target_type="agent_" + kind, target_id=str(record.pk), content_params={"kind": kind, "scope": record.scope})


def create_extension(user: User, kind: ExtensionKind, payload: Mapping[str, object]) -> ExtensionRecord:
    """创建单一范围扩展，同值重试返回同一对象，异值冲突。"""
    data = dict(payload)
    owner = scope_owner(user, kind, str(data.get("scope", "user")))
    if kind == "mcp":
        from src.apps.agent.services.mcp_stdio import check_target

        check_target(user, data["transport_type"], data.get("metadata") or {})
    selected = _validate_skill_tools(user, data.get("allowed_tools", [])) if kind == "skill" else ()
    raw_key = str(data.get("idempotency_key") or "")
    request_key = hashlib.sha256(f"extension:{kind}:{user.pk}:{raw_key}".encode()).hexdigest() if raw_key else None
    fingerprint = hashlib.sha256(json.dumps({key: value for key, value in data.items() if key != "idempotency_key"}, sort_keys=True, ensure_ascii=False, allow_nan=False).encode()).hexdigest()
    try:
        with transaction.atomic():
            User.objects.select_for_update().get(pk=user.pk)
            query = AgentSkill.objects if kind == "skill" else AgentMcpServer.objects
            old = query.filter(idempotency_key=request_key).first() if request_key else None
            if old is not None:
                if old.creation_hash != fingerprint or old.deleted_at is not None:
                    raise repo.VersionConflict("相同请求标识对应不同扩展配置")
                return old
            if query.filter(owner=owner, deleted_at__isnull=True).count() >= 100:
                raise ValueError("每个作用域最多配置 100 项扩展")
            if kind == "skill":
                record = repo.create_skill(owner=owner, creation_hash=fingerprint, skill_key=str(data["skill_key"]), display_name=str(data["display_name"]), description=str(data.get("description") or ""), prompt_template=str(data.get("prompt_template") or ""), allowed_tools=selected, enabled=bool(data.get("enabled", True)), idempotency_key=request_key)
            else:
                record = repo.create_mcp_server(owner=owner, creation_hash=fingerprint, server_key=str(data["server_key"]), display_name=str(data["display_name"]), transport_type=str(data["transport_type"]), endpoint_url=str(data.get("endpoint_url") or ""), metadata=dict(data.get("metadata") or {}), enabled=bool(data.get("enabled", True)), idempotency_key=request_key)
            if kind == "skill" and "procedure_source" in data:
                record.metadata = {"procedure_source": data["procedure_source"]}
                record.save(update_fields=["metadata"])
            if kind == "mcp":
                _apply_mcp_credential(record, data)
            _audit(user, record, kind)
            return record
    except IntegrityError as error:
        raise repo.VersionConflict("该作用域已存在同名扩展") from error


def update_extension(user: User, kind: ExtensionKind, record_id: str, payload: Mapping[str, object]) -> ExtensionRecord:
    """在记录归属不可变的前提下按版本更新。"""
    data = dict(payload)
    record = get_extension(user, kind, record_id)
    owner = scope_owner(user, kind, record.scope)
    if "scope" in data and data["scope"] != record.scope:
        raise ValueError("扩展作用域不能修改")
    if kind == "skill":
        updates = {key: data[key] for key in ("display_name", "description", "prompt_template", "enabled") if key in data}
        if "allowed_tools" in data:
            updates["allowed_tools"] = _validate_skill_tools(user, data["allowed_tools"])
    else:
        updates = {key: data[key] for key in ("display_name", "transport_type", "endpoint_url", "enabled", "metadata") if key in data}
    if kind == "mcp":
        # stdio 结果态不接受凭据：update 是 PATCH，需合并当前 transport
        # 与本次传入值判定「最终是什么」——只校验本次字段会把
        # http→stdio 的转换漏掉。
        effective_transport = updates.get("transport_type", record.transport_type)
        effective_endpoint = str(updates.get("endpoint_url", record.endpoint_url))
        effective_metadata = updates.get("metadata", record.metadata)
        if updates.get("enabled", record.enabled) or "metadata" in updates:
            from src.apps.agent.services.mcp_stdio import check_target

            check_target(user, effective_transport, effective_metadata)
        if effective_transport == "http" and not effective_endpoint:
            raise ValueError("HTTP 连接必须提供服务地址")
        if effective_transport == "stdio" and not effective_metadata.get("command"):
            raise ValueError("stdio 连接必须提供沙箱启动命令")
        if effective_transport == "stdio" and "credential" in data:
            raise ValueError("stdio 连接在沙箱内执行，不支持访问凭据")
    with transaction.atomic():
        updated = repo.update_skill(record.pk, owner=owner, expected_version=int(data["expected_version"]), **updates) if kind == "skill" else repo.update_mcp_server(record.pk, owner=owner, expected_version=int(data["expected_version"]), **updates)
        if kind == "mcp":
            from src.apps.agent.services.mcp_credentials import has_credential

            from urllib.parse import urlsplit

            prior = urlsplit(record.endpoint_url)
            target = urlsplit(updated.endpoint_url)
            if ((prior.scheme, prior.hostname, prior.port or 443) != (target.scheme, target.hostname, target.port or 443)
                    and not data.get("clear_credential") and not data.get("credential") and has_credential(updated)):
                raise ValueError("服务地址已更换，请重新填写或清除原访问凭据")
            _apply_mcp_credential(updated, data)
            if (updated.transport_type != "http" or not updated.endpoint_url.lower().startswith("https://")) and has_credential(updated):
                raise ValueError("请先清除访问凭据，或使用 HTTPS 连接")
        _audit(user, updated, kind)
        return updated


def delete_extension(user: User, kind: ExtensionKind, record_id: str, version: int) -> dict[str, object]:
    """软删除保留安装资源清理依据，重复删除不能操作新同名对象。"""
    record = get_extension(user, kind, record_id)
    owner = scope_owner(user, kind, record.scope)
    with transaction.atomic():
        if kind == "skill":
            repo.delete_skill(record.pk, owner=owner, expected_version=version)
        else:
            repo.delete_mcp_server(record.pk, owner=owner, expected_version=version)
        record.version = version + 1
        _audit(user, record, kind)
    return {"id": str(record.pk), "deleted": True}
