"""技能、MCP 连接的作用域数据访问及操作模块登记。"""
from __future__ import annotations

from django.db import transaction
from django.db.models import F
from django.db.models import Q
from django.utils import timezone
from src.apps.user_manager.models import User

from src.apps.agent.models import (
    AgentMcpServer,
    AgentOperationModule,
    AgentSkill,
)
from src.apps.agent.repositories.conversation import NotFound, VersionConflict


def list_skills(*, owner: User | None = None, include_global: bool = False, only_enabled: bool = False) -> list[AgentSkill]:
    """列出技能定义。

    Parameters
    ----------
    only_enabled:
        仅返回已启用的技能；对话侧选择器传 True。

    Returns
    -------
    list[AgentSkill]
        按主键升序。
    """
    ownership = Q(owner=owner, scope="user" if owner else "global")
    if include_global:
        ownership |= Q(owner__isnull=True, scope="global")
    query = AgentSkill.objects.filter(ownership, deleted_at__isnull=True)
    if only_enabled:
        query = query.filter(enabled=True)
    return list(query.order_by("id"))


def get_skill(skill_id, *, owner: User | None = None, include_global: bool = False) -> AgentSkill | None:
    """按主键取技能；不存在返回 None。"""
    ownership = Q(owner=owner, scope="user" if owner else "global")
    if include_global:
        ownership |= Q(owner__isnull=True, scope="global")
    return AgentSkill.objects.filter(ownership, pk=skill_id, deleted_at__isnull=True).first()


def create_skill(
    *,
    owner: User | None = None,
    creation_hash: str = "",
    skill_key: str,
    display_name: str,
    description: str = "",
    prompt_template: str = "",
    allowed_tools: tuple[str, ...] = (),
    enabled: bool = True,
    idempotency_key: str | None = None,
) -> AgentSkill:
    """创建技能。

    Parameters
    ----------
    skill_key:
        机器标识，全局唯一。
    display_name:
        展示名称。
    description:
        说明文字。
    prompt_template:
        提示词模板。
    allowed_tools:
        该技能允许使用的工具名。
    enabled:
        是否启用。
    idempotency_key:
        幂等键；重复提交返回已有行。

    Returns
    -------
    AgentSkill
        新建或已存在的技能。

    Raises
    ------
    VersionConflict
        `skill_key` 已被占用（唯一约束）。
    """
    if idempotency_key:
        existing = AgentSkill.objects.filter(idempotency_key=idempotency_key).first()
        if existing is not None:
            if existing.owner_id != (owner.pk if owner else None) or existing.creation_hash != creation_hash:
                raise VersionConflict("相同请求标识对应不同技能配置")
            return existing
    if AgentSkill.objects.filter(skill_key=skill_key, owner=owner, deleted_at__isnull=True).exists():
        raise VersionConflict(f"技能标识已存在: {skill_key}")
    return AgentSkill.objects.create(
        owner=owner,
        scope="user" if owner else "global",
        creation_hash=creation_hash,
        skill_key=str(skill_key),
        display_name=str(display_name)[:200],
        description=str(description or ""),
        prompt_template=str(prompt_template or ""),
        allowed_tools=list(allowed_tools),
        enabled=bool(enabled),
        idempotency_key=idempotency_key,
    )


def update_skill(
    skill_id,
    *,
    owner: User | None = None,
    expected_version: int,
    display_name: str | None = None,
    description: str | None = None,
    prompt_template: str | None = None,
    allowed_tools: tuple[str, ...] | None = None,
    enabled: bool | None = None,
) -> AgentSkill:
    """按版本更新技能。

    系统内置技能（`is_system=True`）禁止改删：它们是运行时依赖的提示词，
    被改掉会让 Agent 行为悄悄变化且无法追溯。

    Raises
    ------
    NotFound
        技能不存在。
    VersionConflict
        版本不匹配，或技能是系统内置。
    """
    with transaction.atomic():
        skill = AgentSkill.objects.select_for_update().filter(pk=skill_id, owner=owner, deleted_at__isnull=True).first()
        if skill is None:
            raise NotFound(f"技能不存在: {skill_id}")
        if skill.is_system:
            raise VersionConflict("系统内置技能不可修改")
        if int(skill.version or 1) != int(expected_version):
            raise VersionConflict("技能已被修改，请刷新后重试")
        if display_name is not None:
            skill.display_name = str(display_name)[:200]
        if description is not None:
            skill.description = str(description)
        if prompt_template is not None:
            skill.prompt_template = str(prompt_template)
        if allowed_tools is not None:
            skill.allowed_tools = list(allowed_tools)
        if enabled is not None:
            skill.enabled = bool(enabled)
        skill.version = F("version") + 1
        skill.save()
        skill.refresh_from_db()
    return skill


def delete_skill(skill_id, *, expected_version: int, owner: User | None = None) -> None:
    """删除技能。

    Raises
    ------
    NotFound
        技能不存在。
    VersionConflict
        版本不匹配，或技能是系统内置。
    """
    with transaction.atomic():
        skill = AgentSkill.objects.select_for_update().filter(pk=skill_id, owner=owner, deleted_at__isnull=True).first()
        if skill is None:
            raise NotFound(f"技能不存在: {skill_id}")
        if skill.is_system:
            raise VersionConflict("系统内置技能不可删除")
        if int(skill.version or 1) != int(expected_version):
            raise VersionConflict("技能已被修改，请刷新后重试")
        skill.deleted_at = timezone.now()
        skill.enabled = False
        skill.version += 1
        skill.save(update_fields=["deleted_at", "enabled", "version", "updated_at"])


def list_mcp_servers(*, owner: User | None = None, include_global: bool = False, only_enabled: bool = False) -> list[AgentMcpServer]:
    """列出 MCP 连接配置。"""
    ownership = Q(owner=owner, scope="user" if owner else "global")
    if include_global:
        ownership |= Q(owner__isnull=True, scope="global")
    query = AgentMcpServer.objects.filter(ownership, deleted_at__isnull=True)
    if only_enabled:
        query = query.filter(enabled=True)
    return list(query.order_by("id"))


def get_mcp_server(server_id, *, owner: User | None = None, include_global: bool = False) -> AgentMcpServer | None:
    """按主键取 MCP 连接；不存在返回 None。"""
    ownership = Q(owner=owner, scope="user" if owner else "global")
    if include_global:
        ownership |= Q(owner__isnull=True, scope="global")
    return AgentMcpServer.objects.filter(ownership, pk=server_id, deleted_at__isnull=True).first()


def _sync_mcp_bridge_after_commit() -> None:
    """事务提交后同步 MCP 工具桥接（不在事务内做外部副作用）。"""
    from django.db import transaction as _transaction

    def _sync() -> None:
        """同步 MCP 工具桥接；失败只告警，不影响声明写入结果。"""
        try:
            from src.apps.agent.tools.mcp_bridge import sync_mcp_tools

            sync_mcp_tools()
        except Exception as error:  # noqa: BLE001 - 桥接失败不影响声明写入
            from src.util.logger import Log

            Log.error(f"[Agent] MCP 工具桥接同步失败: {error}")

    _transaction.on_commit(_sync)


def create_mcp_server(
    *,
    owner: User | None = None,
    creation_hash: str = "",
    server_key: str,
    display_name: str,
    transport_type: str,
    endpoint_url: str,
    enabled: bool = True,
    metadata: dict | None = None,
    idempotency_key: str | None = None,
) -> AgentMcpServer:
    """创建 MCP 连接。

    Raises
    ------
    VersionConflict
        `server_key` 已被占用。
    """
    if idempotency_key:
        existing = AgentMcpServer.objects.filter(idempotency_key=idempotency_key).first()
        if existing is not None:
            if existing.owner_id != (owner.pk if owner else None) or existing.creation_hash != creation_hash:
                raise VersionConflict("相同请求标识对应不同 MCP 配置")
            return existing
    if AgentMcpServer.objects.filter(server_key=server_key, owner=owner, deleted_at__isnull=True).exists():
        raise VersionConflict(f"MCP 连接标识已存在: {server_key}")
    created = AgentMcpServer.objects.create(
        owner=owner,
        scope="user" if owner else "global",
        creation_hash=creation_hash,
        server_key=str(server_key),
        display_name=str(display_name)[:200],
        transport_type=str(transport_type),
        endpoint_url=str(endpoint_url)[:500],
        enabled=bool(enabled),
        metadata=dict(metadata or {}),
        idempotency_key=idempotency_key,
    )
    _sync_mcp_bridge_after_commit()
    return created


def update_mcp_server(
    server_id,
    *,
    owner: User | None = None,
    expected_version: int,
    display_name: str | None = None,
    transport_type: str | None = None,
    endpoint_url: str | None = None,
    enabled: bool | None = None,
    metadata: dict | None = None,
) -> AgentMcpServer:
    """按版本更新 MCP 连接。"""
    with transaction.atomic():
        server = AgentMcpServer.objects.select_for_update().filter(pk=server_id, owner=owner, deleted_at__isnull=True).first()
        if server is None:
            raise NotFound(f"MCP 连接不存在: {server_id}")
        if int(server.version or 1) != int(expected_version):
            raise VersionConflict("MCP 连接已被修改，请刷新后重试")
        if display_name is not None:
            server.display_name = str(display_name)[:200]
        if transport_type is not None:
            server.transport_type = str(transport_type)
        if endpoint_url is not None:
            server.endpoint_url = str(endpoint_url)[:500]
        if enabled is not None:
            server.enabled = bool(enabled)
        if metadata is not None:
            server.metadata = dict(metadata)
        server.version = F("version") + 1
        server.save()
        server.refresh_from_db()
    _sync_mcp_bridge_after_commit()
    return server


def delete_mcp_server(server_id, *, expected_version: int, owner: User | None = None) -> None:
    """删除 MCP 连接。"""
    with transaction.atomic():
        server = AgentMcpServer.objects.select_for_update().filter(pk=server_id, owner=owner, deleted_at__isnull=True).first()
        if server is None:
            raise NotFound(f"MCP 连接不存在: {server_id}")
        if int(server.version or 1) != int(expected_version):
            raise VersionConflict("MCP 连接已被修改，请刷新后重试")
        server.deleted_at = timezone.now()
        server.enabled = False
        server.version += 1
        server.save(update_fields=["deleted_at", "enabled", "version", "updated_at"])
    _sync_mcp_bridge_after_commit()


def list_operation_modules(*, only_enabled: bool = True) -> list[AgentOperationModule]:
    """列出已注册的工具能力清单。"""
    query = AgentOperationModule.objects.all()
    if only_enabled:
        query = query.filter(enabled=True)
    return list(query.order_by("id"))


def get_operation_module(module_id: str) -> AgentOperationModule | None:
    """按模块标识读取一条操作模块记录。

    Parameters
    ----------
    module_id:
        模块标识。

    Returns
    -------
    AgentOperationModule | None
        找到的记录；不存在时 None。
    """
    return AgentOperationModule.objects.filter(module_id=str(module_id)).first()


def register_operation_module(
    *,
    module_id: str,
    source_plugin_id: str,
    display_name: str,
    description: str = "",
    operations: tuple[dict, ...] = (),
    metadata: dict | None = None,
) -> AgentOperationModule:
    """登记或覆盖一个操作模块。

    用 `update_or_create` 而不是 create：模块重载（插件重启、部署更新）
    会重复注册同一 `module_id`，此时应更新清单而不是报冲突。

    Parameters
    ----------
    module_id:
        模块标识，全局唯一。
    source_plugin_id:
        提供方标识；宿主内置模块用 `host`。
    display_name:
        展示名称。
    description:
        说明文字。
    operations:
        动作清单，每项含 `operation_id` / `name` 等字段。
    metadata:
        附加信息。

    Returns
    -------
    AgentOperationModule
        登记后的记录。
    """
    normalized = tuple(dict(item) for item in operations)
    record, _created = AgentOperationModule.objects.update_or_create(
        module_id=str(module_id),
        defaults={
            "source_plugin_id": str(source_plugin_id or "host")[:100],
            "display_name": str(display_name)[:200],
            "description": str(description or ""),
            "operations": list(normalized),
            "enabled": True,
            "metadata": dict(metadata or {}),
        },
    )
    record.version = F("version") + 1
    record.save(update_fields=["version", "updated_at"])
    record.refresh_from_db()
    return record


def unregister_operation_module(module_id: str, *, source_plugin_id: str = "") -> bool:
    """注销操作模块。

    带 `source_plugin_id` 时只允许注销自己登记的模块，防止一个提供方
    把别人的能力清单删掉。

    Returns
    -------
    bool
        是否真的删除了记录。
    """
    query = AgentOperationModule.objects.filter(module_id=str(module_id))
    if source_plugin_id:
        query = query.filter(source_plugin_id=str(source_plugin_id))
    deleted, _detail = query.delete()
    return bool(deleted)


def unregister_operation_modules_by_owner(source_plugin_id: str) -> int:
    """注销某个提供方登记的全部操作模块。

    插件卸载时使用：模块归属只由注册身份决定，按提供方整体清理比逐个比对
    manifest 更准确（插件可能在不同版本里改动过 module_id）。

    Parameters
    ----------
    source_plugin_id:
        提供方标识。

    Returns
    -------
    int
        删除的记录数。
    """
    owner = str(source_plugin_id or "").strip()
    if not owner:
        return 0
    deleted, _detail = AgentOperationModule.objects.filter(source_plugin_id=owner).delete()
    return int(deleted)


__all__ = [
    "create_mcp_server",
    "create_skill",
    "delete_mcp_server",
    "delete_skill",
    "get_mcp_server",
    "get_operation_module",
    "get_skill",
    "list_mcp_servers",
    "list_operation_modules",
    "list_skills",
    "register_operation_module",
    "unregister_operation_module",
    "unregister_operation_modules_by_owner",
    "update_mcp_server",
    "update_skill",
]
