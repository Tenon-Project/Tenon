"""LLM 供应商管理 API。

供应商是**宿主级**配置：一份供应商 = 协议 + 端点 + 加密凭据 + 模型目录，
被 Agent 对话、行内补全、终端审计等所有 LLM 调用方共用。因此这里只做
管理面（列表 / 新建 / 更新 / 删除 / 连通性测试），实际调用走
`apps.core.llm.gateway`。

两条硬约束：

1. **凭据写入必须在数据库事务之外**。加密服务明确拒绝在原子块内调用，
   所以先存密钥、再开事务写供应商行；写行失败时把刚存的密钥删掉，避免
   留下孤儿凭据。
2. **任何响应都不返回凭据**。只回 `has_secret` 布尔值，前端据此提示
   "已配置 / 未配置"。

与前端契约的字段名差异：前端沿用插件时代的 `endpoint_type`（协议类型）
与 `models`，宿主模型是 `connector_id` 与 `model_catalog`。映射集中在本
模块的 `_PROTOCOL_TO_CONNECTOR` / `_CONNECTOR_TO_PROTOCOL`，不要散到别处。
"""
from __future__ import annotations

from rest_framework.request import Request

from django.db import transaction

from src.apps.agent.api.common import conflict, current_user, forbidden, invalid, not_found
from src.apps.auth.service import check_permission
from src.apps.core.llm.adapters import AdapterError, AdapterRequest, get_adapter
from src.apps.core.llm.models import LLMProvider
from src.apps.core.llm.providers import (
    LLMProviderCredentialService,
    LLMProviderRepository,
    ProviderValidationError,
    provider_secret_available,
    validate_base_url,
    validate_models,
    validate_provider_key,
)
from src.util.response_serializers import api_success


#: 前端协议选项 → 宿主协议连接器 id。
#:
#: 前端只暴露 openai / anthropic 两种（对应 OpenAI 兼容端点与 Anthropic
#: Messages 端点）；宿主另有 openai-responses，暂不在管理页开放。
_PROTOCOL_TO_CONNECTOR: dict[str, str] = {
    "openai": "openai-compatible",
    "openai-compatible": "openai-compatible",
    "openai-responses": "openai-responses",
    "anthropic": "anthropic-compatible",
    "anthropic-compatible": "anthropic-compatible",
}

#: 宿主连接器 id → 前端协议选项（列表回显用）。
_CONNECTOR_TO_PROTOCOL: dict[str, str] = {
    "openai-compatible": "openai",
    "openai-responses": "openai-responses",
    "anthropic-compatible": "anthropic",
}


def _allowed(request: Request, code: str) -> bool:
    """当前请求是否具备指定权限码。"""
    principal = getattr(request, "principal", None)
    if principal is None:
        return False
    return bool(check_permission(principal, code))


def _provider_payload(provider: LLMProvider) -> dict[str, object]:
    """供应商投影。

    永不返回 `secret_key` 或任何密文；只回 `has_secret`。
    """
    catalog = list(provider.model_catalog or ())
    return {
        "id": str(provider.pk),
        "provider_key": provider.provider_key,
        "display_name": provider.display_name,
        "endpoint_type": _CONNECTOR_TO_PROTOCOL.get(
            provider.connector_id, provider.connector_id or "openai",
        ),
        "base_url": provider.base_url,
        "model_name": str(catalog[0].get("name") or "") if catalog else "",
        "models": catalog,
        "has_secret": provider_secret_available(provider),
        "is_default": bool(provider.is_default),
        "enabled": bool(provider.enabled),
        "version": int(provider.version or 1),
        "created_at": provider.created_at.isoformat() if provider.created_at else "",
    }


def _resolve_connector(raw: object) -> str:
    """把请求里的协议标识转成宿主连接器 id。

    只做静态白名单校验，**不检查连接器是否已注册**：连接器由插件在启用时
    注册，如果这里硬依赖注册状态，插件未启用的环境就连供应商配置都存不了，
    而"配置存在但连接器暂时不可用"本身是合法的中间状态（插件装好后即可用）。
    真实调用时由网关给出"连接器缺失"的明确错误。

    Raises
    ------
    ProviderValidationError
        协议标识不受支持时抛出。
    """
    protocol = str(raw or "openai").strip().lower()
    connector_id = _PROTOCOL_TO_CONNECTOR.get(protocol)
    if connector_id is None:
        raise ProviderValidationError(f"不支持的协议类型: {protocol}")
    return connector_id


def _validated_models(raw: object):
    """校验模型目录，把「未声明输入类型」归一为纯文本。

    `validate_models` 把空 `input_types` 视为非法（它要求调用方明确声明
    模态）；但管理页允许用户只填模型名。归一在 agent 层完成，不改
    `apps.core.llm` 的校验语义——那里拒绝空值是合理的，因为它服务的是
    内部调用方，不面向手填表单。
    """
    if isinstance(raw, (list, tuple)):
        normalized = []
        for item in raw:
            if isinstance(item, dict) and not item.get("input_types"):
                normalized.append({**item, "input_types": ["text"]})
            else:
                normalized.append(item)
        raw = normalized
    return validate_models(raw)


def providers(request: Request):
    """列出或新建供应商。

    GET 需要 `manageAgent`；POST 同样，且必须是管理员操作（供应商凭据是
    全局共享资源，普通用户只能在自己的会话里使用已配置的供应商）。
    """
    current_user(request)
    if not _allowed(request, "agent.manage"):
        return forbidden("缺少管理 Agent 供应商的权限")

    if request.method.upper() == "GET":
        records = LLMProviderRepository.list_all()
        return api_success({
            "list": [_provider_payload(item) for item in records],
            "maxPage": 1,
            "currentPage": 1,
        })

    data = request.validated_data
    user = current_user(request)
    try:
        provider_key = validate_provider_key(str(data.get("provider_key") or ""))
        connector_id = _resolve_connector(data.get("endpoint_type"))
        base_url = validate_base_url(str(data.get("base_url") or ""))
        models = _validated_models(data.get("models"))
    except ProviderValidationError as error:
        return invalid(str(error))

    if LLMProviderRepository.get(provider_key) is not None:
        return conflict(f"供应商 {provider_key} 已存在")

    api_key = str(data.get("api_key") or "").strip()
    if not api_key:
        return invalid("请填写 API 密钥")
    if not base_url:
        return invalid("请填写 API 地址")

    # 凭据先落库：加密服务拒绝在 Django 事务内调用（见 sdk_adapter 的
    # Secret Port 约定），所以这里不能包在 atomic 里。
    try:
        LLMProviderCredentialService.store(provider_key, api_key, actor_id=int(user.pk))
    except ProviderValidationError as error:
        return invalid(str(error))

    want_default = bool(data.get("is_default", False))
    if want_default:
        # 默认位是**部分唯一索引**（同一时刻只允许一个默认供应商）。先把
        # 旧的默认位让出来，再插入新的——反序（先插入再清理）会撞唯一约束
        # 直接 500（真机实测：库里已有默认供应商时新建默认必然失败）。
        # 让位与插入同事务：插入失败要把默认位还给原来那个，否则会留下
        # "没有任何默认供应商"的状态。
        try:
            with transaction.atomic():
                previous_default_ids = list(
                    LLMProvider.objects.filter(is_default=True)
                    .exclude(provider_key=provider_key)
                    .values_list("id", flat=True),
                )
                LLMProvider.objects.filter(id__in=previous_default_ids).update(
                    is_default=False,
                )
                created = LLMProviderRepository.create(
                    provider_key=provider_key,
                    display_name=str(data.get("display_name") or provider_key),
                    connector_id=connector_id,
                    base_url=base_url,
                    is_default=True,
                    enabled=bool(data.get("enabled", True)),
                    models=models,
                    secret_key=provider_key,
                    idempotency_key=str(data.get("idempotency_key") or "").strip() or None,
                )
        except Exception:
            # 写行失败就把刚存的凭据撤掉，避免留下没有归属的密钥。
            LLMProviderCredentialService.delete(provider_key)
            raise
        return api_success(_provider_payload(created))

    try:
        created = LLMProviderRepository.create(
            provider_key=provider_key,
            display_name=str(data.get("display_name") or provider_key),
            connector_id=connector_id,
            base_url=base_url,
            is_default=False,
            enabled=bool(data.get("enabled", True)),
            models=models,
            secret_key=provider_key,
            idempotency_key=str(data.get("idempotency_key") or "").strip() or None,
        )
    except Exception:
        LLMProviderCredentialService.delete(provider_key)
        raise

    return api_success(_provider_payload(created))


def provider_detail(request: Request, provider_id: str):
    """读取、更新或删除单个供应商。"""
    current_user(request)
    if not _allowed(request, "agent.manage"):
        return forbidden("缺少管理 Agent 供应商的权限")

    provider = LLMProvider.objects.filter(pk=_as_uuid(provider_id)).first()
    if provider is None:
        return not_found("供应商不存在")

    method = request.method.upper()
    if method == "GET":
        return api_success(_provider_payload(provider))

    data = request.validated_data
    expected_version = _expected_version(data)
    if expected_version is None:
        return invalid("供应商数据版本无效")
    if int(provider.version or 1) != expected_version:
        return conflict("供应商已被其它操作修改，请刷新后重试")

    if method == "DELETE":
        provider_key = provider.provider_key
        LLMProviderRepository.delete(provider)
        # 凭据随供应商一起删除；失败不影响供应商行的删除结果。
        LLMProviderCredentialService.delete(provider_key)
        return api_success({"id": str(provider.pk), "deleted": True})

    if method not in ("PUT", "PATCH"):
        return invalid("请求方法无效")

    fields: dict[str, object] = {}
    try:
        if "display_name" in data:
            fields["display_name"] = str(data["display_name"])
        if "endpoint_type" in data:
            fields["connector_id"] = _resolve_connector(data["endpoint_type"])
        if "base_url" in data:
            fields["base_url"] = validate_base_url(str(data["base_url"] or ""))
        if "models" in data:
            fields["model_catalog"] = [entry.as_dict() for entry in _validated_models(data["models"])]
        if "is_default" in data:
            fields["is_default"] = bool(data["is_default"])
        if "enabled" in data:
            fields["enabled"] = bool(data["enabled"])
    except ProviderValidationError as error:
        return invalid(str(error))

    # 轮换密钥同样在事务外完成；留空表示沿用已保存的密钥。
    api_key = str(data.get("api_key") or "").strip()
    if api_key:
        try:
            LLMProviderCredentialService.store(
                provider.provider_key, api_key, actor_id=int(current_user(request).pk),
            )
        except ProviderValidationError as error:
            return invalid(str(error))
        fields["secret_key"] = provider.provider_key

    # 默认位是部分唯一索引：把它让给本供应商之前必须先清掉原来占位的那个，
    # 否则 UPDATE 直接撞唯一约束（与新建路径同一个坑）。两步同事务：
    # 更新失败要把默认位还原，不能留下"没有默认供应商"的中间态。
    if fields.get("is_default"):
        try:
            with transaction.atomic():
                previous_default_ids = list(
                    LLMProvider.objects.filter(is_default=True)
                    .exclude(pk=provider.pk)
                    .values_list("id", flat=True),
                )
                LLMProvider.objects.filter(id__in=previous_default_ids).update(
                    is_default=False,
                )
                updated = LLMProviderRepository.update(provider, fields=fields)
        except Exception:
            if api_key:
                # 更新失败时刚轮换的密钥也要撤掉，避免留下无法解释的凭据。
                LLMProviderCredentialService.delete(provider.provider_key)
            raise
        return api_success(_provider_payload(updated))

    updated = LLMProviderRepository.update(provider, fields=fields)
    return api_success(_provider_payload(updated))


def _probe_models(connector_id: str, base_url: str, api_key: str) -> tuple[bool, str, list[dict[str, str]]]:
    """对给定端点做一次真实探测：拉取上游 ``/models`` 清单。

    探测即是连通性测试：请求可达且凭据有效时返回模型清单，任何失败
    （网络不可达、鉴权失败、格式异常）都转成结构化结果，不抛异常。

    Returns
    -------
    tuple[bool, str, list[dict[str, str]]]
        ``(ok, message, models)``；``models`` 为上游返回的清单。
    """
    try:
        adapter = get_adapter(connector_id)
    except AdapterError as exc:
        return False, str(exc), []
    try:
        result = adapter.list_models(AdapterRequest(
            connector_id=connector_id,
            base_url=base_url,
            api_key=api_key,
            model_name="",
            options={},
        ))
    except AdapterError as exc:
        return False, str(exc), []
    if not isinstance(result, dict):
        return False, "适配器返回的模型列表格式无效", []
    ok = bool(result.get("ok"))
    message = str(result.get("message") or ("探测成功" if ok else "探测失败"))
    models = result.get("models") if isinstance(result.get("models"), list) else []
    return ok, message, models


def provider_test(request: Request, provider_id: str):
    """测试供应商连通性。

    对已保存供应商做一次真实上游探测（拉取 ``/models``）：验证凭据可解密
    且端点可达、鉴权有效。超时由适配器内置（8 秒），且只由管理页的测试
    按钮显式触发，不会出现在正常请求路径上。
    """
    current_user(request)
    if not _allowed(request, "agent.manage"):
        return forbidden("缺少管理 Agent 供应商的权限")

    provider = LLMProvider.objects.filter(pk=_as_uuid(provider_id)).first()
    if provider is None:
        return not_found("供应商不存在")

    if not provider_secret_available(provider):
        return invalid("该供应商尚未配置可用凭据")
    if not provider.base_url:
        return invalid("该供应商缺少 API 地址")

    plaintext = LLMProviderCredentialService.resolve(provider.provider_key)
    if not plaintext:
        return invalid("该供应商的 API 密钥无法解密，请重新保存密钥")

    ok, message, _models = _probe_models(provider.connector_id, provider.base_url, plaintext)
    if not ok:
        return invalid(f"连接测试失败：{message}")
    return api_success({"id": str(provider.pk), "ok": True, "message": message})


def provider_test_config(request: Request):
    """用表单当前值做真实探测并带回上游模型清单。

    编辑弹窗的两个动作共用本端点：「测试连接」看 ``ok``；「获取模型列表」
    取 ``models`` 合并进目录。``api_key`` 留空时回退到 ``provider_key`` 对应
    的已保存凭据（编辑已保存供应商时不必重复输入密钥）。
    """
    current_user(request)
    if not _allowed(request, "agent.manage"):
        return forbidden("缺少管理 Agent 供应商的权限")

    data = request.validated_data
    try:
        base_url = validate_base_url(str(data.get("base_url") or ""))
    except ProviderValidationError as error:
        return invalid(str(error))
    if not base_url:
        return invalid("请先填写 API 地址")
    try:
        connector_id = _resolve_connector(data.get("endpoint_type") or "openai")
    except ProviderValidationError as error:
        return invalid(str(error))

    api_key = str(data.get("api_key") or "").strip()
    if not api_key:
        provider_key = str(data.get("provider_key") or "").strip()
        if not provider_key:
            return invalid("请先填写 API 密钥（新建供应商时无法回退到已保存凭据）")
        api_key = LLMProviderCredentialService.resolve(provider_key) or ""

    ok, message, models = _probe_models(connector_id, base_url, api_key)
    if not ok:
        return invalid(f"连接测试失败：{message}")
    return api_success({"ok": True, "message": message, "models": models})


def _as_uuid(value: str):
    """把路径参数转成 UUID；非法输入返回一个不存在的 UUID 以便统一走 404。"""
    import uuid as _uuid

    try:
        return _uuid.UUID(str(value))
    except (TypeError, ValueError, AttributeError):
        return _uuid.UUID(int=0)


def _expected_version(data: dict) -> int | None:
    """解析并校验乐观锁版本号。"""
    try:
        version = int(data.get("expected_version"))
    except (TypeError, ValueError):
        return None
    return version if version >= 1 else None


__all__ = ["provider_detail", "provider_test", "provider_test_config", "providers"]