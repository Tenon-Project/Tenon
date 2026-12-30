"""插件网关管理面与票据接口的封闭类型化解析器（默认拒绝未知字段）。"""
from __future__ import annotations

from collections.abc import Mapping
import re

from src.apps.plugin.services.gateway.policies import (
    AdminRouteRevokeDTO,
    PolicyCreateDTO,
    PolicyFilterDTO,
    PolicyPatchDTO,
    RouteFilterDTO,
)
from src.plugin_sdk.errors import PluginValidationError


_PLUGIN_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,100}$")
_SERVICE_RE = re.compile(r"^[a-z][a-z0-9_-]{0,62}$")
_IDEMPOTENCY_RE = re.compile(r"^[A-Za-z0-9_.:/-]{1,128}$")
_INTENT_ID_RE = re.compile(r"^[A-Za-z0-9_-]{8,128}$")

_POLICY_FILTER_KEYS = frozenset({"plugin", "service", "enabled", "page", "page_size"})
_POLICY_CREATE_KEYS = frozenset({
    "owner_plugin_id",
    "service",
    "entry_rules",
    "target_rules",
    "allow_public",
    "outage_mode",
    "grace_seconds",
    "enabled",
    "idempotency_key",
})
_POLICY_PATCH_KEYS = frozenset({
    "expected_version",
    "entry_rules",
    "target_rules",
    "allow_public",
    "outage_mode",
    "grace_seconds",
    "enabled",
    "idempotency_key",
})
_ROUTE_FILTER_KEYS = frozenset({
    "plugin",
    "node",
    "state",
    "host",
    "search",
    "page",
    "page_size",
    "ordering",
})
_REVOKE_KEYS = frozenset({"expected_version", "reason", "idempotency_key"})
_TICKET_KEYS = frozenset({"intent_id"})


def _reject_unknown_keys(raw: Mapping[str, object], allowed: frozenset[str], context_name: str) -> None:
    """拒绝任何未声明的查询参数或请求体字段。"""
    unknown = set(raw.keys()) - allowed
    if unknown:
        raise PluginValidationError(
            f"{context_name} 包含未知字段: {', '.join(sorted(str(k) for k in unknown))}"
        )


def _parse_page_bounds(raw: Mapping[str, object]) -> tuple[int, int]:
    """解析并校验分页参数（page >= 1，page_size 在 1..100 之间）。"""
    raw_page = raw.get("page", "1")
    raw_size = raw.get("page_size", "20")
    try:
        page = int(str(raw_page))
        page_size = int(str(raw_size))
    except ValueError as exc:
        raise PluginValidationError("分页参数必须是整数") from exc
    if page < 1:
        raise PluginValidationError("page 必须 >= 1")
    if not 1 <= page_size <= 100:
        raise PluginValidationError("page_size 必须在 1..100 之间")
    return page, page_size


def parse_policy_filter(query_params: Mapping[str, object]) -> PolicyFilterDTO:
    """解析策略列表查询参数。"""
    _reject_unknown_keys(query_params, _POLICY_FILTER_KEYS, "策略筛选参数")
    page, page_size = _parse_page_bounds(query_params)
    plugin = str(query_params.get("plugin") or "").strip()
    if plugin and not _PLUGIN_ID_RE.fullmatch(plugin):
        raise PluginValidationError("plugin 筛选参数格式非法")
    service = str(query_params.get("service") or "").strip()
    if service and not _SERVICE_RE.fullmatch(service):
        raise PluginValidationError("service 筛选参数格式非法")

    enabled: bool | None = None
    if "enabled" in query_params and str(query_params.get("enabled") or "").strip() != "":
        raw_enabled = str(query_params.get("enabled")).strip().lower()
        if raw_enabled in {"true", "1"}:
            enabled = True
        elif raw_enabled in {"false", "0"}:
            enabled = False
        else:
            raise PluginValidationError("enabled 筛选参数仅接受 true 或 false")
    return PolicyFilterDTO(
        plugin=plugin,
        service=service,
        enabled=enabled,
        page=page,
        page_size=page_size,
    )


def parse_policy_create(body: object) -> PolicyCreateDTO:
    """解析策略创建请求体。"""
    if not isinstance(body, Mapping):
        raise PluginValidationError("请求体必须是 JSON 对象")
    _reject_unknown_keys(body, _POLICY_CREATE_KEYS, "创建策略请求体")

    owner_plugin_id = body.get("owner_plugin_id")
    if type(owner_plugin_id) is not str or not _PLUGIN_ID_RE.fullmatch(owner_plugin_id.strip()):
        raise PluginValidationError("owner_plugin_id 必填且格式需合法")
    service = body.get("service")
    if type(service) is not str or not _SERVICE_RE.fullmatch(service.strip()):
        raise PluginValidationError("service 必填且格式需合法")

    entry_rules = body.get("entry_rules")
    target_rules = body.get("target_rules")
    if not isinstance(entry_rules, list):
        raise PluginValidationError("entry_rules 必须是数组")
    if not isinstance(target_rules, list):
        raise PluginValidationError("target_rules 必须是数组")

    allow_public = body.get("allow_public", False)
    if type(allow_public) is not bool:
        raise PluginValidationError("allow_public 必须是布尔值")

    outage_mode = body.get("outage_mode", "deny")
    if type(outage_mode) is not str or outage_mode not in {"deny", "grace", "until_expiry"}:
        raise PluginValidationError("outage_mode 必须是 deny、grace 或 until_expiry")

    grace_seconds = body.get("grace_seconds")
    if grace_seconds is not None and (type(grace_seconds) is not int or isinstance(grace_seconds, bool)):
        raise PluginValidationError("grace_seconds 必须是整数或 null")

    enabled = body.get("enabled", True)
    if type(enabled) is not bool:
        raise PluginValidationError("enabled 必须是布尔值")

    key = body.get("idempotency_key")
    if type(key) is not str or not _IDEMPOTENCY_RE.fullmatch(key.strip()):
        raise PluginValidationError("idempotency_key 必填且长度不超过 128")

    return PolicyCreateDTO(
        owner_plugin_id=owner_plugin_id.strip(),
        service=service.strip(),
        entry_rules=tuple(dict(item) if isinstance(item, Mapping) else {"_invalid": item} for item in entry_rules),
        target_rules=tuple(dict(item) if isinstance(item, Mapping) else {"_invalid": item} for item in target_rules),
        allow_public=allow_public,
        outage_mode=outage_mode,
        grace_seconds=grace_seconds,
        enabled=enabled,
        idempotency_key=key.strip(),
    )


def parse_policy_patch(body: object) -> PolicyPatchDTO:
    """解析策略编辑请求体。"""
    if not isinstance(body, Mapping):
        raise PluginValidationError("请求体必须是 JSON 对象")
    _reject_unknown_keys(body, _POLICY_PATCH_KEYS, "更新策略请求体")

    expected_version = body.get("expected_version")
    if type(expected_version) is not int or isinstance(expected_version, bool) or expected_version < 1:
        raise PluginValidationError("expected_version 必须是正整数")

    key = body.get("idempotency_key")
    if type(key) is not str or not _IDEMPOTENCY_RE.fullmatch(key.strip()):
        raise PluginValidationError("idempotency_key 必填且长度不超过 128")

    entry_rules = None
    if "entry_rules" in body:
        raw_er = body["entry_rules"]
        if not isinstance(raw_er, list):
            raise PluginValidationError("entry_rules 必须是数组")
        entry_rules = tuple(dict(item) if isinstance(item, Mapping) else {"_invalid": item} for item in raw_er)

    target_rules = None
    if "target_rules" in body:
        raw_tr = body["target_rules"]
        if not isinstance(raw_tr, list):
            raise PluginValidationError("target_rules 必须是数组")
        target_rules = tuple(dict(item) if isinstance(item, Mapping) else {"_invalid": item} for item in raw_tr)

    allow_public = None
    if "allow_public" in body:
        if type(body["allow_public"]) is not bool:
            raise PluginValidationError("allow_public 必须是布尔值")
        allow_public = body["allow_public"]

    outage_mode = None
    if "outage_mode" in body:
        raw_om = body["outage_mode"]
        if type(raw_om) is not str or raw_om not in {"deny", "grace", "until_expiry"}:
            raise PluginValidationError("outage_mode 必须是 deny、grace 或 until_expiry")
        outage_mode = raw_om

    grace_provided = "grace_seconds" in body
    grace_seconds = None
    if grace_provided:
        raw_gs = body["grace_seconds"]
        if raw_gs is not None and (type(raw_gs) is not int or isinstance(raw_gs, bool)):
            raise PluginValidationError("grace_seconds 必须是整数或 null")
        grace_seconds = raw_gs

    enabled = None
    if "enabled" in body:
        if type(body["enabled"]) is not bool:
            raise PluginValidationError("enabled 必须是布尔值")
        enabled = body["enabled"]

    return PolicyPatchDTO(
        expected_version=expected_version,
        idempotency_key=key.strip(),
        entry_rules=entry_rules,
        target_rules=target_rules,
        allow_public=allow_public,
        outage_mode=outage_mode,
        grace_seconds=grace_seconds,
        grace_seconds_provided=grace_provided,
        enabled=enabled,
    )


def parse_route_filter(query_params: Mapping[str, object]) -> RouteFilterDTO:
    """解析路由列表筛选与排序参数。"""
    _reject_unknown_keys(query_params, _ROUTE_FILTER_KEYS, "路由筛选参数")
    page, page_size = _parse_page_bounds(query_params)
    plugin = str(query_params.get("plugin") or "").strip()
    if plugin and not _PLUGIN_ID_RE.fullmatch(plugin):
        raise PluginValidationError("plugin 筛选参数格式非法")
    node = str(query_params.get("node") or "").strip()
    state = str(query_params.get("state") or "").strip()
    if state and state not in {"pending", "active", "failed", "revoked", "expired"}:
        raise PluginValidationError("state 筛选参数非法")
    host = str(query_params.get("host") or "").strip()
    if len(host) > 253:
        raise PluginValidationError("host 筛选参数超长")
    search = str(query_params.get("search") or "").strip()
    if len(search) > 120:
        raise PluginValidationError("search 参数超长")
    ordering = str(query_params.get("ordering") or "-updated_at").strip() or "-updated_at"
    if ordering not in {"updated_at", "-updated_at", "expires_at", "-expires_at", "service", "-service"}:
        raise PluginValidationError(f"ordering 不在允许白名单内: {ordering}")
    return RouteFilterDTO(
        plugin=plugin,
        node=node,
        state=state,
        host=host,
        search=search,
        ordering=ordering,
        page=page,
        page_size=page_size,
    )


def parse_revoke_request(body: object) -> AdminRouteRevokeDTO:
    """解析管理员强制撤销路由请求体。"""
    if not isinstance(body, Mapping):
        raise PluginValidationError("请求体必须是 JSON 对象")
    _reject_unknown_keys(body, _REVOKE_KEYS, "撤销路由请求体")
    expected_version = body.get("expected_version")
    if type(expected_version) is not int or isinstance(expected_version, bool) or expected_version < 1:
        raise PluginValidationError("expected_version 必须是正整数")
    reason = body.get("reason", "admin_revoked")
    if type(reason) is not str or not reason.strip() or len(reason.strip()) > 200:
        raise PluginValidationError("reason 必须是 1..200 字符的非空字符串")
    key = body.get("idempotency_key")
    if type(key) is not str or not _IDEMPOTENCY_RE.fullmatch(key.strip()):
        raise PluginValidationError("idempotency_key 必填且长度不超过 128")
    return AdminRouteRevokeDTO(
        expected_version=expected_version,
        reason=reason.strip(),
        idempotency_key=key.strip(),
    )


def parse_ticket_request(body: object) -> str:
    """解析终端用户票据申请请求体（仅接受 ``intent_id``）。"""
    if not isinstance(body, Mapping):
        raise PluginValidationError("请求体必须是 JSON 对象")
    _reject_unknown_keys(body, _TICKET_KEYS, "申请票据请求体")
    intent_id = body.get("intent_id")
    if type(intent_id) is not str or not _INTENT_ID_RE.fullmatch(intent_id.strip()):
        raise PluginValidationError("intent_id 格式非法")
    return intent_id.strip()
