"""插件网关管理员策略与路由管控服务：封闭规则校验、Guard 门控、乐观并发与可见性查询。"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone as utc_timezone
import ipaddress
import json
import re
import time
import uuid

from django.db import transaction
from django.db.models import Q
from django.utils import timezone

from src.apps.core.guard.contracts import (
    ActorKind,
    CodeBlock,
    ExecuteResult,
    GuardActor,
    GuardDenied,
    GuardIntent,
    GuardKindSpec,
    Headline,
    InvalidationVerdict,
    Outcome,
    PreviewBundle,
    Risk,
)
from src.apps.plugin.core.gateway_manifest import ServiceSpec, parse_services
from src.apps.plugin.models import (
    GatewayEntryClaim,
    GatewayGrantEpoch,
    GatewayPolicy,
    GatewayRevision,
    GatewayRoute,
    Plugin,
)
from src.apps.plugin.services.gateway.changes import (
    append_gateway_change,
    effective_route_state,
    schedule_change_publish_on_commit,
    serialize_grant_epoch_for_sync,
    serialize_policy_for_sync,
    serialize_route_for_sync,
)
from src.apps.plugin.services.gateway.endpoints import (
    _HOST_RESERVED_PORTS,
    _METADATA_DENY_NETWORKS,
)
from src.apps.plugin.services.gateway.lifecycle import reconcile_plugin_gateway_services
from src.apps.plugin.services.gateway.repository import (
    GatewayReplicaWatermark,
    list_ready_gateway_watermarks,
    normalize_host_ascii,
    normalize_path_prefix,
    normalize_zone_ascii,
    panel_public_address,
    run_idempotent_mutation,
    write_gateway_audit,
)
from src.apps.plugin.services.gateway.routes import (
    build_route_display_url,
    compute_route_replica_progress,
)
from src.plugin_sdk.errors import (
    PluginConflictError,
    PluginNotFoundError,
    PluginPermissionError,
    PluginValidationError,
)


ADMIN_MUTATION_OWNER = "__admin__"
GATEWAY_POLICY_WRITE_KIND_ID = "plugin.gateway.policy_write"
GATEWAY_ROUTE_REVOKE_KIND_ID = "plugin.gateway.route_revoke"

_BINDING_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_SERVICE_RE = re.compile(r"^[a-z][a-z0-9_-]{0,62}$")
_TLS_BINDING_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
_HOST_WILDCARD_RE = re.compile(r"^\*\.[a-z0-9](?:[a-z0-9.-]{0,248}[a-z0-9])?$")

_ENTRY_RULE_KEYS = frozenset({
    "kind",
    "binding",
    "host",
    "zone",
    "label",
    "prefix",
    "trusted_same_origin",
    "tls_binding",
    "min_ttl_seconds",
    "max_ttl_seconds",
})
_TARGET_RULE_KEYS = frozenset({
    "binding",
    "transport",
    "proof_kind",
    "node_scope",
    "allowed_cidrs",
    "ports",
    "scheme",
    "allowed_hosts",
    "static_host",
    "static_port",
    "static_node_uuid",
})
_ROUTE_ORDERING_MAP: dict[str, tuple[str, ...]] = {
    "updated_at": ("updated_at", "id"),
    "-updated_at": ("-updated_at", "id"),
    "expires_at": ("expires_at", "id"),
    "-expires_at": ("-expires_at", "id"),
    "service": ("policy__service", "id"),
    "-service": ("-policy__service", "id"),
}


class GatewayGuardChallengeError(Exception):
    """管理员写操作需要 Guard 二次确认或团队审批后凭 X-Guard-Receipt 提交。"""

    def __init__(
        self,
        message: str,
        *,
        outcome: str,
        challenge_id: str | None = None,
        guard_id: str | None = None,
    ) -> None:
        """保存 Guard 预检结果以便 API 视图返回结构化挑战信息。"""
        super().__init__(message)
        self.outcome = outcome
        self.challenge_id = challenge_id
        self.guard_id = guard_id


def _policy_guard_mutation(payload: Mapping[str, object]):
    """把 Guard 审批对象与实际业务参数绑定，避免确认 A 后改写 B。"""
    from src.apps.plugin.api.gateway_serializers import parse_policy_create, parse_policy_patch

    mutation = payload.get("mutation")
    try:
        if not isinstance(mutation, Mapping):
            raise GuardDenied("缺少已批准的策略变更内容")
        operation = payload.get("operation")
        if operation == "create" and payload.get("policy_id") is None:
            dto = parse_policy_create(mutation)
            expected = (dto.owner_plugin_id, dto.service, dto.allow_public)
        elif operation == "patch" and isinstance(payload.get("policy_id"), str):
            dto = parse_policy_patch(mutation)
            existing = get_visible_policy(str(payload["policy_id"]))
            expected = (existing["owner_plugin_id"], existing["service"],
                        existing["allow_public"] if dto.allow_public is None else dto.allow_public)
        else:
            raise GuardDenied("策略操作与目标标识不一致")
        if expected != (payload.get("plugin_id"), payload.get("service"), payload.get("allow_public")):
            raise GuardDenied("策略审批摘要与变更目标不一致")
        return dto
    except (PluginValidationError, PluginNotFoundError) as exc:
        raise GuardDenied("策略审批参数无效") from exc


def _route_guard_mutation(payload: Mapping[str, object]):
    """确保撤销审批绑定版本、原因和幂等键。"""
    from src.apps.plugin.api.gateway_serializers import parse_revoke_request

    try:
        dto = parse_revoke_request(payload.get("mutation"))
        uuid.UUID(str(payload.get("route_id")))
        if dto.expected_version != payload.get("expected_version"):
            raise GuardDenied("路由审批版本与变更内容不一致")
        return dto
    except (PluginValidationError, ValueError, TypeError) as exc:
        raise GuardDenied("路由撤销审批参数无效") from exc


def _mutation_preview(payload: Mapping[str, object], *, action: str, object_kind: str) -> PreviewBundle:
    """无凭据的策略规则与撤销参数显示在确认/审批预览中。"""
    return PreviewBundle(
        headline=Headline(action=action, object_kind=object_kind),
        blocks=(CodeBlock(code=json.dumps(payload.get("mutation"), ensure_ascii=False, indent=2, sort_keys=True),
                          language="json"),),
    )


class _GatewayPolicyGuardHandlers:
    """网关策略写操作的 Guard 处理器实现。"""

    def resolve_scope(self, payload: Mapping[str, object]):
        """策略属全局系统配置，不绑定节点/集群资源范围。"""
        _policy_guard_mutation(payload)
        return None

    def summary(self, payload: Mapping[str, object]) -> str:
        """生成策略变更的审批摘要。"""
        plugin_id = str(payload.get("plugin_id") or "")
        service = str(payload.get("service") or "")
        public_tag = "（允许公开访问）" if payload.get("allow_public") else ""
        return f"变更插件网关策略 {plugin_id}/{service}{public_tag}"

    def preview(self, payload: Mapping[str, object], risk: Risk) -> PreviewBundle:
        """生成策略变更预览包。"""
        _ = risk
        return _mutation_preview(payload, action=self.summary(payload), object_kind="gateway_policy")

    def invalidation(self, payload: Mapping[str, object]) -> InvalidationVerdict:
        """校验目标插件仍存在。"""
        plugin_id = str(payload.get("plugin_id") or "")
        if plugin_id and not Plugin.objects.filter(name=plugin_id).exists():
            return InvalidationVerdict(valid=False, reason="plugin_not_found")
        return InvalidationVerdict(valid=True)

    def execute(self, ctx) -> ExecuteResult:
        """团队审批后执行已批准的完整参数，复核原发起人权限并使用业务幂等键。"""
        from src.apps.core.authz.service import default_authorization_service as authz
        from src.apps.user_manager.models import User

        user = User.objects.filter(pk=ctx.actor.user_id, disable=False).first()
        if user is None or not (authz.is_superuser(user) or authz.check_user_permission(user, "plugin.gateway.manage")):
            return ExecuteResult(ok=False, status="denied")
        try:
            dto = _policy_guard_mutation(ctx.payload)
            approval_ref = uuid.UUID(ctx.guard_id)
            if ctx.payload["operation"] == "create" and isinstance(dto, PolicyCreateDTO):
                detail = create_policy(user.pk, dto, approval_ref=approval_ref)
            elif isinstance(dto, PolicyPatchDTO):
                detail = change_policy(user.pk, str(ctx.payload["policy_id"]), dto, approval_ref=approval_ref)
            else:
                raise GuardDenied("策略审批参数无效")
        except (GuardDenied, PluginValidationError, PluginConflictError, PluginNotFoundError) as exc:
            return ExecuteResult(ok=False, status="rejected", detail={"message": str(exc)})
        return ExecuteResult(ok=True, status="succeeded", detail=detail)

    def on_terminal(self, ctx) -> None:
        """终态无需额外补偿。"""
        _ = ctx
        return None

    def revise(self, old_payload: Mapping[str, object], new_payload: Mapping[str, object]):
        """策略审批单不支持中途改载荷。"""
        _ = (old_payload, new_payload)
        raise GuardDenied("网关策略审批不支持原地修订，请撤回后重新提交")

    def undo(self, ctx):
        """策略发布以新版本覆盖，不支持自动撤销审批单。"""
        _ = ctx
        raise GuardDenied("请通过策略编辑停用或调整版本")


class _GatewayRouteRevokeGuardHandlers:
    """管理员强制撤销网关路由的 Guard 处理器实现。"""

    def resolve_scope(self, payload: Mapping[str, object]):
        """全局路由管控，无节点作用域。"""
        _route_guard_mutation(payload)
        return None

    def summary(self, payload: Mapping[str, object]) -> str:
        """生成路由强制撤销摘要。"""
        route_id = str(payload.get("route_id") or "")
        return f"强制撤销插件网关路由 {route_id}"

    def preview(self, payload: Mapping[str, object], risk: Risk) -> PreviewBundle:
        """生成路由撤销预览包。"""
        _ = risk
        return _mutation_preview(payload, action=self.summary(payload), object_kind="gateway_route")

    def invalidation(self, payload: Mapping[str, object]) -> InvalidationVerdict:
        """核对路由是否存在。"""
        try:
            route_uuid = uuid.UUID(str(payload.get("route_id") or ""))
        except ValueError:
            return InvalidationVerdict(valid=False, reason="invalid_route_id")
        if not GatewayRoute.objects.filter(id=route_uuid).exists():
            return InvalidationVerdict(valid=False, reason="route_not_found")
        return InvalidationVerdict(valid=True)

    def execute(self, ctx) -> ExecuteResult:
        """复核管理员撤销权限。"""
        from src.apps.core.authz.service import default_authorization_service as authz
        from src.apps.user_manager.models import User

        user = User.objects.filter(pk=ctx.actor.user_id, disable=False).first()
        if user is None or not (authz.is_superuser(user) or authz.check_user_permission(user, "plugin.gateway.revoke")):
            return ExecuteResult(ok=False, status="denied")
        try:
            dto = _route_guard_mutation(ctx.payload)
            detail = admin_revoke_route(user.pk, str(ctx.payload["route_id"]), dto, approval_ref=uuid.UUID(ctx.guard_id))
        except (GuardDenied, PluginValidationError, PluginConflictError, PluginNotFoundError) as exc:
            return ExecuteResult(ok=False, status="rejected", detail={"message": str(exc)})
        return ExecuteResult(ok=True, status="succeeded", detail=detail)

    def on_terminal(self, ctx) -> None:
        """终态空回调。"""
        _ = ctx
        return None

    def revise(self, old_payload: Mapping[str, object], new_payload: Mapping[str, object]):
        """禁止修改目标路由。"""
        _ = (old_payload, new_payload)
        raise GuardDenied("路由撤销请求不支持修改目标")

    def undo(self, ctx):
        """已撤销路由必须由插件以新版本重新注册，不可直接恢复旧版本。"""
        _ = ctx
        raise GuardDenied("已撤销的网关路由不可恢复旧版本")


def build_gateway_policy_write_guard_kind() -> GuardKindSpec:
    """构建网关策略写入 Guard 类型规格（供 ``plugin/manifest.py`` 声明）。"""
    return GuardKindSpec(
        id=GATEWAY_POLICY_WRITE_KIND_ID,
        owner="plugin",
        label_key="plugin.gateway.guard.policyWrite",
        payload_schema={
            "type": "object",
            "additionalProperties": False,
            "required": ["operation", "plugin_id", "service", "allow_public", "policy_id", "mutation"],
            "properties": {
                "operation": {"type": "string", "enum": ["create", "patch"]},
                "plugin_id": {"type": "string", "minLength": 1, "maxLength": 100},
                "service": {"type": "string", "minLength": 1, "maxLength": 64},
                "allow_public": {"type": "boolean"},
                "policy_id": {"type": ["string", "null"]},
                "mutation": {"type": "object"},
            },
        },
        base_risk=Risk.LOW,
        scope_kind=None,
        assessors=(),
        grant_match_fields=("operation", "plugin_id", "service", "allow_public", "policy_id", "mutation"),
        handlers=_GatewayPolicyGuardHandlers,
    )


def build_gateway_route_revoke_guard_kind() -> GuardKindSpec:
    """构建网关路由强制撤销 Guard 类型规格（供 ``plugin/manifest.py`` 声明）。"""
    return GuardKindSpec(
        id=GATEWAY_ROUTE_REVOKE_KIND_ID,
        owner="plugin",
        label_key="plugin.gateway.guard.routeRevoke",
        payload_schema={
            "type": "object",
            "additionalProperties": False,
            "required": ["route_id", "expected_version", "mutation"],
            "properties": {
                "route_id": {"type": "string", "minLength": 1, "maxLength": 64},
                "expected_version": {"type": "integer", "minimum": 1},
                "mutation": {"type": "object"},
            },
        },
        base_risk=Risk.LOW,
        scope_kind=None,
        assessors=(),
        grant_match_fields=("route_id", "expected_version", "mutation"),
        handlers=_GatewayRouteRevokeGuardHandlers,
    )


def consume_gateway_guard_receipt(
    *,
    user_id: int,
    kind_id: str,
    guard_payload: dict[str, object],
    receipt_token: str | None,
) -> uuid.UUID | None:
    """校验或核销 ``X-Guard-Receipt`` 回执；策略要求确认/审批而未带回执时抛出挑战异常。"""
    from src.apps.core.guard.services.entry import GuardEntry

    entry = GuardEntry()
    actor = GuardActor(kind=ActorKind.USER, user_id=int(user_id))
    intent = GuardIntent(kind_id=kind_id, payload=guard_payload)
    token = (receipt_token or "").strip()
    if not token:
        preflight = entry.preflight(intent, actor)
        if preflight.outcome == Outcome.DENY:
            raise GuardDenied("Guard 风险策略拒绝本次操作")
        if preflight.outcome == Outcome.CONFIRM:
            raise GatewayGuardChallengeError(
                "操作需要二次确认，请完成确认后携带 X-Guard-Receipt 重试",
                outcome="confirm",
                challenge_id=str(preflight.challenge_id) if preflight.challenge_id else None,
            )
        if preflight.outcome == Outcome.APPROVAL:
            mutation = guard_payload.get("mutation")
            if not isinstance(mutation, Mapping):
                raise GuardDenied("缺少审批变更参数")
            submitted = entry.submit(intent, actor, idempotency_key=str(mutation.get("idempotency_key") or ""))
            raise GatewayGuardChallengeError(
                "操作已进入审批流程，审批通过后携带回执执行",
                outcome="approval",
                guard_id=str(submitted.guard_id) if submitted.guard_id else None,
            )
        if preflight.outcome != Outcome.PASS or preflight.receipt is None:
            raise GatewayGuardChallengeError("需要操作确认回执", outcome="confirm")
        token = preflight.receipt.token

    consumed = entry.consume_receipt(
        token,
        kind_id=kind_id,
        payload=guard_payload,
        user_id=int(user_id),
    )
    try:
        return uuid.UUID(str(consumed.guard_id))
    except ValueError:
        return None


@dataclass(frozen=True, slots=True)
class PolicyCreateDTO:
    """创建网关策略的类型化输入 DTO。"""

    owner_plugin_id: str
    service: str
    entry_rules: tuple[dict[str, object], ...]
    target_rules: tuple[dict[str, object], ...]
    allow_public: bool
    outage_mode: str
    grace_seconds: int | None
    enabled: bool
    idempotency_key: str


@dataclass(frozen=True, slots=True)
class PolicyPatchDTO:
    """修改网关策略的类型化输入 DTO。"""

    expected_version: int
    idempotency_key: str
    entry_rules: tuple[dict[str, object], ...] | None = None
    target_rules: tuple[dict[str, object], ...] | None = None
    allow_public: bool | None = None
    outage_mode: str | None = None
    grace_seconds: int | None = None
    grace_seconds_provided: bool = False
    enabled: bool | None = None


@dataclass(frozen=True, slots=True)
class PolicyFilterDTO:
    """查询策略列表的类型化筛选 DTO。"""

    plugin: str = ""
    service: str = ""
    enabled: bool | None = None
    page: int = 1
    page_size: int = 20


@dataclass(frozen=True, slots=True)
class RouteFilterDTO:
    """查询路由列表的类型化筛选 DTO。"""

    plugin: str = ""
    node: str = ""
    state: str = ""
    host: str = ""
    search: str = ""
    ordering: str = "-updated_at"
    page: int = 1
    page_size: int = 20


@dataclass(frozen=True, slots=True)
class AdminRouteRevokeDTO:
    """管理员强制撤销路由的类型化输入 DTO。"""

    expected_version: int
    reason: str
    idempotency_key: str


def validate_and_normalize_entry_rules(
    raw_rules: Sequence[object],
    *,
    allow_public: bool,
) -> list[dict[str, object]]:
    """按封闭结构校验并规范化策略 ``entry_rules``。"""
    if not isinstance(raw_rules, Sequence) or isinstance(raw_rules, (str, bytes)):
        raise PluginValidationError("entry_rules 必须是数组")
    if len(raw_rules) > 32:
        raise PluginValidationError("单个策略最多配置 32 条入口规则")

    _, panel_host, _ = panel_public_address()
    seen_bindings: set[str] = set()
    normalized: list[dict[str, object]] = []
    for idx, item in enumerate(raw_rules):
        if not isinstance(item, Mapping):
            raise PluginValidationError(f"entry_rules[{idx}] 必须是对象")
        unknown = set(item.keys()) - _ENTRY_RULE_KEYS
        if unknown:
            raise PluginValidationError(
                f"entry_rules[{idx}] 包含未知字段: {', '.join(sorted(str(k) for k in unknown))}"
            )
        kind = item.get("kind")
        binding = item.get("binding")
        if type(kind) is not str or kind not in {"path", "subdomain", "custom"}:
            raise PluginValidationError(f"entry_rules[{idx}].kind 非法")
        if type(binding) is not str or not _BINDING_RE.fullmatch(binding.strip()):
            raise PluginValidationError(f"entry_rules[{idx}].binding 非法")
        clean_binding = binding.strip()
        if clean_binding in seen_bindings:
            raise PluginValidationError(f"entry_rules 存在重复 binding: {clean_binding}")
        seen_bindings.add(clean_binding)

        trusted_same_origin = item.get("trusted_same_origin", False)
        if type(trusted_same_origin) is not bool:
            raise PluginValidationError(f"entry_rules[{idx}].trusted_same_origin 必须是布尔值")

        tls_raw = item.get("tls_binding", "panel_default")
        if type(tls_raw) is not str or not _TLS_BINDING_RE.fullmatch(tls_raw.strip()):
            raise PluginValidationError(f"entry_rules[{idx}].tls_binding 非法")
        tls_binding = tls_raw.strip()

        min_ttl = item.get("min_ttl_seconds", 5)
        max_ttl = item.get("max_ttl_seconds", 86400)
        if type(min_ttl) is not int or isinstance(min_ttl, bool) or min_ttl < 1:
            raise PluginValidationError(f"entry_rules[{idx}].min_ttl_seconds 必须是正整数")
        if type(max_ttl) is not int or isinstance(max_ttl, bool) or max_ttl < min_ttl or max_ttl > 604800:
            raise PluginValidationError(f"entry_rules[{idx}].max_ttl_seconds 超出合法范围")

        rule_out: dict[str, object] = {
            "kind": kind,
            "binding": clean_binding,
            "trusted_same_origin": trusted_same_origin,
            "tls_binding": tls_binding,
            "min_ttl_seconds": min_ttl,
            "max_ttl_seconds": max_ttl,
        }

        if kind == "path":
            raw_host = item.get("host", "")
            if raw_host is None:
                raw_host = ""
            if type(raw_host) is not str:
                raise PluginValidationError(f"entry_rules[{idx}].host 必须是字符串")
            host_ascii = normalize_host_ascii(raw_host) if raw_host.strip() else panel_host
            is_panel_host = host_ascii == panel_host
            if is_panel_host and not trusted_same_origin:
                raise PluginValidationError("面板主域名上的 path 入口必须显式开启 trusted_same_origin")
            if allow_public and (is_panel_host or trusted_same_origin):
                raise PluginValidationError("允许公开访问的服务禁止配置面板同源 path 入口")
            raw_prefix = item.get("prefix")
            if type(raw_prefix) is not str or not raw_prefix.strip():
                raise PluginValidationError(f"entry_rules[{idx}] path 类型必须提供 prefix")
            prefix = normalize_path_prefix(raw_prefix, reject_panel_reserved=is_panel_host or trusted_same_origin)
            rule_out["host"] = host_ascii
            rule_out["prefix"] = prefix
        elif kind == "subdomain":
            if trusted_same_origin:
                raise PluginValidationError("subdomain 入口不得标记 trusted_same_origin")
            raw_zone = item.get("zone")
            if type(raw_zone) is not str or not raw_zone.strip():
                raise PluginValidationError(f"entry_rules[{idx}] subdomain 类型必须提供 zone")
            zone = normalize_zone_ascii(raw_zone)
            raw_label = item.get("label", "")
            if raw_label is not None and type(raw_label) is not str:
                raise PluginValidationError(f"entry_rules[{idx}].label 必须是字符串")
            clean_label = (raw_label or "").strip().lower()
            if clean_label:
                normalize_host_ascii(f"{clean_label}.{zone}")
                rule_out["label"] = clean_label
            raw_prefix = item.get("prefix", "/")
            if type(raw_prefix) is not str:
                raise PluginValidationError(f"entry_rules[{idx}].prefix 必须是字符串")
            rule_out["zone"] = zone
            rule_out["prefix"] = normalize_path_prefix(raw_prefix or "/")
        elif kind == "custom":
            if trusted_same_origin:
                raise PluginValidationError("custom 自定义域名入口不得标记 trusted_same_origin")
            raw_host = item.get("host")
            if type(raw_host) is not str or not raw_host.strip():
                raise PluginValidationError(f"entry_rules[{idx}] custom 类型必须提供 host")
            host_ascii = normalize_host_ascii(raw_host)
            if host_ascii == panel_host:
                raise PluginValidationError("自定义域名禁止与面板主域名相同")
            if tls_binding == "panel_default":
                raise PluginValidationError("自定义域名必须绑定独立预配证书（不能使用 panel_default）")
            raw_prefix = item.get("prefix", "/")
            if type(raw_prefix) is not str:
                raise PluginValidationError(f"entry_rules[{idx}].prefix 必须是字符串")
            rule_out["host"] = host_ascii
            rule_out["prefix"] = normalize_path_prefix(raw_prefix or "/")

        normalized.append(rule_out)
    return normalized


def validate_and_normalize_target_rules(raw_rules: Sequence[object]) -> list[dict[str, object]]:
    """按封闭结构校验并规范化策略 ``target_rules``，拦截元数据网段与宿主保留端口。"""
    if not isinstance(raw_rules, Sequence) or isinstance(raw_rules, (str, bytes)):
        raise PluginValidationError("target_rules 必须是数组")
    if len(raw_rules) > 32:
        raise PluginValidationError("单个策略最多配置 32 条目标规则")

    seen_bindings: set[str] = set()
    normalized: list[dict[str, object]] = []
    for idx, item in enumerate(raw_rules):
        if not isinstance(item, Mapping):
            raise PluginValidationError(f"target_rules[{idx}] 必须是对象")
        unknown = set(item.keys()) - _TARGET_RULE_KEYS
        if unknown:
            raise PluginValidationError(
                f"target_rules[{idx}] 包含未知字段: {', '.join(sorted(str(k) for k in unknown))}"
            )
        binding = item.get("binding")
        transport = item.get("transport")
        proof_kind = item.get("proof_kind")
        if type(binding) is not str or not _BINDING_RE.fullmatch(binding.strip()):
            raise PluginValidationError(f"target_rules[{idx}].binding 非法")
        clean_binding = binding.strip()
        if clean_binding in seen_bindings:
            raise PluginValidationError(f"target_rules 存在重复 binding: {clean_binding}")
        seen_bindings.add(clean_binding)

        if type(transport) is not str or transport not in {"direct", "node"}:
            raise PluginValidationError(f"target_rules[{idx}].transport 必须是 direct 或 node")
        if type(proof_kind) is not str or proof_kind not in {"managed", "grant"}:
            raise PluginValidationError(f"target_rules[{idx}].proof_kind 必须是 managed 或 grant")

        scheme = item.get("scheme", "http")
        if type(scheme) is not str or scheme not in {"http", "https"}:
            raise PluginValidationError(f"target_rules[{idx}].scheme 必须是 http 或 https")

        raw_node_scope = item.get("node_scope", [])
        if not isinstance(raw_node_scope, Sequence) or isinstance(raw_node_scope, (str, bytes)):
            raise PluginValidationError(f"target_rules[{idx}].node_scope 必须是数组")
        node_scope: list[str] = []
        for n in raw_node_scope:
            if type(n) is not str or not n.strip():
                raise PluginValidationError(f"target_rules[{idx}].node_scope 元素非法")
            clean_n = n.strip()
            if clean_n != "*":
                try:
                    clean_n = str(uuid.UUID(clean_n))
                except ValueError as exc:
                    raise PluginValidationError(f"target_rules[{idx}].node_scope 包含非法节点 UUID") from exc
            node_scope.append(clean_n)
        if transport == "node" and not node_scope:
            raise PluginValidationError(f"target_rules[{idx}] node 传输必须显式指定 node_scope")

        raw_cidrs = item.get("allowed_cidrs", [])
        if not isinstance(raw_cidrs, Sequence) or isinstance(raw_cidrs, (str, bytes)):
            raise PluginValidationError(f"target_rules[{idx}].allowed_cidrs 必须是数组")
        cidrs: list[str] = []
        for c in raw_cidrs:
            if type(c) is not str or not c.strip():
                raise PluginValidationError(f"target_rules[{idx}].allowed_cidrs 元素非法")
            try:
                net = ipaddress.ip_network(c.strip(), strict=False)
            except ValueError as exc:
                raise PluginValidationError(f"target_rules[{idx}].allowed_cidrs 包含非法网段: {c!r}") from exc
            if net.is_unspecified or net.is_multicast or any(net.overlaps(deny) for deny in _METADATA_DENY_NETWORKS):
                raise PluginValidationError(f"target_rules[{idx}].allowed_cidrs 禁止覆盖元数据或保留多播地址段: {c!r}")
            cidrs.append(str(net))

        raw_ports = item.get("ports", [])
        if not isinstance(raw_ports, Sequence) or isinstance(raw_ports, (str, bytes)):
            raise PluginValidationError(f"target_rules[{idx}].ports 必须是数组")
        ports: list[int | str] = []
        for p in raw_ports:
            if type(p) is int and not isinstance(p, bool):
                if not 1 <= p <= 65535 or p in _HOST_RESERVED_PORTS:
                    raise PluginValidationError(f"target_rules[{idx}].ports 包含越界或宿主保留端口: {p}")
                ports.append(p)
            elif type(p) is str and "-" in p:
                left, _, right = p.strip().partition("-")
                if not (left.isdigit() and right.isdigit()):
                    raise PluginValidationError(f"target_rules[{idx}].ports 端口区间格式非法: {p!r}")
                low, high = int(left), int(right)
                if not (1 <= low <= high <= 65535):
                    raise PluginValidationError(f"target_rules[{idx}].ports 端口区间越界: {p!r}")
                if any(rp in range(low, high + 1) for rp in _HOST_RESERVED_PORTS):
                    raise PluginValidationError(f"target_rules[{idx}].ports 区间不得覆盖宿主核心控制面保留端口: {p!r}")
                ports.append(f"{low}-{high}")
            else:
                raise PluginValidationError(f"target_rules[{idx}].ports 元素必须是整数或 'start-end' 字符串")

        raw_hosts = item.get("allowed_hosts", [])
        if not isinstance(raw_hosts, Sequence) or isinstance(raw_hosts, (str, bytes)):
            raise PluginValidationError(f"target_rules[{idx}].allowed_hosts 必须是数组")
        allowed_hosts: list[str] = []
        for h in raw_hosts:
            if type(h) is not str or not h.strip():
                raise PluginValidationError(f"target_rules[{idx}].allowed_hosts 元素非法")
            clean_h = h.strip().lower().rstrip(".")
            if clean_h.startswith("*."):
                if not _HOST_WILDCARD_RE.fullmatch(clean_h):
                    raise PluginValidationError(f"target_rules[{idx}].allowed_hosts 泛域名非法: {h!r}")
                allowed_hosts.append(clean_h)
            else:
                allowed_hosts.append(normalize_host_ascii(clean_h))

        if proof_kind == "grant":
            if not ports:
                raise PluginValidationError(f"target_rules[{idx}] grant 模式必须声明允许的 ports")
            if not cidrs and not allowed_hosts:
                raise PluginValidationError(f"target_rules[{idx}] grant 模式必须声明 allowed_cidrs 或 allowed_hosts")
            if allowed_hosts and not cidrs:
                raise PluginValidationError(f"target_rules[{idx}] 配置 allowed_hosts 时必须同时配置解析落点 allowed_cidrs")

        rule_out: dict[str, object] = {
            "binding": clean_binding,
            "transport": transport,
            "proof_kind": proof_kind,
            "scheme": scheme,
            "node_scope": node_scope,
            "allowed_cidrs": cidrs,
            "ports": ports,
            "allowed_hosts": allowed_hosts,
        }
        if "static_host" in item and item["static_host"] is not None:
            raw_sh = item["static_host"]
            if type(raw_sh) is not str or not raw_sh.strip():
                raise PluginValidationError(f"target_rules[{idx}].static_host 必须是非空字符串")
            rule_out["static_host"] = normalize_host_ascii(raw_sh)
        if "static_port" in item and item["static_port"] is not None:
            raw_sp = item["static_port"]
            if type(raw_sp) is not int or isinstance(raw_sp, bool) or not 1 <= raw_sp <= 65535 or raw_sp in _HOST_RESERVED_PORTS:
                raise PluginValidationError(f"target_rules[{idx}].static_port 非法或命中保留端口")
            rule_out["static_port"] = raw_sp
        if "static_node_uuid" in item and item["static_node_uuid"] is not None:
            raw_sn = item["static_node_uuid"]
            if type(raw_sn) is not str or not raw_sn.strip():
                raise PluginValidationError(f"target_rules[{idx}].static_node_uuid 必须是非空字符串")
            rule_out["static_node_uuid"] = str(uuid.UUID(raw_sn.strip()))

        normalized.append(rule_out)
    return normalized


def _validate_outage_policy(
    *,
    outage_mode: str,
    grace_seconds: int | None,
    allow_public: bool,
    service_spec: ServiceSpec | None,
) -> tuple[str, int | None]:
    """校验服务级失联容错策略与公开静态入口约束。"""
    if outage_mode not in {"deny", "grace", "until_expiry"}:
        raise PluginValidationError(f"outage_mode 非法: {outage_mode!r}")
    if outage_mode == "grace":
        if type(grace_seconds) is not int or isinstance(grace_seconds, bool) or not 1 <= grace_seconds <= 3600:
            raise PluginValidationError("grace 模式下 grace_seconds 必须是 1..3600 的正整数")
        return outage_mode, grace_seconds
    if grace_seconds is not None:
        raise PluginValidationError(f"{outage_mode} 模式禁止填写 grace_seconds")
    if outage_mode == "until_expiry" and service_spec is not None:
        if service_spec.mode == "static" and (service_spec.access == "public" or allow_public):
            raise PluginValidationError("无有限期限的公开静态服务禁止选择 until_expiry 模式")
    return outage_mode, None


def _find_plugin_service_spec_optional(plugin: Plugin, service_name: str) -> ServiceSpec | None:
    """在插件清单已声明 gateway_services 时返回对应规格；未声明时返回 None。"""
    manifest = plugin.manifest if isinstance(plugin.manifest, Mapping) else {}
    for spec in parse_services(manifest.get("gateway_services")):
        if spec.name == service_name:
            return spec
    return None


def serialize_policy_detail(policy: GatewayPolicy) -> dict[str, object]:
    """序列化管理员可见的策略详情视图（绝不包含证书私钥或敏感凭据）。"""
    return {
        "id": str(policy.id),
        "owner_plugin_id": policy.owner_plugin_id,
        "service": policy.service,
        "version": int(policy.version),
        "entry_rules": list(policy.entry_rules or []),
        "target_rules": list(policy.target_rules or []),
        "allow_public": bool(policy.allow_public),
        "outage_mode": policy.outage_mode,
        "grace_seconds": int(policy.grace_seconds) if policy.grace_seconds is not None else None,
        "enabled": bool(policy.enabled),
        "approval_ref": str(policy.approval_ref) if policy.approval_ref else None,
        "created_at": policy.created_at.isoformat(),
        "updated_at": policy.updated_at.isoformat(),
    }


def serialize_route_detail(
    route: GatewayRoute,
    *,
    now: datetime | None = None,
    watermarks: tuple[GatewayReplicaWatermark, ...] | None = None,
) -> dict[str, object]:
    """序列化管理员可见的路由详情视图（含归属、代次、各副本同步水位与剩余容错秒数）。"""
    current_now = now or timezone.now()
    eff_state = effective_route_state(route, now=current_now)
    if watermarks is None:
        watermarks = list_ready_gateway_watermarks()
    applied_replicas, required_replicas, availability = compute_route_replica_progress(
        route, now=current_now, watermarks=watermarks,
    )
    now_ms = int(time.time() * 1000)

    replicas_info: list[dict[str, object]] = []
    latest_ack_ms = 0
    for wm in watermarks:
        if wm.updated_at_ms > latest_ack_ms:
            latest_ack_ms = wm.updated_at_ms
        replicas_info.append({
            "gateway_id": wm.gateway_id,
            "boot_id": wm.boot_id,
            "applied_revision": wm.applied_revision,
            "in_sync": wm.applied_revision >= int(route.revision) and not wm.errors,
            "last_ack_at": datetime.fromtimestamp(wm.updated_at_ms / 1000.0, tz=utc_timezone.utc).isoformat()
            if wm.updated_at_ms > 0
            else None,
            "errors": list(wm.errors),
        })

    remaining_outage_seconds: int | None = None
    outage_mode = route.policy.outage_mode
    if outage_mode == "deny":
        remaining_outage_seconds = 0
    elif outage_mode == "grace" and route.policy.grace_seconds is not None:
        elapsed = max(0, int((now_ms - latest_ack_ms) // 1000)) if latest_ack_ms > 0 else int(route.policy.grace_seconds)
        grace_rem = max(0, int(route.policy.grace_seconds) - elapsed)
        if route.expires_at is not None:
            lease_rem = max(0, int((route.expires_at - current_now).total_seconds()))
            remaining_outage_seconds = min(grace_rem, lease_rem)
        else:
            remaining_outage_seconds = grace_rem
    elif outage_mode == "until_expiry" and route.expires_at is not None:
        remaining_outage_seconds = max(0, int((route.expires_at - current_now).total_seconds()))

    last_sync_at = (
        datetime.fromtimestamp(latest_ack_ms / 1000.0, tz=utc_timezone.utc).isoformat()
        if latest_ack_ms > 0
        else None
    )
    is_accessible = eff_state == "active" and availability == "ready"
    return {
        "id": str(route.id),
        "policy_id": str(route.policy_id),
        "policy_version": int(route.policy.version),
        "owner_plugin_id": route.policy.owner_plugin_id,
        "service": route.policy.service,
        "resource_id": route.resource_id,
        "host_ascii": route.namespace.host_ascii,
        "tls_binding": route.namespace.tls_binding,
        "path_prefix": route.path_prefix,
        "url": build_route_display_url(route.namespace.host_ascii, route.path_prefix),
        "accessible": is_accessible,
        "access": route.access,
        "protocols": list(route.protocols or []),
        "version": int(route.version),
        "lease_id": str(route.lease_id) if route.lease_id else None,
        "expires_at": route.expires_at.isoformat() if route.expires_at else None,
        "state": eff_state,
        "availability": availability,
        "revision": int(route.revision),
        "applied_replicas": applied_replicas,
        "required_replicas": required_replicas,
        "replicas": replicas_info,
        "last_sync_at": last_sync_at,
        "outage_mode": outage_mode,
        "grace_seconds": route.policy.grace_seconds,
        "remaining_outage_seconds": remaining_outage_seconds,
        "endpoint": {
            "id": str(route.endpoint_id),
            "binding_name": route.endpoint.binding_name,
            "transport": route.endpoint.transport,
            "proof_kind": route.endpoint.proof_kind,
            "node_uuid": str(route.endpoint.node_uuid) if route.endpoint.node_uuid else None,
            "instance_id": route.endpoint.instance_id,
            "generation": int(route.endpoint.generation),
            "scheme": route.endpoint.scheme,
            "target_host": route.endpoint.target_host,
            "target_port": int(route.endpoint.target_port),
            "readiness_state": route.endpoint.readiness_state,
            "revoked_at": route.endpoint.revoked_at.isoformat() if route.endpoint.revoked_at else None,
        },
        "error_code": route.error_code,
        "created_at": route.created_at.isoformat(),
        "updated_at": route.updated_at.isoformat(),
    }


def create_policy(
    actor_user_id: int,
    dto: PolicyCreateDTO,
    *,
    approval_ref: uuid.UUID | None = None,
) -> dict[str, object]:
    """创建新的插件网关转发策略，同事务写变更、对账固定服务并记录审计。"""
    if not _SERVICE_RE.fullmatch(dto.service):
        raise PluginValidationError(f"service 名称格式非法: {dto.service!r}")

    entry_rules = validate_and_normalize_entry_rules(dto.entry_rules, allow_public=dto.allow_public)
    target_rules = validate_and_normalize_target_rules(dto.target_rules)

    digest_payload: dict[str, object] = {
        "owner_plugin_id": dto.owner_plugin_id,
        "service": dto.service,
        "entry_rules": entry_rules,
        "target_rules": target_rules,
        "allow_public": dto.allow_public,
        "outage_mode": dto.outage_mode,
        "grace_seconds": dto.grace_seconds,
        "enabled": dto.enabled,
    }

    def _execute(now: datetime) -> tuple[uuid.UUID, int, dict[str, object]]:
        plugin = Plugin.objects.select_for_update().filter(name=dto.owner_plugin_id).first()
        if plugin is None:
            raise PluginNotFoundError(
                f"插件不存在: {dto.owner_plugin_id}",
                details={"error_code": "plugin_not_found"},
            )
        spec = _find_plugin_service_spec_optional(plugin, dto.service)
        outage_mode, grace_seconds = _validate_outage_policy(
            outage_mode=dto.outage_mode,
            grace_seconds=dto.grace_seconds,
            allow_public=dto.allow_public,
            service_spec=spec,
        )
        if GatewayPolicy.objects.select_for_update().filter(
            owner_plugin_id=dto.owner_plugin_id,
            service=dto.service,
        ).exists():
            raise PluginConflictError(
                f"策略已存在: {dto.owner_plugin_id}/{dto.service}",
                details={"error_code": "policy_already_exists"},
            )

        policy = GatewayPolicy.objects.create(
            owner_plugin_id=dto.owner_plugin_id,
            service=dto.service,
            version=1,
            entry_rules=entry_rules,
            target_rules=target_rules,
            allow_public=dto.allow_public,
            outage_mode=outage_mode,
            grace_seconds=grace_seconds,
            enabled=dto.enabled,
            approval_ref=approval_ref,
        )
        chg = append_gateway_change(
            kind="policy_upserted" if policy.enabled else "policy_disabled",
            object_id=policy.id,
            object_version=1,
            payload={"policy": serialize_policy_for_sync(policy)},
            now=now,
        )
        schedule_change_publish_on_commit(int(chg.revision))
        if plugin.status == "enabled" and policy.enabled:
            reconcile_plugin_gateway_services(plugin.name)

        write_gateway_audit(
            action_id="plugin.gateway.policy_create",
            actor=actor_user_id,
            content=f"创建插件网关策略 {policy.owner_plugin_id}/{policy.service} v1",
            payload={
                "policy_id": str(policy.id),
                "owner_plugin_id": policy.owner_plugin_id,
                "service": policy.service,
                "version": 1,
                "allow_public": policy.allow_public,
                "outage_mode": policy.outage_mode,
                "enabled": policy.enabled,
                "approval_ref": str(approval_ref) if approval_ref else None,
            },
        )
        return policy.id, 1, serialize_policy_detail(policy)

    _replayed, result = run_idempotent_mutation(
        owner_plugin_id=ADMIN_MUTATION_OWNER,
        operation="policy_create",
        key=dto.idempotency_key,
        digest_payload=digest_payload,
        execute_in_tx=_execute,
    )
    return result


def change_policy(
    actor_user_id: int,
    policy_id: str,
    dto: PolicyPatchDTO,
    *,
    approval_ref: uuid.UUID | None = None,
) -> dict[str, object]:
    """按期望版本修改网关策略；影响授权边界时同事务提高资源授权代次并清理失效路由。"""
    try:
        policy_uuid = uuid.UUID(str(policy_id))
    except ValueError as exc:
        raise PluginNotFoundError(
            "策略不存在",
            details={"error_code": "policy_not_found"},
        ) from exc

    digest_payload: dict[str, object] = {
        "policy_id": str(policy_uuid),
        "expected_version": int(dto.expected_version),
        "entry_rules": list(dto.entry_rules) if dto.entry_rules is not None else None,
        "target_rules": list(dto.target_rules) if dto.target_rules is not None else None,
        "allow_public": dto.allow_public,
        "outage_mode": dto.outage_mode,
        "grace_seconds": dto.grace_seconds,
        "grace_seconds_provided": dto.grace_seconds_provided,
        "enabled": dto.enabled,
    }

    def _execute(now: datetime) -> tuple[uuid.UUID, int, dict[str, object]]:
        policy = GatewayPolicy.objects.select_for_update().filter(id=policy_uuid).first()
        if policy is None:
            raise PluginNotFoundError(
                "策略不存在",
                details={"error_code": "policy_not_found"},
            )
        if int(policy.version) != int(dto.expected_version):
            raise PluginConflictError(
                "策略版本已变更，请重新加载后再提交",
                details={"error_code": "stale_version", "current_version": int(policy.version)},
            )
        plugin = Plugin.objects.select_for_update().filter(name=policy.owner_plugin_id).first()
        spec = _find_plugin_service_spec_optional(plugin, policy.service) if plugin is not None else None

        next_allow_public = policy.allow_public if dto.allow_public is None else bool(dto.allow_public)
        next_entry_rules = (
            list(policy.entry_rules or [])
            if dto.entry_rules is None
            else validate_and_normalize_entry_rules(dto.entry_rules, allow_public=next_allow_public)
        )
        if dto.entry_rules is None and dto.allow_public is not None:
            next_entry_rules = validate_and_normalize_entry_rules(next_entry_rules, allow_public=next_allow_public)
        next_target_rules = (
            list(policy.target_rules or [])
            if dto.target_rules is None
            else validate_and_normalize_target_rules(dto.target_rules)
        )
        next_outage_mode = policy.outage_mode if dto.outage_mode is None else dto.outage_mode
        raw_grace = dto.grace_seconds if dto.grace_seconds_provided else (
            None if next_outage_mode != "grace" else policy.grace_seconds
        )
        next_outage_mode, next_grace_seconds = _validate_outage_policy(
            outage_mode=next_outage_mode,
            grace_seconds=raw_grace,
            allow_public=next_allow_public,
            service_spec=spec,
        )
        next_enabled = policy.enabled if dto.enabled is None else bool(dto.enabled)

        auth_affected = (
            next_enabled != policy.enabled
            or next_allow_public != policy.allow_public
            or next_entry_rules != list(policy.entry_rules or [])
            or next_target_rules != list(policy.target_rules or [])
        )

        next_version = int(policy.version) + 1
        policy.version = next_version
        policy.entry_rules = next_entry_rules
        policy.target_rules = next_target_rules
        policy.allow_public = next_allow_public
        policy.outage_mode = next_outage_mode
        policy.grace_seconds = next_grace_seconds
        policy.enabled = next_enabled
        if approval_ref is not None:
            policy.approval_ref = approval_ref
        policy.save()

        chg = append_gateway_change(
            kind="policy_upserted" if policy.enabled else "policy_disabled",
            object_id=policy.id,
            object_version=next_version,
            payload={"policy": serialize_policy_for_sync(policy)},
            now=now,
        )
        schedule_change_publish_on_commit(int(chg.revision))

        if auth_affected:
            epoch_row = (
                GatewayGrantEpoch.objects.select_for_update()
                .filter(policy=policy, resource_id="*", subject_key="*")
                .first()
            )
            if epoch_row is None:
                epoch_row = GatewayGrantEpoch.objects.create(
                    policy=policy,
                    resource_id="*",
                    subject_key="*",
                    epoch=2,
                )
            else:
                epoch_row.epoch = int(epoch_row.epoch) + 1
                epoch_row.save(update_fields=["epoch", "updated_at"])
            epoch_chg = append_gateway_change(
                kind="grant_revoked",
                object_id=epoch_row.id,
                object_version=int(epoch_row.epoch),
                payload={
                    "grant_epoch": serialize_grant_epoch_for_sync(epoch_row),
                    "subject_id": "*",
                },
                now=now,
            )
            schedule_change_publish_on_commit(int(epoch_chg.revision))

        if not policy.enabled or (not policy.allow_public):
            routes_qs = (
                GatewayRoute.objects.select_for_update()
                .select_related("policy", "namespace", "endpoint")
                .filter(policy=policy, state__in=["pending", "active"])
            )
            if policy.enabled and not policy.allow_public:
                routes_qs = routes_qs.filter(access="public")
            for route in list(routes_qs.order_by("id")):
                GatewayEntryClaim.objects.filter(route=route).delete()
                route.state = "revoked"
                route.error_code = "policy_disabled" if not policy.enabled else "public_revoked"
                r_chg = append_gateway_change(
                    kind="route_revoked",
                    object_id=route.id,
                    object_version=int(route.version),
                    payload={
                        "route_id": str(route.id),
                        "version": int(route.version),
                        "reason": route.error_code,
                        "route": serialize_route_for_sync(route, now=now),
                    },
                    now=now,
                )
                route.revision = int(r_chg.revision)
                route.save(update_fields=["state", "error_code", "revision", "updated_at"])
                schedule_change_publish_on_commit(int(r_chg.revision))

        if plugin is not None and plugin.status == "enabled":
            reconcile_plugin_gateway_services(plugin.name)

        write_gateway_audit(
            action_id="plugin.gateway.policy_update",
            actor=actor_user_id,
            content=f"更新插件网关策略 {policy.owner_plugin_id}/{policy.service} -> v{next_version}",
            payload={
                "policy_id": str(policy.id),
                "owner_plugin_id": policy.owner_plugin_id,
                "service": policy.service,
                "version": next_version,
                "allow_public": policy.allow_public,
                "outage_mode": policy.outage_mode,
                "enabled": policy.enabled,
                "auth_affected": auth_affected,
                "approval_ref": str(approval_ref) if approval_ref else None,
            },
        )
        return policy.id, next_version, serialize_policy_detail(policy)

    _replayed, result = run_idempotent_mutation(
        owner_plugin_id=ADMIN_MUTATION_OWNER,
        operation="policy_patch",
        key=dto.idempotency_key,
        digest_payload=digest_payload,
        execute_in_tx=_execute,
    )
    return result


def list_visible_policies(query: PolicyFilterDTO) -> dict[str, object]:
    """分页筛选网关转发策略列表。"""
    qs = GatewayPolicy.objects.all()
    if query.plugin:
        qs = qs.filter(owner_plugin_id=query.plugin)
    if query.service:
        qs = qs.filter(service=query.service)
    if query.enabled is not None:
        qs = qs.filter(enabled=query.enabled)

    total = qs.count()
    offset = (query.page - 1) * query.page_size
    rows = list(qs.order_by("owner_plugin_id", "service", "id")[offset : offset + query.page_size])
    return {
        "items": [serialize_policy_detail(item) for item in rows],
        "total": total,
        "page": query.page,
        "page_size": query.page_size,
    }


def get_visible_policy(policy_id: str) -> dict[str, object]:
    """查询单条网关转发策略详情。"""
    try:
        policy_uuid = uuid.UUID(str(policy_id))
    except ValueError as exc:
        raise PluginNotFoundError("策略不存在", details={"error_code": "policy_not_found"}) from exc
    policy = GatewayPolicy.objects.filter(id=policy_uuid).first()
    if policy is None:
        raise PluginNotFoundError("策略不存在", details={"error_code": "policy_not_found"})
    return serialize_policy_detail(policy)


def list_visible_routes(query: RouteFilterDTO) -> dict[str, object]:
    """分页筛选并排序网关服务路由列表（白名单排序补充主键保证稳定次序）。"""
    now = timezone.now()
    qs = GatewayRoute.objects.select_related("policy", "namespace", "endpoint").all()
    if query.plugin:
        qs = qs.filter(policy__owner_plugin_id=query.plugin)
    if query.node:
        try:
            node_uuid = uuid.UUID(query.node)
        except ValueError as exc:
            raise PluginValidationError("node 筛选参数必须是合法 UUID") from exc
        qs = qs.filter(endpoint__node_uuid=node_uuid)
    if query.host:
        qs = qs.filter(namespace__host_ascii__icontains=query.host.strip().lower())
    if query.state:
        if query.state == "expired":
            qs = qs.filter(
                Q(state="expired")
                | Q(state__in=["pending", "active"], expires_at__isnull=False, expires_at__lte=now)
            )
        elif query.state in {"pending", "active"}:
            qs = qs.filter(state=query.state).filter(Q(expires_at__isnull=True) | Q(expires_at__gt=now))
        else:
            qs = qs.filter(state=query.state)
    if query.search:
        kw = query.search.strip()
        qs = qs.filter(
            Q(policy__owner_plugin_id__icontains=kw)
            | Q(policy__service__icontains=kw)
            | Q(resource_id__icontains=kw)
            | Q(namespace__host_ascii__icontains=kw)
            | Q(path_prefix__icontains=kw)
        )

    order_fields = _ROUTE_ORDERING_MAP.get(query.ordering)
    if order_fields is None:
        raise PluginValidationError(f"不支持的排序字段: {query.ordering}")

    total = qs.count()
    offset = (query.page - 1) * query.page_size
    rows = list(qs.order_by(*order_fields)[offset : offset + query.page_size])
    rev_row = GatewayRevision.objects.filter(id=1).first()
    head_revision = int(rev_row.current) if rev_row is not None else 0
    # Read once per request, not twice for every route. No cross-request caching:
    # the next request reflects newly acknowledged/restarted/expired replicas.
    watermarks = list_ready_gateway_watermarks() if rows else ()
    return {
        "items": [serialize_route_detail(item, now=now, watermarks=watermarks) for item in rows],
        "total": total,
        "page": query.page,
        "page_size": query.page_size,
        "head_revision": head_revision,
    }


def get_visible_route(route_id: str) -> dict[str, object]:
    """查询单条网关服务路由详情。"""
    try:
        route_uuid = uuid.UUID(str(route_id))
    except ValueError as exc:
        raise PluginNotFoundError("路由不存在", details={"error_code": "route_not_found"}) from exc
    route = (
        GatewayRoute.objects.select_related("policy", "namespace", "endpoint")
        .filter(id=route_uuid)
        .first()
    )
    if route is None:
        raise PluginNotFoundError("路由不存在", details={"error_code": "route_not_found"})
    return serialize_route_detail(route)


def admin_revoke_route(
    actor_user_id: int,
    route_id: str,
    dto: AdminRouteRevokeDTO,
    *,
    approval_ref: uuid.UUID | None = None,
) -> dict[str, object]:
    """管理员按期望版本强制撤销网关路由，释放占用并下发断连墓碑。"""
    try:
        route_uuid = uuid.UUID(str(route_id))
    except ValueError as exc:
        raise PluginNotFoundError("路由不存在", details={"error_code": "route_not_found"}) from exc

    clean_reason = dto.reason.strip()[:120] or "admin_revoked"
    digest_payload: dict[str, object] = {
        "route_id": str(route_uuid),
        "expected_version": int(dto.expected_version),
        "reason": clean_reason,
    }

    def _execute(now: datetime) -> tuple[uuid.UUID, int, dict[str, object]]:
        route = (
            GatewayRoute.objects.select_for_update()
            .select_related("policy", "namespace", "endpoint")
            .filter(id=route_uuid)
            .first()
        )
        if route is None:
            raise PluginNotFoundError("路由不存在", details={"error_code": "route_not_found"})
        if int(route.version) != int(dto.expected_version):
            raise PluginConflictError(
                "路由版本已变更，请刷新后重试",
                details={"error_code": "stale_version", "current_version": int(route.version)},
            )
        if route.state != "revoked":
            GatewayEntryClaim.objects.filter(route=route).delete()
            route.state = "revoked"
            route.error_code = "admin_revoked"
            chg = append_gateway_change(
                kind="route_revoked",
                object_id=route.id,
                object_version=int(route.version),
                payload={
                    "route_id": str(route.id),
                    "version": int(route.version),
                    "reason": clean_reason,
                    "route": serialize_route_for_sync(route, now=now),
                },
                now=now,
            )
            route.revision = int(chg.revision)
            route.save(update_fields=["state", "error_code", "revision", "updated_at"])
            schedule_change_publish_on_commit(int(chg.revision))

        write_gateway_audit(
            action_id="plugin.gateway.admin_route_revoke",
            actor=actor_user_id,
            content=f"管理员强制撤销网关路由 {route.id} ({route.policy.owner_plugin_id}/{route.policy.service})",
            payload={
                "route_id": str(route.id),
                "owner_plugin_id": route.policy.owner_plugin_id,
                "service": route.policy.service,
                "resource_id": route.resource_id,
                "version": int(route.version),
                "revision": int(route.revision),
                "reason": clean_reason,
                "approval_ref": str(approval_ref) if approval_ref else None,
            },
        )
        return route.id, int(route.version), serialize_route_detail(route, now=now)

    _replayed, result = run_idempotent_mutation(
        owner_plugin_id=ADMIN_MUTATION_OWNER,
        operation="admin_route_revoke",
        key=dto.idempotency_key,
        digest_payload=digest_payload,
        execute_in_tx=_execute,
    )
    return result
