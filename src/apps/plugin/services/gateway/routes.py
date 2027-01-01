"""插件网关路由生命周期服务：注册、端点切换、续期、撤销、状态观测与主体撤权。"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import datetime, timedelta
import uuid

from django.db import transaction
from django.utils import timezone

from src.apps.plugin.core.gateway_manifest import ServiceSpec, parse_services
from src.apps.plugin.models import (
    GatewayEndpoint,
    GatewayEntryClaim,
    GatewayGrantEpoch,
    GatewayNamespace,
    GatewayPolicy,
    GatewayRoute,
    Plugin,
)
from src.apps.plugin.ports.gateway import (
    GatewayGetRouteStatusQuery,
    GatewayRegisterRouteCommand,
    GatewayRenewRouteCommand,
    GatewayRevokeAccessCommand,
    GatewayRevokeRouteCommand,
    GatewayUpdateRouteCommand,
)
from src.apps.plugin.services.gateway.changes import (
    append_gateway_change,
    effective_route_state,
    schedule_change_publish_on_commit,
    serialize_grant_epoch_for_sync,
    serialize_route_for_sync,
)
from src.apps.plugin.services.gateway.repository import (
    GatewayReplicaWatermark,
    STATIC_RESOURCE_PREFIX,
    assert_entry_path_available,
    ensure_and_lock_namespace,
    is_node_connected_in_gateway,
    list_ready_gateway_watermarks,
    normalize_host_ascii,
    normalize_path_prefix,
    normalize_zone_ascii,
    gateway_public_origin,
    panel_public_address,
    run_idempotent_mutation,
)
from src.plugin_sdk.errors import (
    PluginConflictError,
    PluginNotFoundError,
    PluginPermissionError,
    PluginValidationError,
)
from src.plugin_sdk.gateway import (
    GrantEpoch,
    Route,
    RouteStatus,
)


DEFAULT_MIN_TTL_SECONDS = 5
DEFAULT_MAX_TTL_SECONDS = 86400


def _find_service_spec(plugin: Plugin, service_name: str) -> ServiceSpec:
    """从插件清单查找指定网关服务声明。"""
    manifest = plugin.manifest if isinstance(plugin.manifest, Mapping) else {}
    for spec in parse_services(manifest.get("gateway_services")):
        if spec.name == service_name:
            return spec
    raise PluginNotFoundError(
        f"插件 {plugin.name} 未声明网关服务: {service_name}",
        details={"error_code": "service_not_declared"},
    )


def _find_entry_rule(policy: GatewayPolicy, spec: ServiceSpec) -> Mapping[str, object]:
    """在策略 ``entry_rules`` 中按服务声明的 kind 与 binding 查找入口规则。"""
    rules = policy.entry_rules if isinstance(policy.entry_rules, Sequence) else ()
    for rule in rules:
        if (
            isinstance(rule, Mapping)
            and str(rule.get("binding") or "") == spec.entry.binding
            and str(rule.get("kind") or "") == spec.entry.kind
        ):
            return rule
    raise PluginPermissionError(
        f"策略未批准入口绑定: {spec.entry.kind}:{spec.entry.binding}",
        details={"error_code": "entry_not_authorized"},
    )


def resolve_entry_allocation(
    *,
    plugin_id: str,
    spec: ServiceSpec,
    policy: GatewayPolicy,
    route_id: uuid.UUID,
) -> tuple[str, str, str]:
    """根据服务规格、已批准入口策略与路由 ID 计算 ``(host_ascii, normalized_path, tls_binding)``。"""
    if spec.access == "public" and not policy.allow_public:
        raise PluginPermissionError(
            "管理员策略未开启公开访问许可",
            details={"error_code": "public_not_allowed"},
        )
    if policy.outage_mode == "until_expiry" and spec.mode == "static" and spec.access == "public":
        raise PluginConflictError(
            "无期限的公开静态服务禁止使用 until_expiry 故障模式",
            details={"error_code": "invalid_outage_mode"},
        )

    rule = _find_entry_rule(policy, spec)
    tls_binding = str(rule.get("tls_binding") or "panel_default").strip() or "panel_default"
    _, panel_host, _ = panel_public_address()
    route_token = f"rt-{str(route_id).replace('-', '')[:16]}"

    if spec.entry.kind == "path":
        trusted_same_origin = bool(rule.get("trusted_same_origin", False))
        raw_host = str(rule.get("host") or "").strip()
        host_ascii = normalize_host_ascii(raw_host) if raw_host else panel_host
        is_panel_same_origin = host_ascii == panel_host
        if is_panel_same_origin and not trusted_same_origin:
            raise PluginPermissionError(
                "面板同源路径仅供显式标记 trusted_same_origin 的可信服务使用",
                details={"error_code": "same_origin_not_trusted"},
            )
        if spec.access == "public" and (is_panel_same_origin or trusted_same_origin):
            raise PluginPermissionError(
                "公开服务禁止挂载在面板同源路径",
                details={"error_code": "public_same_origin_forbidden"},
            )
        raw_prefix = str(rule.get("prefix") or "").strip()
        if not raw_prefix:
            raise PluginValidationError("path 入口策略缺少 prefix")
        base_prefix = normalize_path_prefix(
            raw_prefix,
            reject_panel_reserved=is_panel_same_origin or trusted_same_origin,
        )
        if spec.mode == "static":
            final_path = base_prefix
        else:
            joined = f"/{route_token}" if base_prefix == "/" else f"{base_prefix}/{route_token}"
            final_path = normalize_path_prefix(
                joined,
                reject_panel_reserved=is_panel_same_origin or trusted_same_origin,
            )
        return host_ascii, final_path, tls_binding

    if spec.entry.kind == "subdomain":
        raw_zone = str(rule.get("zone") or "").strip()
        if not raw_zone:
            raise PluginValidationError("subdomain 入口策略缺少 zone")
        zone = normalize_zone_ascii(raw_zone)
        if spec.mode == "static":
            custom_label = str(rule.get("label") or "").strip().lower()
            if custom_label:
                label = custom_label
            else:
                safe_plugin = plugin_id.lower().replace("_", "-")[:24].strip("-") or "svc"
                safe_svc = spec.name.lower().replace("_", "-")[:24].strip("-") or "app"
                label = f"{safe_plugin}-{safe_svc}"
        else:
            label = route_token
        host_ascii = normalize_host_ascii(f"{label}.{zone}")
        if host_ascii == panel_host and spec.access == "public":
            raise PluginPermissionError(
                "公开子域不得解析为面板主域名",
                details={"error_code": "public_same_origin_forbidden"},
            )
        raw_prefix = str(rule.get("prefix") or "/").strip() or "/"
        final_path = normalize_path_prefix(raw_prefix, reject_panel_reserved=(host_ascii == panel_host))
        return host_ascii, final_path, tls_binding

    if spec.entry.kind == "custom":
        raw_host = str(rule.get("host") or "").strip()
        if not raw_host:
            raise PluginValidationError("custom 入口策略缺少 host")
        host_ascii = normalize_host_ascii(raw_host)
        if host_ascii == panel_host:
            raise PluginPermissionError(
                "自定义域名不得占用面板主域名",
                details={"error_code": "reserved_host_conflict"},
            )
        raw_prefix = str(rule.get("prefix") or "/").strip() or "/"
        base_prefix = normalize_path_prefix(raw_prefix, reject_panel_reserved=False)
        if spec.mode == "static":
            final_path = base_prefix
        else:
            joined = f"/{route_token}" if base_prefix == "/" else f"{base_prefix}/{route_token}"
            final_path = normalize_path_prefix(joined, reject_panel_reserved=False)
        return host_ascii, final_path, tls_binding

    raise PluginValidationError(f"未知入口类型: {spec.entry.kind}")


def build_route_display_url(host_ascii: str, path_prefix: str) -> str:
    """构造仅用于展示的外部规范化访问 URL。"""
    suffix = "/" if path_prefix == "/" else f"{path_prefix}/"
    return f"{gateway_public_origin(host_ascii)}{suffix}"


def _validate_ttl_for_policy(policy: GatewayPolicy, spec: ServiceSpec, ttl_seconds: int) -> int:
    """核对请求租期是否在策略允许的最小/最大边界内。"""
    if type(ttl_seconds) is not int or isinstance(ttl_seconds, bool):
        raise PluginValidationError("ttl_seconds 必须是正整数")
    rule = _find_entry_rule(policy, spec)
    raw_min = rule.get("min_ttl_seconds", DEFAULT_MIN_TTL_SECONDS)
    raw_max = rule.get("max_ttl_seconds", DEFAULT_MAX_TTL_SECONDS)
    min_ttl = int(raw_min) if type(raw_min) is int and raw_min >= 1 else DEFAULT_MIN_TTL_SECONDS
    max_ttl = int(raw_max) if type(raw_max) is int and raw_max >= min_ttl else DEFAULT_MAX_TTL_SECONDS
    if not min_ttl <= ttl_seconds <= max_ttl:
        raise PluginValidationError(
            f"ttl_seconds 必须在 {min_ttl}..{max_ttl} 秒范围内",
            details={"error_code": "ttl_out_of_bounds"},
        )
    return ttl_seconds


def _route_to_payload(route: GatewayRoute, *, now: datetime | None = None) -> dict[str, object]:
    """把数据库路由对象序列化为 SDK ``Route`` 封闭映射。"""
    state = effective_route_state(route, now=now)
    return {
        "id": str(route.id),
        "version": int(route.version),
        "lease_id": str(route.lease_id) if route.lease_id else None,
        "expires_at": route.expires_at.isoformat() if route.expires_at else None,
        "url": build_route_display_url(route.namespace.host_ascii, route.path_prefix),
        "status": state,
        "revision": int(route.revision),
    }


def _verify_endpoint_for_route(
    *,
    endpoint: GatewayEndpoint | None,
    policy: GatewayPolicy,
    resource_id: str,
    now: datetime,
) -> GatewayEndpoint:
    """复核端点归属、资源匹配、未撤销、未过期与就绪状态。"""
    if endpoint is None or endpoint.policy_id != policy.id:
        raise PluginNotFoundError(
            "端点引用不存在或不属于当前服务策略",
            details={"error_code": "endpoint_not_found"},
        )
    if endpoint.resource_id != resource_id:
        raise PluginPermissionError(
            "端点绑定的资源与路由请求资源不一致",
            details={"error_code": "endpoint_resource_mismatch"},
        )
    if endpoint.revoked_at is not None:
        raise PluginConflictError(
            "端点已失效或已撤销，禁止绑定路由",
            details={"error_code": "endpoint_revoked"},
        )
    if endpoint.expires_at is not None and endpoint.expires_at <= now:
        raise PluginConflictError(
            "端点已过期，禁止绑定路由",
            details={"error_code": "endpoint_expired"},
        )
    if endpoint.readiness_state != "ready":
        raise PluginConflictError(
            "端点尚未完成就绪确认",
            details={"error_code": "endpoint_not_ready"},
        )
    return endpoint


def _current_ready_gateway_ids() -> list[str]:
    """冻结发布开始时处于就绪态的网关副本 ID 列表。"""
    return [wm.gateway_id for wm in list_ready_gateway_watermarks() if not wm.errors]


def register_route(command: GatewayRegisterRouteCommand) -> Route:
    """注册动态网关路由：按固定锁序核验策略、端点与入口冲突，并在同一事务追加修订变更。"""
    if command.resource_id.startswith(STATIC_RESOURCE_PREFIX):
        raise PluginValidationError("动态注册禁止使用内部静态资源保留前缀")
    try:
        endpoint_uuid = uuid.UUID(str(command.endpoint_id))
    except ValueError as exc:
        raise PluginNotFoundError(
            "endpoint_ref 格式非法",
            details={"error_code": "endpoint_not_found"},
        ) from exc

    digest_payload: dict[str, object] = {
        "service": command.service,
        "resource_id": command.resource_id,
        "endpoint_id": str(endpoint_uuid),
        "ttl_seconds": int(command.ttl_seconds),
    }

    def _execute(now: datetime) -> tuple[uuid.UUID, int, dict[str, object]]:
        # 严格按 Plugin -> Policy -> Endpoint -> Namespace -> Route -> Revision 加锁
        plugin = Plugin.objects.select_for_update().filter(name=command.plugin_id).first()
        if plugin is None or plugin.status != "enabled":
            raise PluginPermissionError(
                "插件未启用，无法注册网关路由",
                details={"error_code": "plugin_disabled"},
            )
        spec = _find_service_spec(plugin, command.service)
        if spec.mode != "dynamic":
            raise PluginValidationError(
                f"网关服务 {spec.name} 为 static 模式，禁止通过 SDK 动态注册",
                details={"error_code": "static_service_immutable"},
            )

        policy = (
            GatewayPolicy.objects.select_for_update()
            .filter(owner_plugin_id=command.plugin_id, service=command.service, enabled=True)
            .first()
        )
        if policy is None:
            raise PluginPermissionError(
                "网关服务尚未配置启用的管理员策略",
                details={"error_code": "policy_not_enabled"},
            )

        ttl = _validate_ttl_for_policy(policy, spec, command.ttl_seconds)

        raw_ep = GatewayEndpoint.objects.select_for_update().filter(id=endpoint_uuid).first()
        endpoint = _verify_endpoint_for_route(
            endpoint=raw_ep,
            policy=policy,
            resource_id=command.resource_id,
            now=now,
        )

        existing = (
            GatewayRoute.objects.select_for_update()
            .select_related("namespace")
            .filter(policy=policy, resource_id=command.resource_id)
            .first()
        )
        candidate_route_id = existing.id if existing is not None else uuid.uuid4()
        host_ascii, normalized_path, tls_binding = resolve_entry_allocation(
            plugin_id=command.plugin_id,
            spec=spec,
            policy=policy,
            route_id=candidate_route_id,
        )
        namespace = ensure_and_lock_namespace(host_ascii, tls_binding=tls_binding)

        if existing is not None:
            eff_state = effective_route_state(existing, now=now)
            if eff_state in {"pending", "active"}:
                raise PluginConflictError(
                    "同一服务资源已存在有效路由，禁止换键重复注册",
                    details={"error_code": "binding_exists"},
                )
            # 历史已撤销/过期路由重新注册：必须释放残留占用、递增版本并换发全新租约
            GatewayEntryClaim.objects.filter(route=existing).delete()
            assert_entry_path_available(namespace, normalized_path, exclude_route_id=existing.id)
            next_version = int(existing.version) + 1
            lease_id = uuid.uuid4()
            expires_at = now + timedelta(seconds=ttl)
            if endpoint.expires_at is not None and endpoint.expires_at < expires_at:
                expires_at = endpoint.expires_at

            existing.namespace = namespace
            existing.endpoint = endpoint
            existing.path_prefix = normalized_path
            existing.access = spec.access
            existing.protocols = list(spec.protocols)
            existing.version = next_version
            existing.lease_id = lease_id
            existing.expires_at = expires_at
            existing.state = "pending"
            existing.required_gateways = _current_ready_gateway_ids()
            existing.error_code = None

            change = append_gateway_change(
                kind="route_upserted",
                object_id=existing.id,
                object_version=next_version,
                payload={},
                now=now,
            )
            existing.revision = int(change.revision)
            existing.save()
            GatewayEntryClaim.objects.create(
                namespace=namespace,
                normalized_path=normalized_path,
                route=existing,
            )
            change.payload = {"route": serialize_route_for_sync(existing, now=now)}
            change.save(update_fields=["payload"])
            schedule_change_publish_on_commit(int(change.revision))
            return existing.id, next_version, _route_to_payload(existing, now=now)

        assert_entry_path_available(namespace, normalized_path)
        lease_id = uuid.uuid4()
        expires_at = now + timedelta(seconds=ttl)
        if endpoint.expires_at is not None and endpoint.expires_at < expires_at:
            expires_at = endpoint.expires_at

        change = append_gateway_change(
            kind="route_upserted",
            object_id=candidate_route_id,
            object_version=1,
            payload={},
            now=now,
        )
        route = GatewayRoute.objects.create(
            id=candidate_route_id,
            policy=policy,
            namespace=namespace,
            endpoint=endpoint,
            resource_id=command.resource_id,
            path_prefix=normalized_path,
            access=spec.access,
            protocols=list(spec.protocols),
            version=1,
            lease_id=lease_id,
            expires_at=expires_at,
            state="pending",
            revision=int(change.revision),
            required_gateways=_current_ready_gateway_ids(),
            error_code=None,
        )
        GatewayEntryClaim.objects.create(
            namespace=namespace,
            normalized_path=normalized_path,
            route=route,
        )
        change.payload = {"route": serialize_route_for_sync(route, now=now)}
        change.save(update_fields=["payload"])
        schedule_change_publish_on_commit(int(change.revision))
        return route.id, 1, _route_to_payload(route, now=now)

    _replayed, result_json = run_idempotent_mutation(
        owner_plugin_id=command.plugin_id,
        operation="register",
        key=command.idempotency_key,
        digest_payload=digest_payload,
        execute_in_tx=_execute,
    )
    return Route.from_mapping(result_json)


def update_route(command: GatewayUpdateRouteCommand) -> Route:
    """按期望版本替换路由绑定的端点并换发新租约，旧版本连接立即失效。"""
    try:
        route_uuid = uuid.UUID(str(command.route_id))
        endpoint_uuid = uuid.UUID(str(command.endpoint_id))
    except ValueError as exc:
        raise PluginNotFoundError(
            "路由或端点标识格式非法",
            details={"error_code": "route_not_found"},
        ) from exc

    digest_payload: dict[str, object] = {
        "route_id": str(route_uuid),
        "expected_version": int(command.expected_version),
        "endpoint_id": str(endpoint_uuid),
    }

    def _execute(now: datetime) -> tuple[uuid.UUID, int, dict[str, object]]:
        plugin = Plugin.objects.select_for_update().filter(name=command.plugin_id).first()
        if plugin is None or plugin.status != "enabled":
            raise PluginPermissionError(
                "插件未启用",
                details={"error_code": "plugin_disabled"},
            )
        route = (
            GatewayRoute.objects.select_for_update()
            .select_related("policy", "namespace", "endpoint")
            .filter(id=route_uuid, policy__owner_plugin_id=command.plugin_id)
            .first()
        )
        if route is None:
            raise PluginNotFoundError(
                "路由不存在",
                details={"error_code": "route_not_found"},
            )
        if route.resource_id.startswith(STATIC_RESOURCE_PREFIX):
            raise PluginValidationError(
                "静态服务路由禁止通过动态 update 修改",
                details={"error_code": "static_service_immutable"},
            )
        policy = GatewayPolicy.objects.select_for_update().get(id=route.policy_id)
        if not policy.enabled:
            raise PluginPermissionError(
                "网关服务策略已停用",
                details={"error_code": "policy_not_enabled"},
            )
        if int(route.version) != int(command.expected_version):
            raise PluginConflictError(
                "路由版本不匹配",
                details={"error_code": "stale_version"},
            )
        eff_state = effective_route_state(route, now=now)
        if eff_state in {"revoked", "expired"}:
            raise PluginConflictError(
                "路由已撤销或已过期，禁止更新",
                details={"error_code": "lease_expired"},
            )

        raw_ep = GatewayEndpoint.objects.select_for_update().filter(id=endpoint_uuid).first()
        new_endpoint = _verify_endpoint_for_route(
            endpoint=raw_ep,
            policy=policy,
            resource_id=route.resource_id,
            now=now,
        )

        next_version = int(route.version) + 1
        new_lease_id = uuid.uuid4()
        expires_at = route.expires_at
        if new_endpoint.expires_at is not None and (expires_at is None or new_endpoint.expires_at < expires_at):
            expires_at = new_endpoint.expires_at

        route.endpoint = new_endpoint
        route.version = next_version
        route.lease_id = new_lease_id
        route.expires_at = expires_at
        route.state = "pending"
        route.required_gateways = _current_ready_gateway_ids()
        route.error_code = None

        change = append_gateway_change(
            kind="route_upserted",
            object_id=route.id,
            object_version=next_version,
            payload={},
            now=now,
        )
        route.revision = int(change.revision)
        route.save()
        change.payload = {"route": serialize_route_for_sync(route, now=now)}
        change.save(update_fields=["payload"])
        schedule_change_publish_on_commit(int(change.revision))
        return route.id, next_version, _route_to_payload(route, now=now)

    _replayed, result_json = run_idempotent_mutation(
        owner_plugin_id=command.plugin_id,
        operation="update",
        key=command.idempotency_key,
        digest_payload=digest_payload,
        execute_in_tx=_execute,
    )
    return Route.from_mapping(result_json)


def renew_route(command: GatewayRenewRouteCommand) -> Route:
    """按期望版本与租约 ID 延长有效期；路由版本不变，已过期或撤销禁止续活。"""
    try:
        route_uuid = uuid.UUID(str(command.route_id))
        lease_uuid = uuid.UUID(str(command.lease_id))
    except ValueError as exc:
        raise PluginNotFoundError(
            "路由或租约标识格式非法",
            details={"error_code": "route_not_found"},
        ) from exc

    digest_payload: dict[str, object] = {
        "route_id": str(route_uuid),
        "expected_version": int(command.expected_version),
        "lease_id": str(lease_uuid),
        "ttl_seconds": int(command.ttl_seconds),
    }

    def _execute(now: datetime) -> tuple[uuid.UUID, int, dict[str, object]]:
        plugin = Plugin.objects.select_for_update().filter(name=command.plugin_id).first()
        if plugin is None or plugin.status != "enabled":
            raise PluginPermissionError(
                "插件未启用",
                details={"error_code": "plugin_disabled"},
            )
        route = (
            GatewayRoute.objects.select_for_update()
            .select_related("policy", "namespace", "endpoint")
            .filter(id=route_uuid, policy__owner_plugin_id=command.plugin_id)
            .first()
        )
        if route is None:
            raise PluginNotFoundError(
                "路由不存在",
                details={"error_code": "route_not_found"},
            )
        policy = GatewayPolicy.objects.select_for_update().get(id=route.policy_id)
        if not policy.enabled:
            raise PluginPermissionError(
                "网关服务策略已停用",
                details={"error_code": "policy_not_enabled"},
            )
        spec = _find_service_spec(plugin, policy.service)
        ttl = _validate_ttl_for_policy(policy, spec, command.ttl_seconds)

        eff_state = effective_route_state(route, now=now)
        if eff_state in {"revoked", "expired"}:
            if route.state not in {"revoked", "expired"}:
                GatewayEntryClaim.objects.filter(route=route).delete()
                route.state = "expired"
                route.save(update_fields=["state", "updated_at"])
            raise PluginConflictError(
                "租约已过期或已撤销，禁止续活",
                details={"error_code": "lease_expired"},
            )
        if int(route.version) != int(command.expected_version) or route.lease_id != lease_uuid:
            raise PluginConflictError(
                "路由版本或租约 ID 不匹配",
                details={"error_code": "stale_version"},
            )
        endpoint = GatewayEndpoint.objects.select_for_update().get(id=route.endpoint_id)
        if endpoint.revoked_at is not None or (endpoint.expires_at is not None and endpoint.expires_at <= now):
            raise PluginConflictError(
                "绑定端点已失效，禁止续期",
                details={"error_code": "endpoint_revoked"},
            )

        new_expires_at = now + timedelta(seconds=ttl)
        if endpoint.expires_at is not None and endpoint.expires_at < new_expires_at:
            new_expires_at = endpoint.expires_at

        route.expires_at = new_expires_at
        change = append_gateway_change(
            kind="route_upserted",
            object_id=route.id,
            object_version=int(route.version),
            payload={},
            now=now,
        )
        route.revision = int(change.revision)
        route.save(update_fields=["expires_at", "revision", "updated_at"])
        change.payload = {"route": serialize_route_for_sync(route, now=now)}
        change.save(update_fields=["payload"])
        schedule_change_publish_on_commit(int(change.revision))
        return route.id, int(route.version), _route_to_payload(route, now=now)

    _replayed, result_json = run_idempotent_mutation(
        owner_plugin_id=command.plugin_id,
        operation="renew",
        key=command.idempotency_key,
        digest_payload=digest_payload,
        execute_in_tx=_execute,
    )
    return Route.from_mapping(result_json)


def revoke_route(command: GatewayRevokeRouteCommand) -> Route:
    """按期望版本撤销路由并释放入口占用；迟到的旧版本撤销不会终止新实例。"""
    try:
        route_uuid = uuid.UUID(str(command.route_id))
    except ValueError as exc:
        raise PluginNotFoundError(
            "路由标识格式非法",
            details={"error_code": "route_not_found"},
        ) from exc

    digest_payload: dict[str, object] = {
        "route_id": str(route_uuid),
        "expected_version": int(command.expected_version),
    }

    def _execute(now: datetime) -> tuple[uuid.UUID, int, dict[str, object]]:
        route = (
            GatewayRoute.objects.select_for_update()
            .select_related("policy", "namespace", "endpoint")
            .filter(id=route_uuid, policy__owner_plugin_id=command.plugin_id)
            .first()
        )
        if route is None:
            raise PluginNotFoundError(
                "路由不存在",
                details={"error_code": "route_not_found"},
            )
        if int(route.version) != int(command.expected_version):
            raise PluginConflictError(
                "路由版本不匹配，禁止撤销其他代次实例",
                details={"error_code": "stale_version"},
            )
        if route.state == "revoked":
            return route.id, int(route.version), _route_to_payload(route, now=now)

        GatewayNamespace.objects.select_for_update().filter(id=route.namespace_id).first()
        GatewayEntryClaim.objects.filter(route=route).delete()
        route.state = "revoked"
        change = append_gateway_change(
            kind="route_revoked",
            object_id=route.id,
            object_version=int(route.version),
            payload={},
            now=now,
        )
        route.revision = int(change.revision)
        route.save(update_fields=["state", "revision", "updated_at"])
        change.payload = {
            "route_id": str(route.id),
            "version": int(route.version),
            "reason": "plugin_revoked",
            "route": serialize_route_for_sync(route, now=now),
        }
        change.save(update_fields=["payload"])
        schedule_change_publish_on_commit(int(change.revision))
        return route.id, int(route.version), _route_to_payload(route, now=now)

    _replayed, result_json = run_idempotent_mutation(
        owner_plugin_id=command.plugin_id,
        operation="revoke",
        key=command.idempotency_key,
        digest_payload=digest_payload,
        execute_in_tx=_execute,
    )
    return Route.from_mapping(result_json)


def compute_route_replica_progress(
    route: GatewayRoute,
    *,
    now: datetime | None = None,
    watermarks: tuple[GatewayReplicaWatermark, ...] | None = None,
) -> tuple[int, int, str]:
    """计算路由副本进度；同一次管理读取可复用同一份实时确认水位。"""
    current_now = now or timezone.now()
    eff_state = effective_route_state(route, now=current_now)
    if watermarks is None:
        watermarks = list_ready_gateway_watermarks()
    wm_by_gw = {wm.gateway_id: wm for wm in watermarks if not wm.errors}

    req_list = [str(g) for g in (route.required_gateways or []) if type(g) is str and g.strip()]
    live_targets = [g for g in req_list if g in wm_by_gw]
    if not live_targets:
        live_targets = list(wm_by_gw.keys())
    required_count = len(live_targets) if live_targets else (len(req_list) if req_list else 1)
    applied_count = sum(
        1
        for g in live_targets
        if g in wm_by_gw and wm_by_gw[g].applied_revision >= int(route.revision)
    )

    if eff_state in {"revoked", "expired", "failed"}:
        return applied_count, required_count, "unavailable"
    if route.endpoint.revoked_at is not None or (
        route.endpoint.expires_at is not None and route.endpoint.expires_at <= current_now
    ):
        return applied_count, required_count, "endpoint_revoked"
    if route.endpoint.transport == "node" and not is_node_connected_in_gateway(route.endpoint.node_uuid):
        return applied_count, required_count, "node_offline"
    if eff_state == "pending" or applied_count < required_count or not live_targets:
        return applied_count, required_count, "syncing"
    return applied_count, required_count, "ready"


def get_route_status(query: GatewayGetRouteStatusQuery) -> RouteStatus:
    """查询本插件拥有的单条路由状态与副本同步详情。"""
    try:
        route_uuid = uuid.UUID(str(query.route_id))
    except ValueError as exc:
        raise PluginNotFoundError(
            "路由不存在",
            details={"error_code": "route_not_found"},
        ) from exc

    now = timezone.now()
    route = (
        GatewayRoute.objects.select_related("policy", "namespace", "endpoint")
        .filter(id=route_uuid, policy__owner_plugin_id=query.plugin_id)
        .first()
    )
    if route is None:
        raise PluginNotFoundError(
            "路由不存在",
            details={"error_code": "route_not_found"},
        )
    eff_state = effective_route_state(route, now=now)
    applied_replicas, required_replicas, availability = compute_route_replica_progress(route, now=now)
    return RouteStatus(
        id=str(route.id),
        version=int(route.version),
        lease_id=str(route.lease_id) if route.lease_id else None,
        expires_at=route.expires_at.isoformat() if route.expires_at else None,
        url=build_route_display_url(route.namespace.host_ascii, route.path_prefix),
        status=eff_state,
        revision=int(route.revision),
        applied_replicas=applied_replicas,
        required_replicas=required_replicas,
        availability=availability,
        error_code=route.error_code,
    )


def normalize_subject_key(subject_id: str) -> str:
    """规范化授权撤销主体键（``*`` 代表资源整体撤权，其余规范化为 ``user:<id>`` 或显式前缀键）。"""
    cleaned = subject_id.strip()
    if cleaned == "*":
        return "*"
    if cleaned.startswith("user:"):
        uid_part = cleaned.removeprefix("user:").strip()
        if not uid_part:
            raise PluginValidationError("subject_id 用户标识不能为空")
        return f"user:{uid_part}"
    return f"user:{cleaned}"


def revoke_resource_access(command: GatewayRevokeAccessCommand) -> GrantEpoch:
    """提高本插件指定服务资源与主体的最低有效授权代次，触发活动流断连。"""
    subject_key = normalize_subject_key(command.subject_id)
    digest_payload: dict[str, object] = {
        "service": command.service,
        "resource_id": command.resource_id,
        "subject_key": subject_key,
    }

    def _execute(now: datetime) -> tuple[uuid.UUID, int, dict[str, object]]:
        policy = (
            GatewayPolicy.objects.select_for_update()
            .filter(owner_plugin_id=command.plugin_id, service=command.service)
            .first()
        )
        if policy is None:
            raise PluginNotFoundError(
                "网关服务策略不存在",
                details={"error_code": "policy_not_found"},
            )
        row = (
            GatewayGrantEpoch.objects.select_for_update()
            .filter(policy=policy, resource_id=command.resource_id, subject_key=subject_key)
            .first()
        )
        if row is None:
            row = GatewayGrantEpoch.objects.create(
                policy=policy,
                resource_id=command.resource_id,
                subject_key=subject_key,
                epoch=2,
            )
        else:
            row.epoch = int(row.epoch) + 1
            row.save(update_fields=["epoch", "updated_at"])

        change = append_gateway_change(
            kind="grant_revoked",
            object_id=row.id,
            object_version=int(row.epoch),
            payload={
                "grant_epoch": serialize_grant_epoch_for_sync(row),
                "subject_id": command.subject_id,
            },
            now=now,
        )
        schedule_change_publish_on_commit(int(change.revision))
        result = {
            "service": command.service,
            "resource_id": command.resource_id,
            "subject_id": command.subject_id,
            "epoch": int(row.epoch),
            "revision": int(change.revision),
        }
        return row.id, int(row.epoch), result

    _replayed, result_json = run_idempotent_mutation(
        owner_plugin_id=command.plugin_id,
        operation="revoke_access",
        key=command.idempotency_key,
        digest_payload=digest_payload,
        execute_in_tx=_execute,
    )
    return GrantEpoch.from_mapping(result_json)
