"""插件生命周期与网关静态服务对账联动：启用登记、禁用全撤、重启对账与数据清除保留墓碑。"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
import uuid

from django.db import transaction
from django.utils import timezone

from src.apps.plugin.core.gateway_manifest import ServiceSpec, parse_services
from src.apps.plugin.models import (
    GatewayEndpoint,
    GatewayEntryClaim,
    GatewayGrantEpoch,
    GatewayMutation,
    GatewayPolicy,
    GatewayRoute,
    Plugin,
)
from src.apps.plugin.services.gateway.changes import (
    append_gateway_change,
    effective_route_state,
    schedule_change_publish_on_commit,
    serialize_endpoint_for_sync,
    serialize_policy_for_sync,
    serialize_route_for_sync,
)
from src.apps.plugin.services.gateway.repository import (
    STATIC_RESOURCE_PREFIX,
    assert_entry_path_available,
    ensure_and_lock_namespace,
    normalize_host_ascii,
)
from src.apps.plugin.services.gateway.routes import (
    _current_ready_gateway_ids,
    resolve_entry_allocation,
)
from src.util.logger import Log


def static_resource_key(service_name: str) -> str:
    """生成固定服务专属的内部资源标识键。"""
    return f"{STATIC_RESOURCE_PREFIX}{service_name}"


def _resolve_static_endpoint_in_tx(
    *,
    policy: GatewayPolicy,
    spec: ServiceSpec,
    now,
) -> GatewayEndpoint | None:
    """在事务内为静态服务从管理员已批准的 ``target_rules`` 中匹配并生成端点记录。"""
    resource_id = static_resource_key(spec.name)
    rules = policy.target_rules if isinstance(policy.target_rules, Sequence) else ()
    matched_rule: Mapping[str, object] | None = None
    for item in rules:
        if (
            isinstance(item, Mapping)
            and str(item.get("binding") or "") == spec.target.binding
            and str(item.get("transport") or "") == spec.target.kind
        ):
            matched_rule = item
            break
    if matched_rule is None:
        return None

    proof_kind = str(matched_rule.get("proof_kind") or "grant")
    if proof_kind == "managed":
        return (
            GatewayEndpoint.objects.select_for_update()
            .filter(
                policy=policy,
                resource_id=resource_id,
                binding_name=spec.target.binding,
                proof_kind="managed",
                revoked_at__isnull=True,
                readiness_state="ready",
            )
            .order_by("-generation")
            .first()
        )

    raw_host = str(matched_rule.get("static_host") or "").strip()
    if not raw_host:
        hosts = matched_rule.get("allowed_hosts") or []
        if isinstance(hosts, Sequence) and not isinstance(hosts, str) and hosts:
            candidate = str(hosts[0]).strip()
            if candidate and not candidate.startswith("*."):
                raw_host = candidate
        if not raw_host:
            cidrs = matched_rule.get("allowed_cidrs") or []
            if isinstance(cidrs, Sequence) and not isinstance(cidrs, str) and cidrs:
                cidr_str = str(cidrs[0]).strip()
                if cidr_str.endswith("/32") or cidr_str.endswith("/128"):
                    raw_host = cidr_str.split("/", 1)[0]
    raw_port = matched_rule.get("static_port")
    if type(raw_port) is not int or isinstance(raw_port, bool):
        ports = matched_rule.get("ports") or []
        if isinstance(ports, Sequence) and not isinstance(ports, str) and ports and type(ports[0]) is int:
            raw_port = int(ports[0])
    if not raw_host or type(raw_port) is not int or not 1 <= raw_port <= 65535:
        return None

    node_uuid_obj: uuid.UUID | None = None
    if spec.target.kind == "node":
        raw_node = str(matched_rule.get("static_node_uuid") or "").strip()
        if not raw_node:
            scope = matched_rule.get("node_scope") or []
            if isinstance(scope, Sequence) and not isinstance(scope, str) and len(scope) == 1 and str(scope[0]) != "*":
                raw_node = str(scope[0]).strip()
        if not raw_node:
            return None
        try:
            node_uuid_obj = uuid.UUID(raw_node)
        except ValueError:
            return None

    scheme = str(matched_rule.get("scheme") or "http").strip().lower()
    if scheme not in {"http", "https"}:
        scheme = "http"
    host_ascii = normalize_host_ascii(raw_host)

    seed = f"static:{policy.id}:{spec.target.binding}:{spec.target.kind}:{node_uuid_obj}:{scheme}:{host_ascii}:{raw_port}:v{policy.version}"
    binding_uuid = uuid.uuid5(uuid.NAMESPACE_URL, seed)
    latest = (
        GatewayEndpoint.objects.select_for_update()
        .filter(policy=policy, binding_ref=binding_uuid, revoked_at__isnull=True)
        .order_by("-generation")
        .first()
    )
    if latest is not None:
        return latest

    ep = GatewayEndpoint.objects.create(
        policy=policy,
        resource_id=resource_id,
        binding_name=spec.target.binding,
        transport=spec.target.kind,
        proof_kind="grant",
        node_uuid=node_uuid_obj,
        instance_id=f"static:{policy.owner_plugin_id}:{spec.name}:v{policy.version}",
        generation=int(policy.version),
        binding_ref=binding_uuid,
        scheme=scheme,
        target_host=host_ascii,
        target_port=raw_port,
        readiness_state="ready",
        expires_at=None,
    )
    ep_change = append_gateway_change(
        kind="policy_upserted",
        object_id=policy.id,
        object_version=int(policy.version),
        payload={
            "policy": serialize_policy_for_sync(policy),
            "endpoint": serialize_endpoint_for_sync(ep),
        },
        now=now,
    )
    schedule_change_publish_on_commit(int(ep_change.revision))
    return ep


def reconcile_plugin_gateway_services(plugin_id: str, manifest: Mapping[str, object] | None = None) -> dict[str, int]:
    """在插件启用、策略变更或宿主重启时按清单与策略对账固定服务入口，并清理已删除服务的残留路由。"""
    with transaction.atomic():
        now = timezone.now()
        plugin = Plugin.objects.select_for_update().filter(name=plugin_id).first()
        if plugin is None or plugin.status != "enabled":
            revoked = revoke_all_routes_for_plugin_in_tx(plugin_id, reason="plugin_not_enabled", now=now)
            return {"upserted_static": 0, "revoked": revoked}

        raw_manifest = manifest if isinstance(manifest, Mapping) else (plugin.manifest if isinstance(plugin.manifest, Mapping) else {})
        specs = parse_services(raw_manifest.get("gateway_services"))
        spec_by_name = {spec.name: spec for spec in specs}

        revoked_count = 0
        # 撤销清单中已移除服务的遗留路由
        orphan_routes = list(
            GatewayRoute.objects.select_for_update()
            .select_related("policy", "namespace", "endpoint")
            .filter(policy__owner_plugin_id=plugin_id, state__in=["pending", "active"])
            .exclude(policy__service__in=list(spec_by_name.keys()))
            .order_by("id")
        )
        for route in orphan_routes:
            GatewayEntryClaim.objects.filter(route=route).delete()
            route.state = "revoked"
            route.error_code = "service_undeclared"
            chg = append_gateway_change(
                kind="route_revoked",
                object_id=route.id,
                object_version=int(route.version),
                payload={
                    "route_id": str(route.id),
                    "version": int(route.version),
                    "reason": "service_undeclared",
                    "route": serialize_route_for_sync(route, now=now),
                },
                now=now,
            )
            route.revision = int(chg.revision)
            route.save(update_fields=["state", "error_code", "revision", "updated_at"])
            schedule_change_publish_on_commit(int(chg.revision))
            revoked_count += 1

        upserted_static = 0
        for spec in specs:
            if spec.mode != "static":
                continue
            policy = (
                GatewayPolicy.objects.select_for_update()
                .filter(owner_plugin_id=plugin_id, service=spec.name, enabled=True)
                .first()
            )
            resource_id = static_resource_key(spec.name)
            existing = (
                GatewayRoute.objects.select_for_update()
                .select_related("policy", "namespace", "endpoint")
                .filter(policy__owner_plugin_id=plugin_id, policy__service=spec.name, resource_id=resource_id)
                .first()
            )
            if policy is None:
                if existing is not None and existing.state in {"pending", "active"}:
                    GatewayEntryClaim.objects.filter(route=existing).delete()
                    existing.state = "revoked"
                    existing.error_code = "policy_disabled"
                    chg = append_gateway_change(
                        kind="route_revoked",
                        object_id=existing.id,
                        object_version=int(existing.version),
                        payload={
                            "route_id": str(existing.id),
                            "version": int(existing.version),
                            "reason": "policy_disabled",
                            "route": serialize_route_for_sync(existing, now=now),
                        },
                        now=now,
                    )
                    existing.revision = int(chg.revision)
                    existing.save(update_fields=["state", "error_code", "revision", "updated_at"])
                    schedule_change_publish_on_commit(int(chg.revision))
                    revoked_count += 1
                continue

            endpoint = _resolve_static_endpoint_in_tx(policy=policy, spec=spec, now=now)
            if endpoint is None:
                continue

            route_id = existing.id if existing is not None else uuid.uuid4()
            try:
                host_ascii, normalized_path, tls_binding = resolve_entry_allocation(
                    plugin_id=plugin_id,
                    spec=spec,
                    policy=policy,
                    route_id=route_id,
                )
                namespace = ensure_and_lock_namespace(host_ascii, tls_binding=tls_binding)
                assert_entry_path_available(
                    namespace,
                    normalized_path,
                    exclude_route_id=existing.id if existing is not None else None,
                )
            except Exception as exc:
                Log.warning(f"[PluginGateway] 静态服务 {plugin_id}/{spec.name} 入口对账失败: {exc}")
                if existing is not None and existing.state in {"pending", "active"}:
                    GatewayEntryClaim.objects.filter(route=existing).delete()
                    existing.state = "failed"
                    existing.error_code = "static_entry_invalid"
                    chg = append_gateway_change(
                        kind="route_revoked",
                        object_id=existing.id,
                        object_version=int(existing.version),
                        payload={
                            "route_id": str(existing.id),
                            "version": int(existing.version),
                            "reason": "static_entry_invalid",
                            "route": serialize_route_for_sync(existing, now=now),
                        },
                        now=now,
                    )
                    existing.revision = int(chg.revision)
                    existing.save(update_fields=["state", "error_code", "revision", "updated_at"])
                    schedule_change_publish_on_commit(int(chg.revision))
                continue

            if existing is not None:
                eff_state = effective_route_state(existing, now=now)
                same_binding = (
                    eff_state in {"pending", "active"}
                    and existing.namespace_id == namespace.id
                    and existing.endpoint_id == endpoint.id
                    and existing.path_prefix == normalized_path
                    and existing.access == spec.access
                    and list(existing.protocols or []) == list(spec.protocols)
                )
                if same_binding:
                    continue
                GatewayEntryClaim.objects.filter(route=existing).delete()
                next_ver = int(existing.version) + 1
                existing.namespace = namespace
                existing.endpoint = endpoint
                existing.path_prefix = normalized_path
                existing.access = spec.access
                existing.protocols = list(spec.protocols)
                existing.version = next_ver
                existing.lease_id = None
                existing.expires_at = None
                existing.state = "pending"
                existing.required_gateways = _current_ready_gateway_ids()
                existing.error_code = None
                chg = append_gateway_change(
                    kind="route_upserted",
                    object_id=existing.id,
                    object_version=next_ver,
                    payload={},
                    now=now,
                )
                existing.revision = int(chg.revision)
                existing.save()
                GatewayEntryClaim.objects.create(
                    namespace=namespace,
                    normalized_path=normalized_path,
                    route=existing,
                )
                chg.payload = {"route": serialize_route_for_sync(existing, now=now)}
                chg.save(update_fields=["payload"])
                schedule_change_publish_on_commit(int(chg.revision))
                upserted_static += 1
            else:
                chg = append_gateway_change(
                    kind="route_upserted",
                    object_id=route_id,
                    object_version=1,
                    payload={},
                    now=now,
                )
                created = GatewayRoute.objects.create(
                    id=route_id,
                    policy=policy,
                    namespace=namespace,
                    endpoint=endpoint,
                    resource_id=resource_id,
                    path_prefix=normalized_path,
                    access=spec.access,
                    protocols=list(spec.protocols),
                    version=1,
                    lease_id=None,
                    expires_at=None,
                    state="pending",
                    revision=int(chg.revision),
                    required_gateways=_current_ready_gateway_ids(),
                    error_code=None,
                )
                GatewayEntryClaim.objects.create(
                    namespace=namespace,
                    normalized_path=normalized_path,
                    route=created,
                )
                chg.payload = {"route": serialize_route_for_sync(created, now=now)}
                chg.save(update_fields=["payload"])
                schedule_change_publish_on_commit(int(chg.revision))
                upserted_static += 1

        return {"upserted_static": upserted_static, "revoked": revoked_count}


def revoke_all_routes_for_plugin_in_tx(
    plugin_id: str,
    *,
    reason: str = "plugin_disabled",
    now=None,
) -> int:
    """在当前事务内先撤销插件全部活动路由与受管端点，再释放入口路径占用。"""
    current_now = now or timezone.now()
    routes = list(
        GatewayRoute.objects.select_for_update()
        .select_related("policy", "namespace", "endpoint")
        .filter(policy__owner_plugin_id=plugin_id)
        .exclude(state="revoked")
        .order_by("id")
    )
    revoked_count = 0
    for route in routes:
        GatewayEntryClaim.objects.filter(route=route).delete()
        route.state = "revoked"
        route.error_code = reason
        chg = append_gateway_change(
            kind="route_revoked",
            object_id=route.id,
            object_version=int(route.version),
            payload={
                "route_id": str(route.id),
                "version": int(route.version),
                "reason": reason,
                "route": serialize_route_for_sync(route, now=current_now),
            },
            now=current_now,
        )
        route.revision = int(chg.revision)
        route.save(update_fields=["state", "error_code", "revision", "updated_at"])
        schedule_change_publish_on_commit(int(chg.revision))
        revoked_count += 1

    endpoints = list(
        GatewayEndpoint.objects.select_for_update()
        .select_related("policy")
        .filter(policy__owner_plugin_id=plugin_id, revoked_at__isnull=True)
        .order_by("id")
    )
    for ep in endpoints:
        ep.revoked_at = current_now
        ep.save(update_fields=["revoked_at", "updated_at"])
        ep_chg = append_gateway_change(
            kind="endpoint_invalidated",
            object_id=ep.id,
            object_version=int(ep.generation),
            payload={"endpoint": serialize_endpoint_for_sync(ep)},
            now=current_now,
        )
        schedule_change_publish_on_commit(int(ep_chg.revision))

    return revoked_count


def revoke_all_routes_for_plugin(plugin_id: str, *, reason: str = "plugin_disabled") -> int:
    """禁用或卸载插件时，在独立事务中撤销该插件的全部网关入口与端点。"""
    with transaction.atomic():
        return revoke_all_routes_for_plugin_in_tx(plugin_id, reason=reason)


def purge_plugin_gateway_data(plugin_id: str) -> dict[str, int]:
    """插件清除数据时：先撤销全部入口并保留 ``GatewayChange`` 撤销墓碑记录直至同步回收周期结束。"""
    with transaction.atomic():
        now = timezone.now()
        revoked = revoke_all_routes_for_plugin_in_tx(plugin_id, reason="plugin_data_purged", now=now)
        deleted_mutations, _ = GatewayMutation.objects.filter(owner_plugin_id=plugin_id).delete()
        # 提升资源整体授权代次使任何剩余浏览器会话立即失效；保留 GatewayChange 墓碑记录供网关副本同步
        policies = list(GatewayPolicy.objects.select_for_update().filter(owner_plugin_id=plugin_id))
        for policy in policies:
            row, created = GatewayGrantEpoch.objects.get_or_create(
                policy=policy,
                resource_id="*",
                subject_key="*",
                defaults={"epoch": 2},
            )
            if not created:
                row.epoch = int(row.epoch) + 1
                row.save(update_fields=["epoch", "updated_at"])
            chg = append_gateway_change(
                kind="grant_revoked",
                object_id=row.id,
                object_version=int(row.epoch),
                payload={
                    "grant_epoch": {
                        "policy_id": str(policy.id),
                        "owner_plugin_id": policy.owner_plugin_id,
                        "service": policy.service,
                        "resource_id": "*",
                        "subject_key": "*",
                        "epoch": int(row.epoch),
                    },
                    "subject_id": "*",
                },
                now=now,
            )
            schedule_change_publish_on_commit(int(chg.revision))
        return {"revoked_routes": revoked, "deleted_mutations": deleted_mutations}
