"""插件网关端点归属与解析服务：受管启动器证明登记、管理员授权目标解析与异步探活。"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import datetime
import ipaddress
import socket
import uuid

from django.db import transaction
from django.utils import timezone

from src.apps.core.host_process.models import DesiredProcessState, HostManagedProcess
from src.apps.core.runtime_control.models import RuntimePlacement
from src.apps.plugin.core.gateway_manifest import ServiceSpec, parse_services
from src.apps.plugin.models import (
    GatewayEndpoint,
    GatewayEntryClaim,
    GatewayPolicy,
    GatewayRoute,
    Plugin,
)
from src.apps.plugin.ports.gateway import (
    EndpointAttestation,
    GatewayResolveEndpointCommand,
)
from src.apps.plugin.services.gateway.changes import (
    append_gateway_change,
    schedule_change_publish_on_commit,
    serialize_endpoint_for_sync,
    serialize_policy_for_sync,
    serialize_route_for_sync,
)
from src.apps.plugin.services.gateway.repository import (
    normalize_host_ascii,
    run_idempotent_mutation,
)
from src.plugin_sdk.errors import (
    PluginConflictError,
    PluginNotFoundError,
    PluginPermissionError,
    PluginValidationError,
)
from src.plugin_sdk.gateway import (
    EndpointRef,
    GrantedTarget,
    ManagedTarget,
)
from src.util.logger import Log


GATEWAY_VERIFY_ENDPOINT_TASK_TYPE = "plugin.gateway.verify_endpoint"

_METADATA_DENY_NETWORKS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("fd00:ec2::/32"),
    ipaddress.ip_network("fe80::/10"),
)
_HOST_RESERVED_PORTS: frozenset[int] = frozenset({
    5432,   # PostgreSQL
    6379,   # Redis
    6041,   # TDengine REST
    8443,   # Gateway mTLS
    9443,   # Gateway Internal gRPC / Nginx internal TLS
})


def _deny_unauthorized_target() -> None:
    """统一拒绝未获授权的目标地址，不披露内部主机或端口是否存在。"""
    raise PluginPermissionError(
        "目标地址或端点未在已批准策略范围内",
        details={"error_code": "target_not_authorized"},
    )


def _find_service_spec(plugin: Plugin, service_name: str) -> ServiceSpec:
    """从插件已落库的清单中查找网关服务声明。"""
    manifest = plugin.manifest if isinstance(plugin.manifest, Mapping) else {}
    specs = parse_services(manifest.get("gateway_services"))
    for spec in specs:
        if spec.name == service_name:
            return spec
    raise PluginNotFoundError(
        f"插件 {plugin.name} 未声明网关服务: {service_name}",
        details={"error_code": "service_not_declared"},
    )


def _find_target_rule(policy: GatewayPolicy, binding: str) -> Mapping[str, object]:
    """在策略的 ``target_rules`` 中按绑定名精确查找规则。"""
    rules = policy.target_rules if isinstance(policy.target_rules, Sequence) else ()
    for rule in rules:
        if isinstance(rule, Mapping) and str(rule.get("binding") or "") == binding:
            return rule
    _deny_unauthorized_target()
    raise AssertionError("unreachable")


def _port_matches_rule(port: int, raw_ports: object) -> bool:
    """判断端口号是否命中策略允许的端口列表或闭区间（如 ``8080`` 或 ``"8000-8100"``）。"""
    if not isinstance(raw_ports, Sequence) or isinstance(raw_ports, (str, bytes)):
        return False
    for entry in raw_ports:
        if type(entry) is int and not isinstance(entry, bool):
            if port == entry:
                return True
        elif type(entry) is str and "-" in entry:
            left, _, right = entry.partition("-")
            if left.isdigit() and right.isdigit():
                low, high = int(left), int(right)
                if 1 <= low <= port <= high <= 65535:
                    return True
    return False


def _ip_matches_cidrs(
    addr: ipaddress.IPv4Address | ipaddress.IPv6Address,
    raw_cidrs: object,
) -> bool:
    """校验 IP 地址不在保留元数据网段且命中策略显式允许的 CIDR 集合。"""
    if addr.is_unspecified or addr.is_multicast:
        return False
    for blocked in _METADATA_DENY_NETWORKS:
        if addr in blocked:
            return False
    if not isinstance(raw_cidrs, Sequence) or isinstance(raw_cidrs, (str, bytes)):
        return False
    for item in raw_cidrs:
        if type(item) is not str or not item.strip():
            continue
        try:
            net = ipaddress.ip_network(item.strip(), strict=False)
        except ValueError:
            continue
        if addr.version == net.version and addr in net:
            return True
    return False


def _hostname_matches_allowed(host_ascii: str, raw_hosts: object) -> bool:
    """校验主机名命中策略允许的精确域名或泛子域（``*.example.internal``）。"""
    if not isinstance(raw_hosts, Sequence) or isinstance(raw_hosts, (str, bytes)):
        return False
    for item in raw_hosts:
        if type(item) is not str or not item.strip():
            continue
        pattern = item.strip().lower().rstrip(".")
        if pattern.startswith("*."):
            suffix = pattern[1:]  # ".example.internal"
            if host_ascii.endswith(suffix) and len(host_ascii) > len(suffix):
                return True
        elif host_ascii == pattern:
            return True
    return False


def _verify_runtime_placement(attestation: EndpointAttestation) -> None:
    """当资源关联 RuntimePlacement 时，交叉核验插件归属、实例、节点与当前版本。"""
    try:
        resource_uuid = uuid.UUID(attestation.resource_id)
    except ValueError:
        resource_uuid = None

    placement_qs = RuntimePlacement.objects.none()
    if resource_uuid is not None:
        placement_qs = RuntimePlacement.objects.filter(
            resource_id=resource_uuid,
            is_current=True,
        )

    requires_placement = (
        attestation.host_instance_id is not None
        or attestation.placement_version is not None
        or placement_qs.exists()
    )
    if not requires_placement:
        return
    if resource_uuid is None:
        raise PluginPermissionError(
            "RuntimePlacement 资源标识必须是合法 UUID",
            details={"error_code": "placement_mismatch"},
        )
    placement = placement_qs.first()
    if placement is None:
        raise PluginPermissionError(
            "未找到资源的当前活动 RuntimePlacement",
            details={"error_code": "placement_not_found"},
        )
    if placement.owner_plugin_id != attestation.owner_plugin_id:
        raise PluginPermissionError(
            "RuntimePlacement 归属插件不匹配",
            details={"error_code": "placement_owner_mismatch"},
        )
    if attestation.host_instance_id is not None and str(placement.host_instance_id) != attestation.host_instance_id:
        raise PluginPermissionError(
            "RuntimePlacement host_instance_id 不匹配",
            details={"error_code": "placement_host_mismatch"},
        )
    if attestation.placement_version is not None and int(placement.version) != int(attestation.placement_version):
        raise PluginConflictError(
            "RuntimePlacement 版本已过期",
            details={"error_code": "placement_version_stale"},
        )
    if attestation.node_uuid is not None and placement.node_uuid is not None:
        if str(placement.node_uuid) != str(uuid.UUID(attestation.node_uuid)):
            raise PluginPermissionError(
                "RuntimePlacement 节点归属不匹配",
                details={"error_code": "placement_node_mismatch"},
            )


def _endpoint_to_ref(endpoint: GatewayEndpoint) -> EndpointRef:
    """把数据库端点模型转换为 SDK EndpointRef。"""
    now = timezone.now()
    if endpoint.revoked_at is not None:
        status = "revoked"
    elif endpoint.expires_at is not None and endpoint.expires_at <= now:
        status = "expired"
    elif endpoint.readiness_state == "ready":
        status = "ready"
    else:
        status = "pending"
    return EndpointRef(
        id=str(endpoint.id),
        generation=int(endpoint.generation),
        expires_at=endpoint.expires_at.isoformat() if endpoint.expires_at else None,
        status=status,
    )


def bind_endpoint(attestation: EndpointAttestation) -> EndpointRef:
    """登记来自可信启动器（节点容器运行时或宿主进程监管器）的受管端点证明。"""
    if not isinstance(attestation, EndpointAttestation):
        raise PluginValidationError("端点证明必须是 EndpointAttestation 实例")

    binding_uuid = uuid.UUID(str(attestation.binding_ref))
    node_uuid_obj = uuid.UUID(str(attestation.node_uuid)) if attestation.node_uuid else None
    host_ascii = normalize_host_ascii(attestation.target_host)

    with transaction.atomic():
        now = timezone.now()
        plugin = Plugin.objects.select_for_update().filter(name=attestation.owner_plugin_id).first()
        if plugin is None or plugin.status != "enabled":
            raise PluginPermissionError(
                "所属插件不存在或未启用",
                details={"error_code": "plugin_disabled"},
            )
        spec = _find_service_spec(plugin, attestation.service)
        if spec.target.kind != attestation.transport or spec.target.binding != attestation.binding:
            raise PluginValidationError(
                "端点证明与插件服务声明的目标绑定不一致",
                details={"error_code": "target_binding_mismatch"},
            )

        policy = (
            GatewayPolicy.objects.select_for_update()
            .filter(owner_plugin_id=attestation.owner_plugin_id, service=attestation.service, enabled=True)
            .first()
        )
        if policy is None:
            raise PluginPermissionError(
                "网关服务尚未配置启用的管理员策略",
                details={"error_code": "policy_not_enabled"},
            )
        rule = _find_target_rule(policy, attestation.binding)
        if str(rule.get("proof_kind") or "") != "managed" or str(rule.get("transport") or "") != attestation.transport:
            _deny_unauthorized_target()

        if attestation.transport == "node" and node_uuid_obj is not None:
            node_scope = rule.get("node_scope", [])
            if isinstance(node_scope, Sequence) and not isinstance(node_scope, str):
                allowed_nodes = {str(n).strip() for n in node_scope if str(n).strip()}
                if "*" not in allowed_nodes and str(node_uuid_obj) not in allowed_nodes:
                    _deny_unauthorized_target()

        _verify_runtime_placement(attestation)

        existing = (
            GatewayEndpoint.objects.select_for_update()
            .filter(policy=policy, binding_ref=binding_uuid, generation=attestation.generation)
            .first()
        )
        if existing is not None:
            if existing.revoked_at is not None:
                raise PluginConflictError(
                    "该端点代次已撤销，禁止复活",
                    details={"error_code": "endpoint_generation_revoked"},
                )
            if (
                existing.instance_id != attestation.instance_id
                or existing.target_port != attestation.target_port
                or existing.resource_id != attestation.resource_id
            ):
                raise PluginConflictError(
                    "同代次端点证明参数冲突",
                    details={"error_code": "endpoint_attestation_conflict"},
                )
            return _endpoint_to_ref(existing)

        # 使同绑定旧代次自动失效
        stale_eps = list(
            GatewayEndpoint.objects.select_for_update().filter(
                policy=policy,
                binding_ref=binding_uuid,
                generation__lt=attestation.generation,
                revoked_at__isnull=True,
            )
        )
        for stale in stale_eps:
            _revoke_endpoint_and_routes_in_tx(stale, now=now)

        endpoint = GatewayEndpoint.objects.create(
            policy=policy,
            resource_id=attestation.resource_id,
            binding_name=attestation.binding,
            transport=attestation.transport,
            proof_kind="managed",
            node_uuid=node_uuid_obj,
            instance_id=attestation.instance_id,
            generation=attestation.generation,
            binding_ref=binding_uuid,
            scheme=attestation.scheme,
            target_host=host_ascii,
            target_port=int(attestation.target_port),
            readiness_state="ready",
            expires_at=attestation.expires_at,
        )
        change = append_gateway_change(
            kind="policy_upserted",
            object_id=policy.id,
            object_version=int(policy.version),
            payload={
                "policy": serialize_policy_for_sync(policy),
                "endpoint": serialize_endpoint_for_sync(endpoint),
            },
            now=now,
        )
        schedule_change_publish_on_commit(int(change.revision))
        return _endpoint_to_ref(endpoint)


def _revoke_endpoint_and_routes_in_tx(endpoint: GatewayEndpoint, *, now: datetime) -> int:
    """在当前事务内标记端点撤销、级联撤销关联活动路由并释放路径占用。"""
    if endpoint.revoked_at is None:
        endpoint.revoked_at = now
        endpoint.save(update_fields=["revoked_at", "updated_at"])
        ep_change = append_gateway_change(
            kind="endpoint_invalidated",
            object_id=endpoint.id,
            object_version=int(endpoint.generation),
            payload={"endpoint": serialize_endpoint_for_sync(endpoint)},
            now=now,
        )
        schedule_change_publish_on_commit(int(ep_change.revision))

    active_routes = list(
        GatewayRoute.objects.select_for_update()
        .select_related("policy", "namespace", "endpoint")
        .filter(endpoint=endpoint, state__in=["pending", "active"])
        .order_by("id")
    )
    for route in active_routes:
        GatewayEntryClaim.objects.filter(route=route).delete()
        route.state = "revoked"
        route.error_code = "endpoint_invalidated"
        rev_change = append_gateway_change(
            kind="route_revoked",
            object_id=route.id,
            object_version=int(route.version),
            payload={
                "route_id": str(route.id),
                "version": int(route.version),
                "endpoint_id": str(endpoint.id),
                "endpoint_generation": int(endpoint.generation),
                "reason": "endpoint_invalidated",
                "route": serialize_route_for_sync(route, now=now),
            },
            now=now,
        )
        route.revision = int(rev_change.revision)
        route.save(update_fields=["state", "error_code", "revision", "updated_at"])
        schedule_change_publish_on_commit(int(rev_change.revision))
    return len(active_routes)


def invalidate_endpoint(
    instance_id: str,
    generation: int | None = None,
    *,
    node_uuid: str | None = None,
) -> int:
    """使受管实例与对应代次的端点及活动路由立即失效（实例退出/端口释放前调用）。"""
    clean_instance = str(instance_id or "").strip()
    if not clean_instance:
        raise PluginValidationError("instance_id 不能为空")
    with transaction.atomic():
        now = timezone.now()
        qs = GatewayEndpoint.objects.select_for_update().select_related("policy").filter(
            instance_id=clean_instance,
            revoked_at__isnull=True,
        )
        if generation is not None:
            qs = qs.filter(generation__lte=int(generation))
        if node_uuid is not None:
            qs = qs.filter(node_uuid=uuid.UUID(str(node_uuid)))
        endpoints = list(qs.order_by("id"))
        count = 0
        for ep in endpoints:
            _revoke_endpoint_and_routes_in_tx(ep, now=now)
            count += 1
        return count


def resolve_endpoint(command: GatewayResolveEndpointCommand) -> EndpointRef:
    """为插件解析受管实例端点或管理员策略授权目标，签发不透明 EndpointRef。"""
    target = command.target
    if not isinstance(target, (ManagedTarget, GrantedTarget)):
        raise PluginValidationError("target 必须是 ManagedTarget 或 GrantedTarget")

    digest_payload: dict[str, object] = {
        "service": command.service,
        "resource_id": command.resource_id,
        "binding": command.binding,
        "target": target.to_payload(),
    }
    pending_verify_id: list[str] = []

    def _execute(now: datetime) -> tuple[uuid.UUID, int, dict[str, object]]:
        plugin = Plugin.objects.select_for_update().filter(name=command.plugin_id).first()
        if plugin is None or plugin.status != "enabled":
            raise PluginPermissionError(
                "插件未启用",
                details={"error_code": "plugin_disabled"},
            )
        spec = _find_service_spec(plugin, command.service)
        if spec.target.binding != command.binding:
            _deny_unauthorized_target()

        policy = (
            GatewayPolicy.objects.select_for_update()
            .filter(owner_plugin_id=command.plugin_id, service=command.service, enabled=True)
            .first()
        )
        if policy is None:
            raise PluginPermissionError(
                "网关服务策略未启用",
                details={"error_code": "policy_not_enabled"},
            )
        rule = _find_target_rule(policy, command.binding)
        rule_transport = str(rule.get("transport") or "")
        rule_proof = str(rule.get("proof_kind") or "")
        if rule_transport != spec.target.kind:
            _deny_unauthorized_target()

        if isinstance(target, ManagedTarget):
            if rule_proof != "managed":
                _deny_unauthorized_target()
            ep = (
                GatewayEndpoint.objects.select_for_update()
                .filter(
                    policy=policy,
                    resource_id=command.resource_id,
                    binding_name=command.binding,
                    proof_kind="managed",
                    instance_id=target.runtime_ref,
                    revoked_at__isnull=True,
                )
                .order_by("-generation")
                .first()
            )
            if ep is None:
                # 若是仅登记在 HostManagedProcess 但没有监管器预绑定句柄证明的自报端口进程，明确返回 endpoint_unverified
                proc_prefix = f"host-process:{command.plugin_id}:"
                proc_name = (
                    target.runtime_ref.removeprefix(proc_prefix)
                    if target.runtime_ref.startswith(proc_prefix)
                    else target.runtime_ref
                )
                has_unattested_proc = HostManagedProcess.objects.filter(
                    plugin_id=command.plugin_id,
                    process_name=proc_name,
                    enabled=True,
                    desired_state=DesiredProcessState.RUNNING,
                ).exists()
                if has_unattested_proc:
                    raise PluginPermissionError(
                        "托管进程缺少监管器预绑定监听句柄证明，仅凭 PID 或自报端口禁止自动授权",
                        details={"error_code": "endpoint_unverified"},
                    )
                _deny_unauthorized_target()
            if ep.expires_at is not None and ep.expires_at <= now:
                _deny_unauthorized_target()
            ref = _endpoint_to_ref(ep)
            return ep.id, int(ep.generation), {
                "id": ref.id,
                "generation": ref.generation,
                "expires_at": ref.expires_at,
                "status": ref.status,
            }

        # GrantedTarget 分支
        if rule_proof != "grant":
            _deny_unauthorized_target()
        transport = "node" if target.node_ref is not None else "direct"
        if transport != rule_transport:
            _deny_unauthorized_target()

        node_uuid_obj: uuid.UUID | None = None
        if transport == "node":
            try:
                node_uuid_obj = uuid.UUID(str(target.node_ref))
            except ValueError:
                _deny_unauthorized_target()
            node_scope = rule.get("node_scope", [])
            if not isinstance(node_scope, Sequence) or isinstance(node_scope, str):
                _deny_unauthorized_target()
            allowed_nodes = {str(n).strip() for n in node_scope if str(n).strip()}
            if "*" not in allowed_nodes and str(node_uuid_obj) not in allowed_nodes:
                _deny_unauthorized_target()
            from src.apps.node_manager.models import Node

            if not Node.objects.filter(uuid=node_uuid_obj).exists():
                _deny_unauthorized_target()

        port = int(target.port)
        if port in _HOST_RESERVED_PORTS and not bool(rule.get("allow_reserved_ports", False)):
            _deny_unauthorized_target()
        if not _port_matches_rule(port, rule.get("ports", [])):
            _deny_unauthorized_target()

        host_ascii = normalize_host_ascii(target.host)
        scheme = str(rule.get("scheme") or "http").strip().lower()
        if scheme not in {"http", "https"}:
            scheme = "http"

        try:
            ip_obj = ipaddress.ip_address(host_ascii)
        except ValueError:
            ip_obj = None

        if ip_obj is not None:
            if not _ip_matches_cidrs(ip_obj, rule.get("allowed_cidrs", [])):
                _deny_unauthorized_target()
            readiness = "ready"
        else:
            if not _hostname_matches_allowed(host_ascii, rule.get("allowed_hosts", [])):
                _deny_unauthorized_target()
            # 禁止在请求路径执行 DNS 解析或网络探测：转交有界 Worker 异步校验 CIDR
            readiness = "pending"

        binding_seed = f"{policy.id}:{command.binding}:{transport}:{node_uuid_obj}:{scheme}:{host_ascii}:{port}:{command.resource_id}"
        binding_uuid = uuid.uuid5(uuid.NAMESPACE_URL, binding_seed)
        latest = (
            GatewayEndpoint.objects.select_for_update()
            .filter(policy=policy, binding_ref=binding_uuid)
            .order_by("-generation")
            .first()
        )
        if latest is not None and latest.revoked_at is None and (
            latest.expires_at is None or latest.expires_at > now
        ) and latest.readiness_state != "failed":
            ep = latest
        else:
            next_gen = (int(latest.generation) + 1) if latest is not None else 1
            ep = GatewayEndpoint.objects.create(
                policy=policy,
                resource_id=command.resource_id,
                binding_name=command.binding,
                transport=transport,
                proof_kind="grant",
                node_uuid=node_uuid_obj,
                instance_id=f"grant:{binding_uuid}",
                generation=next_gen,
                binding_ref=binding_uuid,
                scheme=scheme,
                target_host=host_ascii,
                target_port=port,
                readiness_state=readiness,
                expires_at=None,
            )
            if readiness == "ready":
                change = append_gateway_change(
                    kind="policy_upserted",
                    object_id=policy.id,
                    object_version=int(policy.version),
                    payload={
                        "policy": serialize_policy_for_sync(policy),
                        "endpoint": serialize_endpoint_for_sync(ep),
                    },
                    now=now,
                )
                schedule_change_publish_on_commit(int(change.revision))

        if ep.readiness_state == "pending":
            pending_verify_id.append(str(ep.id))

        ref = _endpoint_to_ref(ep)
        return ep.id, int(ep.generation), {
            "id": ref.id,
            "generation": ref.generation,
            "expires_at": ref.expires_at,
            "status": ref.status,
        }

    def _after_commit(_saved: dict[str, object]) -> None:
        if not pending_verify_id:
            return
        from src.apps.workers.task_queue import TaskQueue

        ep_id = pending_verify_id[0]
        try:
            TaskQueue.enqueue(
                "default",
                GATEWAY_VERIFY_ENDPOINT_TASK_TYPE,
                {"endpoint_id": ep_id},
                idempotency_key=f"plugin-gw-verify-ep:{ep_id}",
            )
        except Exception as exc:
            Log.warning(f"[PluginGateway] 异步端点解析校验任务入队失败 endpoint={ep_id}: {exc}")

    _replayed, result_json = run_idempotent_mutation(
        owner_plugin_id=command.plugin_id,
        operation="resolve_endpoint",
        key=command.idempotency_key,
        digest_payload=digest_payload,
        execute_in_tx=_execute,
        on_committed=_after_commit,
    )
    return EndpointRef.from_mapping(result_json)


def verify_pending_endpoint(endpoint_id: str) -> bool:
    """在后台有界 Worker 中解析域名端点并核对所有解析结果均落在策略允许 CIDR 内。"""
    ep_uuid = uuid.UUID(str(endpoint_id))
    ep = GatewayEndpoint.objects.select_related("policy").filter(id=ep_uuid).first()
    if ep is None or ep.revoked_at is not None:
        return False
    if ep.readiness_state == "ready":
        return True

    rule: Mapping[str, object] | None = None
    for item in ep.policy.target_rules or []:
        if isinstance(item, Mapping) and str(item.get("binding") or "") == ep.binding_name:
            rule = item
            break
    if rule is None:
        GatewayEndpoint.objects.filter(id=ep_uuid).update(readiness_state="failed", updated_at=timezone.now())
        return False

    try:
        infos = socket.getaddrinfo(ep.target_host, ep.target_port, type=socket.SOCK_STREAM)
    except OSError:
        infos = []

    resolved_ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    for info in infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        try:
            resolved_ips.append(ipaddress.ip_address(str(sockaddr[0])))
        except ValueError:
            continue

    allowed_cidrs = rule.get("allowed_cidrs", [])
    all_allowed = bool(resolved_ips) and all(_ip_matches_cidrs(ip_addr, allowed_cidrs) for ip_addr in resolved_ips)

    with transaction.atomic():
        locked = GatewayEndpoint.objects.select_for_update().select_related("policy").filter(id=ep_uuid).first()
        if locked is None or locked.revoked_at is not None:
            return False
        now = timezone.now()
        if not all_allowed:
            locked.readiness_state = "failed"
            locked.save(update_fields=["readiness_state", "updated_at"])
            return False
        locked.readiness_state = "ready"
        locked.save(update_fields=["readiness_state", "updated_at"])
        change = append_gateway_change(
            kind="policy_upserted",
            object_id=locked.policy.id,
            object_version=int(locked.policy.version),
            payload={
                "policy": serialize_policy_for_sync(locked.policy),
                "endpoint": serialize_endpoint_for_sync(locked),
            },
            now=now,
        )
        schedule_change_publish_on_commit(int(change.revision))
        return True
