"""插件网关端点归属与解析测试（Task 03）：受管证明、RuntimePlacement 核验、supervisor 预绑定与自报端口拒绝。"""
from __future__ import annotations

from pathlib import Path
import subprocess
import uuid
import pytest

from src.apps.core.host_process.models import DesiredProcessState, HostManagedProcess, HostRuntimePackage
from src.apps.core.host_process.supervisor import HostProcessSupervisor
from src.apps.core.runtime_control.models import (
    RuntimeHost,
    RuntimeHostKind,
    RuntimeHostStatus,
    RuntimePlacement,
    RuntimePool,
    RuntimePoolTargetKind,
    RuntimeSecurityMode,
    RuntimeStorageMode,
)
from src.apps.node_manager.models import Node
from src.apps.plugin.models import GatewayEndpoint, GatewayPolicy, GatewayRoute, Plugin
from src.apps.plugin.ports.gateway import (
    EndpointAttestation,
    GatewayRegisterRouteCommand,
    GatewayResolveEndpointCommand,
)
from src.apps.plugin.services.gateway.endpoints import (
    bind_endpoint,
    invalidate_endpoint,
    resolve_endpoint,
)
from src.apps.plugin.services.gateway.routes import register_route
from src.plugin_sdk.errors import PluginConflictError, PluginPermissionError
from src.plugin_sdk.gateway import GrantedTarget, ManagedTarget


def _seed_plugin_and_policy(
    plugin_id: str,
    *,
    transport: str = "direct",
    proof_kind: str = "managed",
    binding: str = "owned_ep",
    target_rule_extra: dict[str, object] | None = None,
) -> tuple[Plugin, GatewayPolicy]:
    """创建测试插件及其已启用的网关策略。"""
    plugin = Plugin.objects.create(
        name=plugin_id,
        version="1.0.0",
        api_version=2,
        status="enabled",
        directory_name=plugin_id,
        manifest={
            "id": plugin_id,
            "name": plugin_id,
            "version": "1.0.0",
            "api_version": 2,
            "sdk_version": "^4.0",
            "gateway_services": [
                {
                    "name": "preview",
                    "mode": "dynamic",
                    "protocols": ["http", "websocket"],
                    "access": "login",
                    "entry": {"kind": "subdomain", "binding": "apps_zone"},
                    "target": {"kind": transport, "binding": binding},
                }
            ],
        },
    )
    rule: dict[str, object] = {
        "binding": binding,
        "transport": transport,
        "proof_kind": proof_kind,
        "scheme": "http",
        "node_scope": ["*"] if transport == "node" else [],
        "allowed_cidrs": ["127.0.0.1/32"],
        "ports": [8080, "18000-18999"],
        "allowed_hosts": [],
    }
    if target_rule_extra:
        rule.update(target_rule_extra)
    policy = GatewayPolicy.objects.create(
        owner_plugin_id=plugin_id,
        service="preview",
        version=1,
        entry_rules=[{"kind": "subdomain", "binding": "apps_zone", "zone": "apps.example.test", "prefix": "/"}],
        target_rules=[rule],
        allow_public=False,
        outage_mode="deny",
        enabled=True,
    )
    return plugin, policy


@pytest.mark.django_db
def test_bind_endpoint_cross_checks_runtime_placement_and_invalidates_routes() -> None:
    """验证受管容器端点交叉核对 RuntimePlacement 归属、实例、版本，并在销毁时级联撤销路由。"""
    node_uuid = str(uuid.uuid4())
    _seed_plugin_and_policy("ep_owner_a", transport="node", proof_kind="managed")
    _seed_plugin_and_policy("ep_owner_b", transport="node", proof_kind="managed")

    node_obj = Node.objects.create(
        uuid=uuid.UUID(node_uuid),
        name="ep-test-node",
        token_hash="token-hash-test",
    )
    pool = RuntimePool.objects.create(
        name=f"pool-{uuid.uuid4().hex[:8]}",
        target_kind=RuntimePoolTargetKind.FIXED_NODE,
        fixed_node=node_obj,
        architectures=["x86_64"],
        security_mode=RuntimeSecurityMode.TRUSTED_SINGLE_TENANT,
        storage_mode=RuntimeStorageMode.NODE_LOCAL,
        enabled=True,
    )
    host_inst_id = uuid.uuid4()
    host = RuntimeHost.objects.create(
        display_name="Test Runtime Host",
        host_kind=RuntimeHostKind.NODE,
        node=node_obj,
        host_instance_id=host_inst_id,
        architecture="x86_64",
        control_endpoint_ref=f"runtime-control://{host_inst_id}",
        tunnel_endpoint_ref=f"runtime-tunnel://{host_inst_id}",
        status=RuntimeHostStatus.READY,
    )
    res_uuid = str(uuid.uuid4())
    RuntimePlacement.objects.create(
        resource_id=uuid.UUID(res_uuid),
        owner_plugin_id="ep_owner_a",
        pool=pool,
        host=host,
        target_kind="fixed_node",
        node_uuid=uuid.UUID(node_uuid),
        host_instance_id=host_inst_id,
        architecture="x86_64",
        storage_mode="node_local",
        storage_location_ref=f"resource-volume://{res_uuid}",
        image_digest="sha256:" + "a" * 64,
        security_profile_version=1,
        proxy_endpoint_ref=f"runtime-endpoint://{res_uuid}",
        version=3,
        is_current=True,
    )

    binding_ref = str(uuid.uuid4())
    # 跨插件伪造归属必须被拒绝
    with pytest.raises(PluginPermissionError):
        bind_endpoint(
            EndpointAttestation(
                owner_plugin_id="ep_owner_b",
                service="preview",
                resource_id=res_uuid,
                binding="owned_ep",
                transport="node",
                node_uuid=node_uuid,
                instance_id="container-immutable-1",
                generation=1,
                binding_ref=binding_ref,
                target_port=18080,
                host_instance_id=str(host_inst_id),
                placement_version=3,
            )
        )

    # 过期 placement_version 必须被拒绝
    with pytest.raises(PluginConflictError):
        bind_endpoint(
            EndpointAttestation(
                owner_plugin_id="ep_owner_a",
                service="preview",
                resource_id=res_uuid,
                binding="owned_ep",
                transport="node",
                node_uuid=node_uuid,
                instance_id="container-immutable-1",
                generation=1,
                binding_ref=binding_ref,
                target_port=18080,
                host_instance_id=str(host_inst_id),
                placement_version=2,
            )
        )

    ep_ref = bind_endpoint(
        EndpointAttestation(
            owner_plugin_id="ep_owner_a",
            service="preview",
            resource_id=res_uuid,
            binding="owned_ep",
            transport="node",
            node_uuid=node_uuid,
            instance_id="container-immutable-1",
            generation=1,
            binding_ref=binding_ref,
            target_port=18080,
            host_instance_id=str(host_inst_id),
            placement_version=3,
        )
    )
    resolved = resolve_endpoint(
        GatewayResolveEndpointCommand(
            plugin_id="ep_owner_a",
            service="preview",
            resource_id=res_uuid,
            binding="owned_ep",
            target=ManagedTarget(runtime_ref="container-immutable-1", port_name="http"),
            idempotency_key="resolve-c1",
        )
    )
    assert resolved.id == ep_ref.id

    route = register_route(
        GatewayRegisterRouteCommand(
            plugin_id="ep_owner_a",
            service="preview",
            resource_id=res_uuid,
            endpoint_id=resolved.id,
            ttl_seconds=120,
            idempotency_key="reg-c1",
        )
    )
    assert GatewayRoute.objects.get(id=route.id).state == "pending"

    # 容器销毁：先标记端点失效并级联撤销关联路由
    invalidated = invalidate_endpoint("container-immutable-1", 1, node_uuid=node_uuid)
    assert invalidated == 1
    assert GatewayEndpoint.objects.get(id=resolved.id).revoked_at is not None
    assert GatewayRoute.objects.get(id=route.id).state == "revoked"


@pytest.mark.django_db
def test_unprebound_managed_process_returns_endpoint_unverified_and_supervisor_prebind_lifecycle(tmp_path: Path) -> None:
    """验证无预绑定句柄的托管进程返回 endpoint_unverified；supervisor 预绑定启动登记、退出前先撤销。"""
    _seed_plugin_and_policy("ep_proc_plugin", transport="direct", proof_kind="managed")
    rt_root = tmp_path / "rt"
    exe = rt_root / "ep_proc_plugin" / "packages" / "runner" / "1.0.0" / "runner.sh"
    exe.parent.mkdir(parents=True)
    exe.write_text("#!/bin/sh\nsleep 5\n", encoding="utf-8")
    exe.chmod(0o755)
    import hashlib

    sha = hashlib.sha256(exe.read_bytes()).hexdigest()
    pkg = HostRuntimePackage.objects.create(
        plugin_id="ep_proc_plugin",
        name="runner",
        version="1.0.0",
        arch="arm64",
        install_dir=str(exe.parent),
        archive_sha256=sha,
        manifest_sha256=sha,
        file_hashes={"runner.sh": sha},
        executables=["runner.sh"],
        verified=True,
    )
    proc = HostManagedProcess.objects.create(
        plugin_id="ep_proc_plugin",
        process_name="self-port-worker",
        runtime_package=pkg,
        executable_relpath="runner.sh",
        executable_sha256=sha,
        desired_state=DesiredProcessState.RUNNING,
        desired_generation=1,
        enabled=True,
    )

    with pytest.raises(PluginPermissionError) as exc_info:
        resolve_endpoint(
            GatewayResolveEndpointCommand(
                plugin_id="ep_proc_plugin",
                service="preview",
                resource_id="r-proc",
                binding="owned_ep",
                target=ManagedTarget(runtime_ref="self-port-worker", port_name="http"),
                idempotency_key="resolve-unverified",
            )
        )
    assert exc_info.value.details.get("error_code") == "endpoint_unverified"

    # 配置网关预绑定环境后由 supervisor 预分配监听套接字并按顺序上报绑定/失效
    proc.env = {
        "TENON_GATEWAY_SERVICE": "preview",
        "TENON_GATEWAY_BINDING": "owned_ep",
        "TENON_GATEWAY_RESOURCE_ID": "r-prebound",
        "TENON_GATEWAY_PORT_NAME": "http",
    }
    proc.env_whitelist = [
        "TENON_GATEWAY_SERVICE",
        "TENON_GATEWAY_BINDING",
        "TENON_GATEWAY_RESOURCE_ID",
        "TENON_GATEWAY_PORT_NAME",
        "TENON_PREBOUND_FD",
        "TENON_PREBOUND_PORT",
        "TENON_PREBOUND_PORT_NAME",
        "TENON_GATEWAY_INSTANCE_ID",
    ]
    proc.save()

    events_order: list[str] = []

    class _FakeChild:
        pid = 42424

        def __init__(self) -> None:
            self.stdout = None
            self.stderr = None
            self._terminated = False

        def poll(self):
            return 0 if self._terminated else None

        def terminate(self) -> None:
            events_order.append("process_terminate")
            self._terminated = True

        def wait(self, timeout: float = 1.0) -> int:
            self._terminated = True
            return 0

    def _fake_popen(_cmd, **kwargs):
        assert "pass_fds" in kwargs
        events_order.append("process_spawn")
        return _FakeChild()  # type: ignore[return-value]

    def _on_bind(attestation):
        events_order.append("endpoint_bind")
        return bind_endpoint(attestation)

    def _on_invalidate(inst_id: str, gen: int):
        events_order.append("endpoint_invalidate")
        return invalidate_endpoint(inst_id, gen)

    class _AlwaysLock:
        def acquire(self) -> bool:
            return True

        def refresh(self) -> bool:
            return True

        def release(self) -> None:
            return None

    sup = HostProcessSupervisor(
        runtime_root=rt_root,
        leader_lock=_AlwaysLock(),  # type: ignore[arg-type]
        popen_factory=_fake_popen,
        require_env_flag=False,
        endpoint_binder=_on_bind,
        endpoint_invalidator=_on_invalidate,
    )
    sup._leader_acquired = True
    sup.reconcile_once()
    assert events_order == ["process_spawn", "endpoint_bind"]

    ep = GatewayEndpoint.objects.filter(policy__owner_plugin_id="ep_proc_plugin", resource_id="r-prebound").first()
    assert ep is not None
    assert ep.revoked_at is None

    proc.desired_state = DesiredProcessState.STOPPED
    proc.save()
    sup.reconcile_once()
    # 必须先使端点失效，再终止进程释放端口
    assert events_order == ["process_spawn", "endpoint_bind", "endpoint_invalidate", "process_terminate"]
    ep.refresh_from_db()
    assert ep.revoked_at is not None


@pytest.mark.django_db
def test_granted_target_blocks_unauthorized_hosts_ports_and_handles_async_dns() -> None:
    """验证管理员授权目标拒绝越界地址/宿主保留端口，域名目标返回 pending 禁止同步探测。"""
    _seed_plugin_and_policy(
        "ep_grant_plugin",
        transport="direct",
        proof_kind="grant",
        binding="ext_grant",
        target_rule_extra={
            "allowed_cidrs": ["10.20.30.0/24"],
            "ports": [8080],
            "allowed_hosts": ["svc.internal.test"],
        },
    )

    ok_ip = resolve_endpoint(
        GatewayResolveEndpointCommand(
            plugin_id="ep_grant_plugin",
            service="preview",
            resource_id="r-ip",
            binding="ext_grant",
            target=GrantedTarget(host="10.20.30.15", port=8080),
            idempotency_key="grant-ip-1",
        )
    )
    assert ok_ip.status == "ready"

    # 域名目标不阻塞同步解析，先返回 pending，此时直接 register 返回 endpoint_not_ready
    pending_dns = resolve_endpoint(
        GatewayResolveEndpointCommand(
            plugin_id="ep_grant_plugin",
            service="preview",
            resource_id="r-dns",
            binding="ext_grant",
            target=GrantedTarget(host="svc.internal.test", port=8080),
            idempotency_key="grant-dns-1",
        )
    )
    assert pending_dns.status == "pending"
    with pytest.raises(PluginConflictError) as not_ready_exc:
        register_route(
            GatewayRegisterRouteCommand(
                plugin_id="ep_grant_plugin",
                service="preview",
                resource_id="r-dns",
                endpoint_id=pending_dns.id,
                ttl_seconds=60,
                idempotency_key="reg-dns-1",
            )
        )
    assert not_ready_exc.value.details.get("error_code") == "endpoint_not_ready"

    # 越界网段、云元数据地址与保留端口统一拒绝
    for bad_host, bad_port in [("192.168.1.9", 8080), ("169.254.169.254", 8080), ("10.20.30.15", 6379)]:
        with pytest.raises(PluginPermissionError) as deny_exc:
            resolve_endpoint(
                GatewayResolveEndpointCommand(
                    plugin_id="ep_grant_plugin",
                    service="preview",
                    resource_id="r-bad",
                    binding="ext_grant",
                    target=GrantedTarget(host=bad_host, port=bad_port),
                    idempotency_key=f"bad-{bad_host}-{bad_port}",
                )
            )
        assert deny_exc.value.details.get("error_code") == "target_not_authorized"
