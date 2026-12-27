"""Runtime 控制面插件能力网关的权限与字段契约测试。"""
from __future__ import annotations

import os
import uuid
from types import SimpleNamespace

import pytest

from src.apps.plugin.core.sdk_adapter import PluginCapabilityGateway


def _gateway(permissions=(), *, sandbox_disabled=True):
    """构造绑定指定权限集的插件能力网关测试替身。"""
    from src.apps.plugin.base import PluginContext as HostPluginContext
    from src.apps.plugin.core.capabilities import RuntimeCapabilitySet
    from src.plugin_sdk.context import PluginContext as SdkPluginContext

    permission_set = frozenset(permissions)
    context = HostPluginContext(
        plugin_id="sample-plugin",
        event_bus=None,
        registry=None,
        permissions=list(permission_set),
        capability_set=RuntimeCapabilitySet(
            plugin_id="sample-plugin",
            permissions=permission_set,
        ),
        sandbox_disabled=sandbox_disabled,
        plugin_dir=".",
    )
    plugin = SimpleNamespace(plugin_id="sample-plugin", context=context, plugin_dir=".")
    gateway = PluginCapabilityGateway(plugin, {})
    sdk_context = SdkPluginContext("sample-plugin", gateway)
    plugin._bound_sdk_context = lambda: sdk_context
    return gateway


def test_capability_gateway_exposes_only_runtime_effective_permissions():
    """验证能力网关与 SDK 上下文只暴露运行时实际生效的权限集合。"""
    from src.plugin_sdk.context import PluginContext

    gateway = _gateway({"runtime.event.consume"})
    context = PluginContext("sample-plugin", gateway)

    assert gateway.permissions == frozenset({"runtime.event.consume"})
    assert context.explicit_permissions == frozenset(
        {"runtime.event.consume"}
    )


@pytest.mark.parametrize('value', [None, [], {}, {'resource_id': 'bad'},
    {'resource_id': str(uuid.uuid4()), 'request_id': str(uuid.uuid4()), 'idempotency_key': 'cancel-key', 'plugin_id': 'other-plugin'},
    {'resource_id': str(uuid.uuid4()), 'request_id': str(uuid.uuid4()), 'idempotency_key': 'cancel-key', 'actor_user_id': 1}])
def test_cancel_start_rejects_untyped_expanded_and_impersonated_requests(value):
    """验证 cancel_start 拒绝无类型、字段扩展与冒充身份的请求载荷。"""
    gateway = _gateway({'runtime.control'})
    with pytest.raises(ValueError):
        gateway.call('runtime.control.cancel_start', value)


def test_cancel_start_requires_explicit_control_permission():
    """验证 cancel_start 必须显式持有 runtime.control 权限。"""
    gateway = _gateway({'runtime.read', 'runtime.lease.read'})
    with pytest.raises(PermissionError):
        gateway.call('runtime.control.cancel_start', {'resource_id': str(uuid.uuid4()), 'request_id': str(uuid.uuid4()), 'idempotency_key': 'cancel-key'})


def test_cancel_start_cannot_run_in_an_http_or_unbound_invocation():
    """验证 cancel_start 不允许在 HTTP 请求或未绑定沙箱的调用中执行。"""
    gateway = _gateway({'runtime.control'}, sandbox_disabled=False)
    with pytest.raises(PermissionError, match='background Worker'):
        gateway.call('runtime.control.cancel_start', {'resource_id': str(uuid.uuid4()), 'request_id': str(uuid.uuid4()), 'idempotency_key': 'cancel-key'})


def test_public_sdk_context_routes_prepare_start_renew_stop_and_ticket_without_private_host_arguments():
    """验证公开 SDK 上下文转发各 runtime 操作时不携带宿主私有参数。"""
    from src.plugin_sdk.context import PluginContext

    calls = []

    class Gateway:
        """网关测试替身：记录转发调用并返回各操作的状态结果。"""

        # PluginContext 直接读取 gateway.plugin_dir；替身必须与真实网关契约一致。
        plugin_dir = "/tmp/plugin-under-test"
        permissions = {
            "runtime.control",
            "runtime.release.verify",
            "runtime.volume.migrate",
            "runtime.ticket.issue",
        }

        def has_permission(self, permission):
            """判断指定权限是否在替身权限集内。"""
            return permission in self.permissions

        def call(self, operation, *args):
            """记录调用参数并按操作类型返回预置状态结果。"""
            calls.append((operation, args))
            state = {
                "runtime.control.prepare": "acquiring",
                "runtime.control.start": "active",
                "runtime.control.renew": "active",
                "runtime.control.stop": "stopped",
                "runtime.release.verify": "verified",
                "runtime.volume.recovery.create": "recovery_ready",
                "runtime.volume.migrate": "migration_ready",
                "runtime.volume.recovery.restore": "restored",
                "runtime.volume.recovery.delete": "recovery_deleted",
                "runtime.ticket.issue": "ticket",
            }[operation]
            return {"state": state}

    context = PluginContext("sample-plugin", Gateway())
    start = {"pool_id": str(uuid.uuid4()), "request_id": str(uuid.uuid4())}
    stop = {"resource_id": str(uuid.uuid4()), "request_id": str(uuid.uuid4())}
    renew = {
        "resource_id": str(uuid.uuid4()),
        "lease_id": str(uuid.uuid4()),
        "fencing_epoch": 3,
        "placement_version": 2,
    }

    assert context.call_capability("runtime.control.prepare", start) == {
        "state": "acquiring"
    }
    assert context.call_capability("runtime.control.start", start) == {
        "state": "active"
    }
    assert context.call_capability("runtime.control.renew", renew) == {
        "state": "active"
    }
    assert context.call_capability("runtime.control.stop", stop) == {
        "state": "stopped"
    }
    release = {"attestation": {}, "signature": "signed-envelope"}
    assert context.call_capability("runtime.release.verify", release) == {
        "state": "verified"
    }
    volume_request = {
        "resource_id": str(uuid.uuid4()),
        "volume_ref": "resource-volume://" + str(uuid.uuid4()),
        "idempotency_key": "resource-volume-operation-0001",
    }
    assert context.call_capability(
        "runtime.volume.recovery.create",
        volume_request,
    ) == {
        "state": "recovery_ready"
    }
    assert context.call_capability(
        "runtime.volume.migrate",
        volume_request,
    ) == {
        "state": "migration_ready"
    }
    assert context.call_capability(
        "runtime.volume.recovery.restore",
        volume_request,
    ) == {
        "state": "restored"
    }
    assert context.call_capability(
        "runtime.volume.recovery.delete",
        volume_request,
    ) == {
        "state": "recovery_deleted"
    }
    ticket = {"resource_id": renew["resource_id"], "user_id": 42}
    assert context.call_capability("runtime.ticket.issue", ticket) == {
        "state": "ticket"
    }
    assert calls == [
        ("runtime.control.prepare", (start,)),
        ("runtime.control.start", (start,)),
        ("runtime.control.renew", (renew,)),
        ("runtime.control.stop", (stop,)),
        ("runtime.release.verify", (release,)),
        ("runtime.volume.recovery.create", (volume_request,)),
        ("runtime.volume.migrate", (volume_request,)),
        ("runtime.volume.recovery.restore", (volume_request,)),
        ("runtime.volume.recovery.delete", (volume_request,)),
        ("runtime.ticket.issue", (ticket,)),
    ]
    assert "host_id" not in repr(calls)
    assert "node_uuid" not in repr(calls)


def test_capability_gateway_requires_exact_release_verification_permission(monkeypatch):
    """验证发布物校验操作必须持有精确的 runtime.release.verify 权限。"""
    import src.apps.core.runtime_control.release_attestation as release_module

    envelope = {"attestation": {}, "signature": "signed-envelope"}
    verified = {
        "name": "sample-runtime",
        "version": 9,
        "image_digest": "sha256:" + "a" * 64,
    }

    class Verifier:
        """发布物校验器替身：断言入参并返回预置校验结果。"""

        def verify(self, value):
            """校验传入的签名信封并返回发布物信息。"""
            assert value is envelope
            return verified

    monkeypatch.setattr(
        release_module,
        "default_runtime_release_verifier",
        lambda: Verifier(),
        raising=False,
    )

    with pytest.raises(PermissionError, match="runtime.release.verify"):
        _gateway().call("runtime.release.verify", envelope)

    assert _gateway({"runtime.release.verify"}).call(
        "runtime.release.verify", envelope
    ) == verified


def test_capability_gateway_issues_runtime_ticket_with_exact_field_validation(monkeypatch):
    """验证 runtime 票据签发对字段集合做精确校验并拒绝未知字段。"""
    import src.apps.plugin.core.sdk_adapter as sdk_adapter_module

    class TicketService:
        """票据服务替身：原样回传全部关键字参数。"""

        def issue(self, **kwargs):
            """回传入参以断言票据服务收到的字段集合。"""
            return kwargs

    monkeypatch.setattr(
        sdk_adapter_module,
        "_default_runtime_ticket_service",
        lambda: TicketService(),
    )
    resource_id = str(uuid.uuid4())
    gateway = _gateway({"runtime.ticket.issue"})

    assert gateway.call(
        "runtime.ticket.issue",
        {"resource_id": resource_id, "user_id": 42},
    ) == {
        "owner_plugin_id": "sample-plugin",
        "resource_id": resource_id,
        "user_id": 42,
        "route_namespace": None,
    }
    with pytest.raises(ValueError, match="runtime ticket fields"):
        gateway.call(
            "runtime.ticket.issue",
            {"resource_id": resource_id, "user_id": 42, "unexpected": True},
        )


def test_capability_gateway_issues_ticket_with_plugin_sandbox_environment_guard(
    monkeypatch,
):
    """验证沙箱环境下签发票据时插件净化环境变量可用。"""
    from src.apps.plugin.core.sandbox import (
        enter_plugin_context,
        exit_plugin_context,
        runtime_guard,
    )
    import src.apps.plugin.core.sdk_adapter as sdk_adapter_module

    class TicketService:
        """票据服务替身：断言净化后的环境变量已设置。"""

        def issue(self, **kwargs):
            """断言 PATH 存在后回传关键字参数。"""
            assert os.getenv("PATH")
            return kwargs

    monkeypatch.setattr(
        sdk_adapter_module,
        "_default_runtime_ticket_service",
        lambda: TicketService(),
    )
    resource_id = str(uuid.uuid4())
    gateway = _gateway({"runtime.ticket.issue"}, sandbox_disabled=False)
    token = enter_plugin_context(
        "sample-plugin",
        permissions=["runtime.ticket.issue"],
        plugin_dir=".",
        sandbox_disabled=False,
    )
    try:
        with runtime_guard():
            assert gateway.call(
                "runtime.ticket.issue",
                {"resource_id": resource_id, "user_id": 42},
            ) == {
                "owner_plugin_id": "sample-plugin",
                "resource_id": resource_id,
                "user_id": 42,
                "route_namespace": None,
            }
    finally:
        exit_plugin_context(token)


def test_capability_gateway_routes_volume_migration_through_owned_typed_port(monkeypatch):
    """验证卷迁移类操作经类型化 Port 适配器路由并做权限校验。"""
    import src.apps.plugin.core.runtime_control_adapter as adapter_module

    calls = []

    class Adapter:
        """卷控制 Port 适配器替身：记录调用并返回预置状态。"""

        def create_recovery_point(self, request):
            """记录恢复点创建请求并返回就绪状态。"""
            calls.append(("recovery", request))
            return {"state": "recovery_ready"}

        def migrate_volume(self, request):
            """记录卷迁移请求并返回就绪状态。"""
            calls.append(("migrate", request))
            return {"state": "migration_ready"}

        def restore_recovery_point(self, request):
            """记录恢复点还原请求并返回已还原状态。"""
            calls.append(("restore", request))
            return {"state": "restored"}

        def delete_recovery_point(self, request):
            """记录恢复点删除请求并返回已删除状态。"""
            calls.append(("delete", request))
            return {"state": "recovery_deleted"}

        def delete_volume(self, request):
            """记录卷删除请求并返回已删除状态。"""
            calls.append(("volume_delete", request))
            return {"state": "volume_deleted"}

    monkeypatch.setattr(
        adapter_module,
        "RuntimeVolumeControlPortAdapter",
        Adapter,
        raising=False,
    )
    value = {
        "schema_version": 1,
        "resource_id": str(uuid.uuid4()),
        "volume_ref": "resource-volume://" + str(uuid.uuid4()),
        "idempotency_key": "resource-volume-operation-0001",
    }

    with pytest.raises(PermissionError, match="runtime.volume.migrate"):
        _gateway().call("runtime.volume.recovery.create", value)

    gateway = _gateway({"runtime.volume.migrate"})
    assert gateway.call("runtime.volume.recovery.create", value) == {
        "state": "recovery_ready"
    }
    assert gateway.call("runtime.volume.migrate", value) == {
        "state": "migration_ready"
    }
    assert gateway.call("runtime.volume.recovery.restore", value) == {
        "state": "restored"
    }
    assert gateway.call("runtime.volume.recovery.delete", value) == {
        "state": "recovery_deleted"
    }
    with pytest.raises(PermissionError, match="runtime.volume.delete"):
        gateway.call("runtime.volume.delete", value)
    delete_gateway = _gateway({"runtime.volume.delete"})
    assert delete_gateway.call("runtime.volume.delete", value) == {
        "state": "volume_deleted"
    }
    assert [item[0] for item in calls] == [
        "recovery",
        "migrate",
        "restore",
        "delete",
        "volume_delete",
    ]
    assert all(item[1].plugin_id == "sample-plugin" for item in calls)
    assert all(item[1].value == value for item in calls)


def test_capability_gateway_requires_exact_control_permission(monkeypatch):
    """验证 runtime.control.start 必须持有精确的 runtime.control 权限。"""
    import src.apps.plugin.core.runtime_control_adapter as adapter_module

    calls = []

    class Adapter:
        """控制 Port 适配器替身：记录请求并返回激活状态。"""

        def start(self, request):
            """记录启动请求并返回激活状态。"""
            calls.append(request)
            return {"state": "active"}

    monkeypatch.setattr(adapter_module, "RuntimeControlPortAdapter", Adapter)
    value = {
        "pool_id": str(uuid.uuid4()),
        "request_id": str(uuid.uuid4()),
        "idempotency_key": "resource-control-start-0001",
        "spec": {},
    }

    with pytest.raises(PermissionError, match="runtime.control"):
        _gateway().call("runtime.control.start", value)

    assert _gateway({"runtime.control"}).call(
        "runtime.control.start", value
    ) == {"state": "active"}
    assert calls[0].plugin_id == "sample-plugin"


def test_runtime_adapter_notify_stop_imminent_maps_request_to_control_service():
    """port adapter 将 stop_notice 透传给 control service 并返回布尔结果。"""
    from src.apps.plugin.core.runtime_control_adapter import (
        RuntimeControlPortAdapter,
    )
    from src.apps.plugin.ports.runtime import (
        RuntimeStopNoticeRequest,
    )

    calls = []

    class Control:
        """控制服务替身：记录关键字参数并返回通知成功。"""

        def notify_stop_imminent(self, **kwargs):
            """记录即将停止通知的参数并返回 True。"""
            calls.append(kwargs)
            return True

    adapter = RuntimeControlPortAdapter(
        control_service=Control(),
        secret_port=object(),
    )
    request = RuntimeStopNoticeRequest(
        plugin_id="sample-plugin",
        request_id=str(uuid.uuid4()),
        idempotency_key="resource-control-stop-notice-0001",
        resource_id="123e4567-e89b-12d3-a456-426614174001",
        lease_id="123e4567-e89b-12d3-a456-426614174006",
        fencing_epoch=7,
        placement_version=3,
        reason="idle_timeout",
        countdown_seconds=120,
    )

    assert adapter.notify_stop_imminent(request) == {"notified": True}
    assert set(calls[0]) == {
        "owner_plugin_id",
        "request_id",
        "idempotency_key",
        "resource_id",
        "lease_id",
        "fencing_epoch",
        "placement_version",
        "reason",
        "countdown_seconds",
    }
    assert calls[0]["owner_plugin_id"] == "sample-plugin"
    assert calls[0]["reason"] == "idle_timeout"
    assert calls[0]["countdown_seconds"] == 120


def test_capability_gateway_stop_notice_requires_exact_permission_and_fields(monkeypatch):
    """SDK gateway 要求 runtime.control 权限与精确字段集合。"""
    import src.apps.plugin.core.runtime_control_adapter as adapter_module

    calls = []

    class Adapter:
        """控制 Port 适配器替身：记录停止通知请求并返回通知成功。"""

        def notify_stop_imminent(self, request):
            """记录即将停止通知请求并返回通知成功结果。"""
            calls.append(request)
            return {"notified": True}

    monkeypatch.setattr(adapter_module, "RuntimeControlPortAdapter", Adapter)
    value = {
        "request_id": str(uuid.uuid4()),
        "idempotency_key": "resource-control-stop-notice-gw-0001",
        "resource_id": "123e4567-e89b-12d3-a456-426614174001",
        "lease_id": "123e4567-e89b-12d3-a456-426614174006",
        "fencing_epoch": 7,
        "placement_version": 3,
        "reason": "idle_timeout",
        "countdown_seconds": 120,
    }

    with pytest.raises(PermissionError, match="runtime.control"):
        _gateway().call("runtime.control.stop_notice", value)
    assert _gateway({"runtime.control"}).call(
        "runtime.control.stop_notice", value
    ) == {"notified": True}
    assert calls[0].plugin_id == "sample-plugin"
    assert calls[0].countdown_seconds == 120

    missing = dict(value)
    missing.pop("countdown_seconds")
    with pytest.raises(ValueError, match="invalid"):
        _gateway({"runtime.control"}).call(
            "runtime.control.stop_notice", missing
        )
    extra = dict(value, unexpected=True)
    with pytest.raises(ValueError, match="invalid"):
        _gateway({"runtime.control"}).call(
            "runtime.control.stop_notice", extra
        )


def test_capability_gateway_prepares_without_resolving_plugin_secrets(monkeypatch):
    """验证 prepare 操作正常转发且不依赖插件 Secret 解析。"""
    import src.apps.plugin.core.runtime_control_adapter as adapter_module

    calls = []

    class Adapter:
        """控制 Port 适配器替身：记录 prepare 请求并返回获取中状态。"""

        def prepare(self, request):
            """记录 prepare 请求并返回 acquiring 状态。"""
            calls.append(request)
            return {"state": "acquiring"}

    monkeypatch.setattr(adapter_module, "RuntimeControlPortAdapter", Adapter)
    value = {
        "pool_id": str(uuid.uuid4()),
        "request_id": str(uuid.uuid4()),
        "idempotency_key": "resource-control-prepare-0001",
        "spec": {},
    }

    assert _gateway({"runtime.control"}).call(
        "runtime.control.prepare", value
    ) == {"state": "acquiring"}
    assert calls[0].plugin_id == "sample-plugin"


def test_capability_gateway_registers_owned_runtime_event_handler():
    """验证插件注册自有 runtime 事件处理器并完成事件分发与注销。"""
    from src.apps.core.runtime_control.events import (
        RuntimeEvent,
        default_runtime_event_registry,
    )

    gateway = _gateway({"runtime.event.consume"})
    received = []

    def handler(event):
        """接收分发的事件并返回处理成功标记。"""
        received.append(event)
        return {"accepted": True}

    with pytest.raises(PermissionError, match="runtime.event.consume"):
        _gateway().call("runtime.events.register", handler)

    assert gateway.call("runtime.events.register", handler) == {
        "owner_plugin_id": "sample-plugin",
        "registered": True,
    }
    event = RuntimeEvent(
        owner_plugin_id="sample-plugin",
        resource_id="123e4567-e89b-12d3-a456-426614174001",
        lease_id="123e4567-e89b-12d3-a456-426614174006",
        fencing_epoch=7,
        placement_version=3,
        event_type="activity",
        nonce="123e4567-e89b-42d3-a456-426614174099",
        deadline=1_752_355_205_000,
        payload={"kind": "focus"},
    )
    assert default_runtime_event_registry.dispatch(event) == {
        "accepted": True
    }
    assert received == [event.to_dict()]
    assert gateway.call("runtime.events.unregister") == {
        "owner_plugin_id": "sample-plugin",
        "registered": False,
    }


def test_runtime_event_adapter_keeps_registration_when_registry_rejects_removal(
    monkeypatch,
):
    """验证注册表拒绝移除时事件适配器保留既有处理器注册。"""
    from src.apps.plugin.core import runtime_event_port as port_module

    gateway = _gateway({"runtime.event.consume"})
    gateway.call("runtime.events.register", lambda _event: {"ok": True})
    adapter = gateway._runtime_event_port()
    registered = adapter._registered_handler
    original_unregister = (
        port_module.default_runtime_event_registry.unregister
    )
    monkeypatch.setattr(
        port_module.default_runtime_event_registry,
        "unregister",
        lambda *_args, **_kwargs: False,
    )

    try:
        with pytest.raises(RuntimeError, match="could not be removed"):
            gateway.call("runtime.events.unregister")

        assert adapter._registered_handler is registered
    finally:
        original_unregister("sample-plugin", expected_handler=registered)


def test_runtime_adapter_resolves_only_calling_plugin_secret_refs():
    """验证 Secret 解析回调只允许解析调用方插件自己的 Secret 引用。"""
    from src.apps.plugin.core.runtime_control_adapter import (
        RuntimeControlPortAdapter,
    )
    from src.apps.plugin.ports.secrets import SecretResolveResult
    from src.apps.plugin.ports.runtime import RuntimeStartRequest

    class Control:
        """控制服务替身：断言启动参数并按 Secret 引用返回结果。"""

        def start(self, **kwargs):
            """校验 owner 与 Secret 解析结果后返回激活状态。"""
            assert kwargs["owner_plugin_id"] == "sample-plugin"
            assert kwargs["resolve_secret"](
                "plugin-secret://sample-plugin/runtime/capability"
            ) == b"secret-value"
            return SimpleNamespace(to_dict=lambda: {"state": "active"})

    class Secrets:
        """Secret 端口替身：按请求原样回传解析结果。"""

        def resolve(self, request):
            """返回携带请求信息的 Secret 解析结果。"""
            return SecretResolveResult(
                plugin_id=request.plugin_id,
                namespace=request.namespace,
                key=request.key,
                secret_ref=(
                    f"plugin-secret://{request.plugin_id}/{request.namespace}/{request.key}"
                ),
                value="secret-value",
                key_version=1,
                claim_id="00000000-0000-0000-0000-000000000001",
            )

    adapter = RuntimeControlPortAdapter(
        control_service=Control(),
        secret_port=Secrets(),
    )
    request = RuntimeStartRequest(
        plugin_id="sample-plugin",
        pool_id=str(uuid.uuid4()),
        request_id=str(uuid.uuid4()),
        idempotency_key="resource-control-start-0001",
        spec={},
    )
    assert adapter.start(request) == {"state": "active"}

    class WrongOwnerControl:
        """控制服务替身：尝试解析其他插件的 Secret 引用。"""

        def start(self, **kwargs):
            """触发跨插件 Secret 引用解析以验证被拒绝。"""
            kwargs["resolve_secret"](
                "plugin-secret://another-plugin/runtime/capability"
            )

    adapter = RuntimeControlPortAdapter(
        control_service=WrongOwnerControl(),
        secret_port=Secrets(),
    )
    with pytest.raises(PermissionError, match="owner"):
        adapter.start(request)


def test_runtime_adapter_renews_without_accepting_physical_host_fields():
    """验证续租操作不接受任何物理宿主机字段。"""
    from src.apps.plugin.core.runtime_control_adapter import (
        RuntimeControlPortAdapter,
    )
    from src.apps.plugin.ports.runtime import RuntimeRenewRequest

    calls = []

    class Control:
        """控制服务替身：记录续租参数并返回激活状态。"""

        def renew(self, **kwargs):
            """记录续租关键字参数并返回激活状态结果。"""
            calls.append(kwargs)
            return SimpleNamespace(to_dict=lambda: {"state": "active"})

    adapter = RuntimeControlPortAdapter(
        control_service=Control(),
        secret_port=object(),
    )
    request = RuntimeRenewRequest(
        plugin_id="sample-plugin",
        resource_id=str(uuid.uuid4()),
        lease_id=str(uuid.uuid4()),
        fencing_epoch=7,
        placement_version=3,
    )

    assert adapter.renew(request) == {"state": "active"}
    assert set(calls[0]) == {
        "owner_plugin_id", "resource_id", "lease_id", "fencing_epoch", "placement_version"
    }
    assert calls[0]["owner_plugin_id"] == "sample-plugin"
    assert "host" not in repr(calls)
