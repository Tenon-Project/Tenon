"""per-process GPU 宿主端口接线回归测试。

覆盖此前未接线的四段：
1. ``plugin.gpu_process.enable`` / ``plugin.gpu_process.read`` 必须被宿主
   识别为合法权限，并具备风险分级。
2. ``default_per_process_gpu_port_adapter()`` 必须能构造端口实例。
3. 网关操作分发表必须包含四个 ``gpu_process.*`` 操作。
4. ``PluginContext`` 必须暴露 ``gpu_process``，且 ``PluginService`` 的
   ``host_*_per_process_gpu`` 方法经它调用而不是访问不存在的属性。

反向用例断言缺省 actor 不会回退成超级用户，且未知字段被拒绝。
"""
from __future__ import annotations

import inspect

import pytest

from src.apps.plugin.core import sdk_adapter
from src.apps.plugin.core.port_adapters import (
    PerProcessGpuPortAdapter,
    default_per_process_gpu_port_adapter,
)
from src.apps.plugin.permissions import PLUGIN_PERMISSIONS, PERMISSION_RISKS, get_permission_risk
from src.apps.plugin.ports.command import ActorContext


ENABLE_PERMISSION = "plugin.gpu_process.enable"
READ_PERMISSION = "plugin.gpu_process.read"

GPU_PROCESS_OPERATIONS = (
    "gpu_process.enable",
    "gpu_process.disable",
    "gpu_process.configure",
    "gpu_process.read",
)

NODE_UUID = "11111111-2222-3333-4444-555555555555"


@pytest.mark.parametrize("permission", [ENABLE_PERMISSION, READ_PERMISSION])
def test_gpu_process_permissions_are_declared(permission: str) -> None:
    """两个 per-process GPU 权限必须出现在宿主合法权限表中。"""
    assert permission in PLUGIN_PERMISSIONS
    assert PLUGIN_PERMISSIONS[permission].strip()


@pytest.mark.parametrize(
    ("permission", "expected_risk"),
    [(ENABLE_PERMISSION, "high"), (READ_PERMISSION, "low")],
)
def test_gpu_process_permission_risk(permission: str, expected_risk: str) -> None:
    """启用采样影响节点采集行为，按高风险分级；读配置按低风险分级。"""
    assert get_permission_risk(permission) == expected_risk
    assert permission in PERMISSION_RISKS[expected_risk]


@pytest.mark.parametrize("permission", [ENABLE_PERMISSION, READ_PERMISSION])
def test_gpu_process_permission_has_risk_description(permission: str) -> None:
    """高风险端口必须带风险说明，供审批界面展示影响面。"""
    from src.apps.plugin.permissions import RISK_DESCRIPTIONS

    assert permission in RISK_DESCRIPTIONS
    assert len(RISK_DESCRIPTIONS[permission]) > 10


def test_gpu_process_permissions_are_not_declared_twice_in_same_bucket() -> None:
    """同一权限不得同时落在两个风险等级里。"""
    for permission in (ENABLE_PERMISSION, READ_PERMISSION):
        holders = [name for name, entries in PERMISSION_RISKS.items() if permission in entries]
        assert len(holders) == 1, f"{permission} 出现在多个风险等级: {holders}"


def test_default_per_process_gpu_adapter_returns_adapter() -> None:
    """宿主必须提供与 telemetry 端口同风格的默认实例工厂。"""
    adapter = default_per_process_gpu_port_adapter()
    assert isinstance(adapter, PerProcessGpuPortAdapter)


@pytest.mark.parametrize("operation", GPU_PROCESS_OPERATIONS)
def test_gateway_dispatches_gpu_process_operations(operation: str) -> None:
    """四个操作必须出现在 v2 网关分发表中，否则插件调用会落到未实现分支。"""
    source = inspect.getsource(sdk_adapter.PluginCapabilityGateway._build_handlers)
    assert operation in source


@pytest.mark.parametrize(
    ("handler_name", "permission"),
    [
        ("_gpu_process_enable", ENABLE_PERMISSION),
        ("_gpu_process_disable", ENABLE_PERMISSION),
        ("_gpu_process_configure", ENABLE_PERMISSION),
        ("_gpu_process_read", READ_PERMISSION),
    ],
)
def test_gpu_process_handlers_require_exact_permission(
    handler_name: str, permission: str,
) -> None:
    """处理器必须走显式权限校验，不允许被 plugin.* 通配代替。"""
    handler = getattr(sdk_adapter.PluginCapabilityGateway, handler_name)
    body = inspect.getsource(handler)
    assert "_require_exact_plugin_permission" in body
    assert permission in body
    assert "_check_rate" in body


def test_plugin_context_exposes_gpu_process() -> None:
    """SDK 上下文必须真正持有 gpu_process 属性，避免 service 触发 AttributeError。"""
    from src.plugin_sdk import context as sdk_context

    init_source = inspect.getsource(sdk_context.PluginContext.__post_init__)
    assert "self.gpu_process" in init_source
    api_class = getattr(sdk_context, "_PerProcessGpuApi", None)
    assert api_class is not None
    for method in ("enable", "disable", "configure", "get_config"):
        assert hasattr(api_class, method)


def test_plugin_context_gpu_process_sends_gateway_operations() -> None:
    """SDK 封装必须把调用转发到已注册的网关操作名。"""
    from src.plugin_sdk.context import _PerProcessGpuApi

    class _RecordingGateway:
        """记录网关调用的假网关。"""

        def __init__(self) -> None:
            """初始化调用记录列表。"""
            self.calls: list[tuple] = []

        def call(self, operation, *args, **kwargs):
            """记录一次网关调用并回显操作名。"""
            self.calls.append((operation, args, kwargs))
            return {"operation": operation}

    gateway = _RecordingGateway()
    api = _PerProcessGpuApi(gateway)
    actor = ActorContext(user_id=9, is_superuser=False, allowed_nodes=(NODE_UUID,))

    api.enable(actor, NODE_UUID, sample_interval_seconds=5, batch_seconds=30)
    api.disable(actor, NODE_UUID)
    api.configure(actor, NODE_UUID, {"enabled": False})
    api.get_config(actor, NODE_UUID)

    assert [call[0] for call in gateway.calls] == list(GPU_PROCESS_OPERATIONS)


def test_service_per_process_gpu_methods_use_context_api() -> None:
    """PluginService 的方法不得直接访问未定义属性，必须经 ctx.gpu_process。"""
    from src.plugin_sdk.service import PluginService

    for method_name in (
        "host_enable_per_process_gpu",
        "host_disable_per_process_gpu",
        "host_configure_per_process_gpu",
        "host_get_per_process_gpu_config",
    ):
        body = inspect.getsource(getattr(PluginService, method_name))
        assert "self.ctx.gpu_process." in body
        assert "_require_permission" in body


def test_actor_coercion_accepts_valid_mapping() -> None:
    """验证合法的映射形式被规范化为类型化的操作者上下文。"""
    actor = sdk_adapter._coerce_gpu_process_actor(
        {"user_id": 7, "is_superuser": False, "allowed_nodes": [NODE_UUID]},
    )
    assert isinstance(actor, ActorContext)
    assert actor.user_id == 7
    assert actor.allowed_nodes == (NODE_UUID,)


def test_actor_coercion_passes_through_actor_context() -> None:
    """已收窄到单节点的 ActorContext 直接透传。"""
    original = ActorContext(user_id=3, allowed_nodes=(NODE_UUID,))
    assert sdk_adapter._coerce_gpu_process_actor(original) is original


def test_actor_coercion_rejects_self_declared_superuser() -> None:
    """插件不得自报超级用户身份，否则可对任意节点下发采集。"""
    with pytest.raises(ValueError):
        sdk_adapter._coerce_gpu_process_actor(
            ActorContext(user_id=3, is_superuser=True, allowed_nodes=(NODE_UUID,)),
        )
    with pytest.raises(ValueError):
        sdk_adapter._coerce_gpu_process_actor(
            {"user_id": 3, "is_superuser": True, "allowed_nodes": [NODE_UUID]},
        )


def test_actor_coercion_rejects_multi_node_scope() -> None:
    """采样端口只接受单一节点授权，插件不得扩大范围。"""
    with pytest.raises(ValueError):
        sdk_adapter._coerce_gpu_process_actor(
            {"user_id": 3, "allowed_nodes": [NODE_UUID, "another-node"]},
        )
    with pytest.raises(ValueError):
        sdk_adapter._coerce_gpu_process_actor(
            {"user_id": 3, "allowed_nodes": []},
        )


@pytest.mark.parametrize(
    ("bad_actor", "reason"),
    [
        (None, "缺省不得回退为超级用户"),
        ({"user_id": 0}, "user_id 必须为正整数"),
        ({"user_id": True}, "布尔不得当作用户 ID"),
        ({"user_id": 5, "allowed_nodes": NODE_UUID}, "allowed_nodes 必须是数组"),
        ({"user_id": 5, "unexpected": 1}, "未知字段必须拒绝"),
    ],
)
def test_actor_coercion_rejects_invalid(bad_actor, reason: str) -> None:
    """验证缺省身份、非法 user_id、错误容器类型与未知字段均被拒绝。"""
    with pytest.raises(ValueError):
        sdk_adapter._coerce_gpu_process_actor(bad_actor)


def test_actor_coercion_rejects_missing_user_id() -> None:
    """验证缺少 user_id 的操作者身份被拒绝。"""
    with pytest.raises(ValueError):
        sdk_adapter._coerce_gpu_process_actor({"is_superuser": True})