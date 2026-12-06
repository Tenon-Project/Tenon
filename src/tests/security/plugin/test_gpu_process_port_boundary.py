"""per-process GPU 端口边界安全测试。

补齐宿主端口层的负面用例：未声明权限被拒绝、actor 越权节点被拒绝、
配置读取只返回安全字段。这些用例确保训练插件能拿到采样控制能力，同时
不会扩大既有授权面。
"""
from __future__ import annotations

import pytest

from src.apps.plugin.core.port_adapters import PerProcessGpuPortAdapter
from src.apps.plugin.ports.command import ActorContext
from src.apps.plugin.ports.per_process_gpu import PerProcessGpuConfig


NODE_A = "11111111-2222-3333-4444-555555555555"
NODE_B = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"


class _Bus:
    """记录下发到节点的通道消息。"""

    def __init__(self) -> None:
        self.messages: list = []

    def send_channel_message_sync(self, message) -> None:
        self.messages.append(message)


class _Cache:
    """最小缓存替身。"""

    def __init__(self) -> None:
        self.data: dict = {}

    def get(self, key):
        return self.data.get(key)

    def set(self, key, value, timeout=None):
        self.data[key] = value


def _adapter() -> tuple[PerProcessGpuPortAdapter, _Bus, _Cache]:
    bus = _Bus()
    cache = _Cache()
    return PerProcessGpuPortAdapter(node_command_bus=bus, cache_backend=cache), bus, cache


def test_enable_rejects_actor_without_node_access() -> None:
    """节点不在授权范围时必须拒绝，防止跨节点操控采集。"""
    adapter, bus, _ = _adapter()
    actor = ActorContext(user_id=7, is_superuser=False, allowed_nodes=(NODE_B,))

    with pytest.raises(PermissionError):
        adapter.enable(actor, NODE_A)

    assert bus.messages == []


def test_enable_rejects_self_declared_superuser_on_foreign_node() -> None:
    """自报超级用户身份不得绕过节点授权。

    ``is_superuser`` 来自插件自己的映射，不能作为放行依据；否则任何
    声明了 enable 权限的插件都能对任意节点开启采样。
    """
    adapter, bus, _ = _adapter()
    actor = ActorContext(user_id=7, is_superuser=True, allowed_nodes=(NODE_B,))

    with pytest.raises(PermissionError):
        adapter.enable(actor, NODE_A)

    assert bus.messages == []


def test_enable_rejects_superuser_without_node_scope() -> None:
    """超管身份但没有具体节点授权时也不放行。"""
    adapter, bus, _ = _adapter()
    actor = ActorContext(user_id=7, is_superuser=True, allowed_nodes=())

    with pytest.raises(PermissionError):
        adapter.enable(actor, NODE_A)

    assert bus.messages == []


def test_disable_rejects_actor_without_node_access() -> None:
    adapter, bus, _ = _adapter()
    actor = ActorContext(user_id=7, is_superuser=False, allowed_nodes=())

    with pytest.raises(PermissionError):
        adapter.disable(actor, NODE_A)

    assert bus.messages == []


def test_read_config_rejects_actor_without_node_access() -> None:
    adapter, _, _ = _adapter()
    actor = ActorContext(user_id=7, is_superuser=False, allowed_nodes=(NODE_B,))

    with pytest.raises(PermissionError):
        adapter.get_config(actor, NODE_A)


def test_enable_dispatches_signed_action() -> None:
    """启用动作必须经签名通道下发，并要求节点签名校验。"""
    adapter, bus, cache = _adapter()
    actor = ActorContext(user_id=1, allowed_nodes=(NODE_A,))

    adapter.enable(actor, NODE_A, sample_interval_seconds=5, batch_seconds=30)

    assert len(bus.messages) == 1
    message = bus.messages[0]
    assert message.node_uuid == NODE_A
    extra = dict(message.extra)
    assert extra["__node_command__"]["requires_signature"] is True
    # 期望配置被缓存，便于后续 reconcile 与读回
    assert cache.data[f"per_process_gpu:config:{NODE_A}"]["enabled"] is True


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("sample_interval_seconds", 301),
        ("batch_seconds", 601),
        ("max_samples_per_batch", 10001),
        ("sample_interval_seconds", -1),
        ("batch_seconds", -1),
    ],
)
def test_enable_rejects_out_of_range_limits(field: str, value: int) -> None:
    """插件不得提高宿主设定的采样上限。"""
    adapter, bus, _ = _adapter()
    actor = ActorContext(user_id=1, allowed_nodes=(NODE_A,))

    with pytest.raises(ValueError):
        adapter.enable(actor, NODE_A, **{field: value})

    assert bus.messages == []


@pytest.mark.parametrize(
    ("field", "expected"),
    [
        ("sample_interval_seconds", 5),
        ("batch_seconds", 30),
        ("max_samples_per_batch", 60),
    ],
)
def test_zero_limits_fall_back_to_host_defaults(field: str, expected: int) -> None:
    """传 0 视为未指定，回落到宿主默认值而不是被当作无限制。"""
    adapter, _, cache = _adapter()
    actor = ActorContext(user_id=1, allowed_nodes=(NODE_A,))

    adapter.enable(actor, NODE_A, **{field: 0})

    stored = cache.data[f"per_process_gpu:config:{NODE_A}"]
    assert stored[field] == expected
    assert stored["enabled"] is True


def test_read_config_returns_only_sampling_settings() -> None:
    """读回内容只能是采样设置，不得包含进程环境或命令。"""
    adapter, _, cache = _adapter()
    actor = ActorContext(user_id=1, allowed_nodes=(NODE_A,))
    cache.data[f"per_process_gpu:config:{NODE_A}"] = {
        "enabled": True,
        "sample_interval_seconds": 5,
        "batch_seconds": 30,
        "max_samples_per_batch": 60,
        "disabled_reason": "",
    }

    config = adapter.get_config(actor, NODE_A)

    assert isinstance(config, PerProcessGpuConfig)
    assert config.enabled is True
    assert not hasattr(config, "env")
    assert not hasattr(config, "command")


def test_enable_emits_audit() -> None:
    """启停必须写审计，便于追踪谁改动了节点采集状态。"""
    audits: list = []

    class _Audit:
        def write_audit(self, user_id, action, module, content):
            audits.append((user_id, action, module, content))

    bus = _Bus()
    adapter = PerProcessGpuPortAdapter(
        node_command_bus=bus, audit_publisher=_Audit(), cache_backend=_Cache(),
    )
    actor = ActorContext(user_id=42, allowed_nodes=(NODE_A,))

    adapter.enable(actor, NODE_A)
    adapter.disable(actor, NODE_A)

    actions = [item[1] for item in audits]
    assert "plugin.per_process_gpu.enable" in actions
    assert "plugin.per_process_gpu.disable" in actions
    assert all(item[0] == 42 for item in audits)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("sample_interval_seconds", 0),
        ("sample_interval_seconds", 301),
        ("batch_seconds", 0),
        ("batch_seconds", 601),
        ("max_samples_per_batch", 0),
        ("max_samples_per_batch", 10001),
    ],
)
def test_configure_rejects_out_of_range_limits(field: str, value: int) -> None:
    """configure 与 enable 必须共享同一套上限，插件不得借 configure 提额。"""
    adapter, bus, cache = _adapter()
    actor = ActorContext(user_id=1, allowed_nodes=(NODE_A,))
    config = {
        "enabled": True,
        "sample_interval_seconds": 5,
        "batch_seconds": 30,
        "max_samples_per_batch": 60,
    }
    config[field] = value

    with pytest.raises(ValueError):
        adapter.configure(actor, NODE_A, config)

    assert bus.messages == []
    assert cache.data == {}


def test_configure_accepts_in_range_limits() -> None:
    """合法范围内的 configure 必须正常下发。"""
    adapter, bus, cache = _adapter()
    actor = ActorContext(user_id=1, allowed_nodes=(NODE_A,))

    adapter.configure(actor, NODE_A, {
        "enabled": True,
        "sample_interval_seconds": 10,
        "batch_seconds": 60,
        "max_samples_per_batch": 120,
    })

    assert len(bus.messages) == 1
    assert cache.data[f"per_process_gpu:config:{NODE_A}"]["sample_interval_seconds"] == 10