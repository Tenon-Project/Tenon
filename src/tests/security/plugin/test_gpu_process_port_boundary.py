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


class _Rpc:
    """记录下发到节点的强类型 ProcessService RPC 调用。"""

    def __init__(self) -> None:
        """初始化 RPC 调用记录列表。"""
        self.calls: list[tuple[str, dict]] = []

    def configure_per_proc_gpu(self, node_uuid: str, **kwargs) -> dict:
        """记录一次节点下发调用并返回成功。"""
        self.calls.append((node_uuid, kwargs))
        return {"ok": True}


class _Cache:
    """最小缓存替身。"""

    def __init__(self) -> None:
        """初始化内存键值存储。"""
        self.data: dict = {}

    def get(self, key):
        """按键读取缓存值。"""
        return self.data.get(key)

    def set(self, key, value, timeout=None):
        """按键写入缓存值。"""
        self.data[key] = value


def _adapter() -> tuple[PerProcessGpuPortAdapter, _Rpc, _Cache]:
    """构造被测适配器及其依赖替身。

    Returns:
        适配器、节点 RPC 替身与缓存替身三者组成的元组。
    """
    rpc = _Rpc()
    cache = _Cache()
    return PerProcessGpuPortAdapter(process_rpc=rpc, cache_backend=cache), rpc, cache


def test_enable_rejects_actor_without_node_access() -> None:
    """节点不在授权范围时必须拒绝，防止跨节点操控采集。"""
    adapter, rpc, _ = _adapter()
    actor = ActorContext(user_id=7, is_superuser=False, allowed_nodes=(NODE_B,))

    with pytest.raises(PermissionError):
        adapter.enable(actor, NODE_A)

    assert rpc.calls == []


def test_enable_rejects_self_declared_superuser_on_foreign_node() -> None:
    """自报超级用户身份不得绕过节点授权。

    ``is_superuser`` 来自插件自己的映射，不能作为放行依据；否则任何
    声明了 enable 权限的插件都能对任意节点开启采样。
    """
    adapter, rpc, _ = _adapter()
    actor = ActorContext(user_id=7, is_superuser=True, allowed_nodes=(NODE_B,))

    with pytest.raises(PermissionError):
        adapter.enable(actor, NODE_A)

    assert rpc.calls == []


def test_enable_rejects_superuser_without_node_scope() -> None:
    """超管身份但没有具体节点授权时也不放行。"""
    adapter, rpc, _ = _adapter()
    actor = ActorContext(user_id=7, is_superuser=True, allowed_nodes=())

    with pytest.raises(PermissionError):
        adapter.enable(actor, NODE_A)

    assert rpc.calls == []


def test_disable_rejects_actor_without_node_access() -> None:
    """关闭采集同样受节点授权约束，无权节点直接拒绝。"""
    adapter, rpc, _ = _adapter()
    actor = ActorContext(user_id=7, is_superuser=False, allowed_nodes=())

    with pytest.raises(PermissionError):
        adapter.disable(actor, NODE_A)

    assert rpc.calls == []


def test_read_config_rejects_actor_without_node_access() -> None:
    """无权节点时读取采样配置也被拒绝。"""
    adapter, _, _ = _adapter()
    actor = ActorContext(user_id=7, is_superuser=False, allowed_nodes=(NODE_B,))

    with pytest.raises(PermissionError):
        adapter.get_config(actor, NODE_A)


def test_enable_dispatches_signed_action() -> None:
    """启用动作必须经签名保护的 ConfigurePerProcGpu RPC 下发。"""
    from src.gen.tenon_proto.method_policy import METHOD_POLICIES

    adapter, rpc, cache = _adapter()
    actor = ActorContext(user_id=1, allowed_nodes=(NODE_A,))

    adapter.enable(actor, NODE_A, sample_interval_seconds=5, batch_seconds=30)

    assert len(rpc.calls) == 1
    target_uuid, kwargs = rpc.calls[0]
    assert target_uuid == NODE_A
    assert kwargs["enabled"] is True
    assert METHOD_POLICIES["/tenon.node.v1.ProcessService/ConfigurePerProcGpu"].critical is True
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
    adapter, rpc, _ = _adapter()
    actor = ActorContext(user_id=1, allowed_nodes=(NODE_A,))

    with pytest.raises(ValueError):
        adapter.enable(actor, NODE_A, **{field: value})

    assert rpc.calls == []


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
        """收集审计条目的替身。"""

        def write_audit(self, user_id, action, module, content):
            """记录一条审计写入。"""
            audits.append((user_id, action, module, content))

    rpc = _Rpc()
    adapter = PerProcessGpuPortAdapter(
        process_rpc=rpc, audit_publisher=_Audit(), cache_backend=_Cache(),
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
    adapter, rpc, cache = _adapter()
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

    assert rpc.calls == []
    assert cache.data == {}


def test_configure_accepts_in_range_limits() -> None:
    """合法范围内的 configure 必须正常下发。"""
    adapter, rpc, cache = _adapter()
    actor = ActorContext(user_id=1, allowed_nodes=(NODE_A,))

    adapter.configure(actor, NODE_A, {
        "enabled": True,
        "sample_interval_seconds": 10,
        "batch_seconds": 60,
        "max_samples_per_batch": 120,
    })

    assert len(rpc.calls) == 1
    assert cache.data[f"per_process_gpu:config:{NODE_A}"]["sample_interval_seconds"] == 10