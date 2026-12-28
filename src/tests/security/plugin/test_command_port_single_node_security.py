"""SingleNodeCommandPort 安全边界测试。"""
from __future__ import annotations

from typing import Any
from unittest.mock import patch

import pytest

from src.apps.plugin.core.port_adapters import CommandPortAdapter
from src.apps.plugin.ports.command import ActorContext
from src.gen.tenon_proto.method_policy import METHOD_POLICIES


class _FakeQueue:
    """记录入队参数的假任务队列，用于断言派发目标与载荷。"""

    enqueued: list[tuple[tuple, dict]] = []

    @classmethod
    def enqueue(cls, queue, task_type, payload, **kwargs):
        """记录一次入队调用及其关键字参数。"""
        cls.enqueued.append(((queue, task_type, payload), kwargs))

    @classmethod
    def reset(cls):
        """清空入队记录。"""
        cls.enqueued = []


@pytest.fixture
def fake_queue():
    """提供重置后的假任务队列并替换 TaskQueue。"""
    _FakeQueue.reset()
    with patch("src.apps.workers.task_queue.TaskQueue", _FakeQueue):
        yield _FakeQueue


@pytest.fixture(autouse=True)
def _locmem_cache(settings):
    """改用本地内存缓存，避免用例依赖外部 Redis。"""
    settings.CACHES = {"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}}


@pytest.fixture
def adapter():
    """构造被测命令端口适配器。"""
    return CommandPortAdapter()


@pytest.fixture(autouse=True)
def _patch_node_access():
    """用贴近真实的 IDOR 校验替换节点归属检查，免去数据库查询。"""
    def _check(
        self,
        actor_context,
        node_uuid,
        *,
        plugin_id="",
        plugin_capabilities=None,
    ):
        """按 actor 的可见节点集合判定权限，插件作用域校验视为误用。"""
        if plugin_id:
            raise PermissionError("本用例必须走宿主 actor 校验而非插件作用域校验")
        if actor_context.is_superuser:
            return
        allowed = set(actor_context.allowed_nodes or ())
        if node_uuid not in allowed:
            raise PermissionError(f"actor 无权访问节点: {node_uuid}")

    with patch.object(CommandPortAdapter, "_check_node_access", _check), \
            patch.object(CommandPortAdapter, "_check_node_command_support", lambda self, node_uuid: None):
        yield


def test_node_without_command_capability_is_rejected_before_dispatch(adapter, fake_queue):
    """节点缺少通用单节点命令能力时在派发前拒绝。"""
    actor = ActorContext(user_id=10, is_superuser=True)
    with patch.object(
        CommandPortAdapter,
        "_check_node_command_support",
        side_effect=PermissionError("节点未启用通用单节点命令能力"),
    ):
        with pytest.raises(PermissionError, match="通用单节点命令能力"):
            adapter.execute_on_node(actor, "n-uuid", "uname -a", timeout_seconds=5)
    # 拒绝必须发生在入队之前。
    assert fake_queue.enqueued == []


def test_cross_group_node_uuid_denied(adapter, fake_queue):
    """跨组节点 uuid 被拒绝，不得派发命令。"""
    actor = ActorContext(user_id=10, is_superuser=False, allowed_nodes=("only-mine-uuid",))
    with pytest.raises(PermissionError):
        adapter.execute_on_node(actor, "someone-elses-node-uuid", "ls", timeout_seconds=5)
    assert fake_queue.enqueued == [], "禁止派发到无权节点"


def test_command_dispatched_via_worker_and_rpc_signed(adapter, fake_queue):
    """单节点命令经 TaskQueue 入队并调用强制签名的 ExecShellSingle gRPC。"""
    actor = ActorContext(user_id=10, is_superuser=True)
    handle = adapter.execute_on_node(actor, "n-uuid", "uname -a", timeout_seconds=5)
    assert len(fake_queue.enqueued) == 1
    (queue, task_type, payload), _ = fake_queue.enqueued[0]
    assert queue == "default"
    assert task_type == "node_manager.exec_shell_single"
    assert payload["request_id"] == handle.handle_id
    assert payload["node_uuid"] == "n-uuid"

    policy = METHOD_POLICIES["/tenon.node.v1.CommandExecutionService/ExecShellSingle"]
    assert policy.critical is True, "gRPC 派发链路必须是 critical=True 自动 HMAC 签名"


def test_output_truncated_to_max_lines(adapter, fake_queue):
    """payload 里必须带 max_output_lines（节点据此截断），且不超过上限默认值。"""
    actor = ActorContext(user_id=10, is_superuser=True)
    adapter.execute_on_node(actor, "n-uuid", "yes", timeout_seconds=5)
    payload = fake_queue.enqueued[0][0][2]
    assert payload["max_output_lines"] == CommandPortAdapter.MAX_OUTPUT_LINES
    assert CommandPortAdapter.MAX_OUTPUT_LINES <= 100_000


def test_audit_event_emitted_with_shell_digest(adapter, fake_queue):
    """执行审计写入 shell 摘要与句柄，不泄漏明文命令。"""
    actor = ActorContext(user_id=99, is_superuser=True)
    captured: dict = {}

    def _capture(**kwargs):
        """收集审计写入参数供后续断言。"""
        captured["user"] = kwargs["actor"]
        captured["action"] = kwargs["action_id"]
        captured["content"] = kwargs["content"]

    with patch("src.apps.plugin.core.port_adapters.write_registered_audit", side_effect=_capture):
        adapter.execute_on_node(actor, "n-uuid", "rm -rf /tmp/x", timeout_seconds=5)

    assert captured.get("action") == "plugin.command.execute_node"
    assert captured.get("user") == 99
    content = captured.get("content", "")
    assert "shell_digest=" in content, "审计内容必须包含 shell 摘要"
    assert "rm -rf" not in content, "审计内容禁止泄漏明文 shell"
    assert "handle_id=" in content


def test_unknown_actor_context_rejected(adapter, fake_queue):
    """非 ActorContext 的调用方上下文被拒绝，且不发生派发。"""
    with pytest.raises(ValueError, match="ActorContext"):
        adapter.execute_on_node({"user_id": 1}, "n-uuid", "ls", timeout_seconds=5)  # type: ignore[arg-type]
    assert fake_queue.enqueued == []


def test_actor_with_no_allowed_nodes_rejected(adapter, fake_queue):
    """没有任何可见节点的用户不能执行命令。"""
    actor = ActorContext(user_id=10, is_superuser=False, allowed_nodes=())
    with pytest.raises(PermissionError):
        adapter.execute_on_node(actor, "any-node", "ls", timeout_seconds=5)
    assert fake_queue.enqueued == []


def test_grpc_method_policies_mark_single_node_and_async_event_critical():
    """单节点命令与异步事件上报的 gRPC 方法均为签名关键方法。"""
    for method in (
        "/tenon.node.v1.CommandExecutionService/ExecShellSingle",
        "/tenon.gateway.v1.NodeAsyncEventService/ReportEvent",
    ):
        assert METHOD_POLICIES[method].critical is True
