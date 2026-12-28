"""SingleNodeCommandPort 单元测试（经 TaskQueue -> ExecShellSingle RPC + Redis Stream）。"""
from __future__ import annotations

import asyncio
from typing import Any
from unittest.mock import patch

import pytest
from django.test import override_settings

from src.apps.plugin.core.port_adapters import (
    CommandPortAdapter,
    publish_command_completion_sentinel,
    publish_command_output_chunk,
    update_command_handle_completion,
)
from src.apps.plugin.ports.command import (
    ActorContext,
    CommandHandle,
    CommandOutputChunk,
    CommandResult,
)
from src.gen.tenon_proto.method_policy import METHOD_POLICIES


class _FakeTaskQueue:
    """记录入队调用的假任务队列。"""

    enqueued: list[tuple[str, str, dict[str, Any]]] = []

    @classmethod
    def enqueue(cls, queue: str, task_type: str, payload: dict[str, Any], **_kwargs) -> str:
        """记录一次入队调用并返回固定任务 ID。"""
        cls.enqueued.append((queue, task_type, dict(payload)))
        return "task-1"

    @classmethod
    def reset(cls) -> None:
        """清空类级别的入队记录，供用例之间隔离。"""
        cls.enqueued = []


@pytest.fixture(autouse=True)
def _locmem_cache():
    """切换到本地内存缓存，避免用例依赖外部 Redis。"""
    with override_settings(CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}}):
        yield


@pytest.fixture
def fake_queue():
    """提供一个干净的假任务队列并拦截真实入队。"""
    _FakeTaskQueue.reset()
    with patch("src.apps.workers.task_queue.TaskQueue.enqueue", _FakeTaskQueue.enqueue):
        yield _FakeTaskQueue


@pytest.fixture
def actor_superuser():
    """提供一个超管身份的操作者上下文。"""
    return ActorContext(user_id=1, is_superuser=True)


@pytest.fixture
def adapter():
    """构造一个命令端口适配器。"""
    return CommandPortAdapter()


@pytest.fixture(autouse=True)
def _patch_node_access():
    """用简化的节点权限与命令能力校验替换真实实现，聚焦端口自身逻辑。"""
    def _ok(self, actor_context, node_uuid, **_kwargs):
        """桩校验：超管放行，普通用户仅限已授权节点列表。"""
        if actor_context.is_superuser:
            return
        allowed = set(actor_context.allowed_nodes or ())
        if allowed and node_uuid not in allowed:
            raise PermissionError(f"actor 无权访问节点: {node_uuid}")

    with patch.object(CommandPortAdapter, "_check_node_access", _ok), \
            patch.object(CommandPortAdapter, "_check_node_command_support", lambda self, node_uuid: None):
        yield


@pytest.fixture(autouse=True)
def _mute_audit():
    """屏蔽审计写入，让用例专注断言端口自身行为。"""
    with patch("src.apps.plugin.core.port_adapters.write_registered_audit"):
        yield


def test_execute_returns_handle_with_request_id(adapter, fake_queue, actor_superuser):
    """验证在节点执行命令会返回句柄，并以句柄 ID 作为 request_id 入队。"""
    handle = adapter.execute_on_node(
        actor_superuser,
        "node-uuid-a",
        "echo hi",
        base_path="/",
        timeout_seconds=10,
    )

    assert isinstance(handle, CommandHandle)
    assert handle.node_uuid == "node-uuid-a"
    assert len(handle.handle_id) > 0
    assert len(fake_queue.enqueued) == 1

    queue, task_type, payload = fake_queue.enqueued[0]
    assert queue == "default"
    assert task_type == "node_manager.exec_shell_single"
    assert payload["node_uuid"] == "node-uuid-a"
    assert payload["request_id"] == handle.handle_id
    assert payload["shell"] == "echo hi"
    assert payload["timeout_seconds"] == 10
    assert payload["max_output_lines"] == CommandPortAdapter.MAX_OUTPUT_LINES
    assert METHOD_POLICIES["/tenon.node.v1.CommandExecutionService/ExecShellSingle"].critical is True


@pytest.mark.asyncio
async def test_stream_yields_chunks_then_terminal_event(adapter, fake_queue, actor_superuser):
    """验证输出流按序产出 stdout/stderr 分块，并以 _done 哨兵事件收尾。"""
    handle = adapter.execute_on_node(actor_superuser, "node-uuid-b", "ls", timeout_seconds=5)

    stream_store: dict[str, list[tuple[str, dict]]] = {}
    counter = [0]

    class _FakeRedis:
        """基于字典的假 Redis Stream，仅实现用例所需的 xadd/xread。"""

        def xadd(self, key, fields, maxlen=None):
            """追加一条流消息并返回自增的消息 ID。"""
            counter[0] += 1
            msg_id = f"{counter[0]}-0"
            stream_store.setdefault(key, []).append((msg_id, fields))
            return msg_id

        def xread(self, streams, count=64, block=0):
            """返回各流中晚于给定 ID 的待读消息。"""
            results = []
            for key, last_id in streams.items():
                rows = stream_store.get(key, [])
                pending = [r for r in rows if r[0] > last_id]
                if pending:
                    results.append((key, pending[:count]))
            return results

    fake_redis = _FakeRedis()

    class _FakeClient:
        """返回假 Redis 客户端的缓存包装。"""

        def get_client(self):
            """返回预置的假 Redis 实例。"""
            return fake_redis

    from django.core.cache import cache
    with patch.object(cache, "client", _FakeClient(), create=True), \
            patch("src.apps.core.realtime.pending_result.get_redis_client", return_value=fake_redis):
        publish_command_output_chunk(handle.handle_id, stream="stdout", seq=0, payload=b"hello\n")
        publish_command_output_chunk(handle.handle_id, stream="stderr", seq=1, payload=b"warn\n")
        publish_command_completion_sentinel(handle.handle_id)

        collected: list[CommandOutputChunk] = []

        async def _collect():
            """消费输出流直到结束并收集全部分块。"""
            async for chunk in adapter.stream_command_output(handle.handle_id):
                collected.append(chunk)

        await asyncio.wait_for(_collect(), timeout=5)

    assert len(collected) == 3
    assert collected[0].stream == "stdout" and collected[0].bytes == b"hello\n"
    assert collected[1].stream == "stderr" and collected[1].bytes == b"warn\n"
    assert collected[2].stream == "_done"


def test_read_command_output_collects_until_done(adapter, fake_queue, actor_superuser):
    """验证一次性读取输出会累积到完成哨兵为止并返回总字节数。"""
    handle = adapter.execute_on_node(actor_superuser, "node-uuid-b", "ls", timeout_seconds=5)

    stream_store: dict[str, list[tuple[str, dict]]] = {}
    counter = [0]

    class _FakeRedis:
        """基于字典的假 Redis Stream，仅实现用例所需的 xadd/xread。"""

        def xadd(self, key, fields, maxlen=None):
            """追加一条流消息并返回自增的消息 ID。"""
            counter[0] += 1
            msg_id = f"{counter[0]}-0"
            stream_store.setdefault(key, []).append((msg_id, fields))
            return msg_id

        def xread(self, streams, count=64, block=0):
            """返回各流中晚于给定 ID 的待读消息。"""
            results = []
            for key, last_id in streams.items():
                rows = stream_store.get(key, [])
                pending = [r for r in rows if r[0] > last_id]
                if pending:
                    results.append((key, pending[:count]))
            return results

    fake_redis = _FakeRedis()

    class _FakeClient:
        """返回假 Redis 客户端的缓存包装。"""

        def get_client(self):
            """返回预置的假 Redis 实例。"""
            return fake_redis

    from django.core.cache import cache
    with patch.object(cache, "client", _FakeClient(), create=True), \
            patch("src.apps.core.realtime.pending_result.get_redis_client", return_value=fake_redis):
        publish_command_output_chunk(handle.handle_id, stream="stdout", seq=0, payload=b"hello\n")
        publish_command_output_chunk(handle.handle_id, stream="stdout", seq=1, payload=b"world\n")
        publish_command_completion_sentinel(handle.handle_id)

        result = adapter.read_command_output(handle.handle_id, wait_seconds=1, max_bytes=1024)

    assert result["done"] is True
    assert result["bytes"] == 12
    assert result["chunks"][0]["text"] == "hello\n"
    assert result["chunks"][1]["text"] == "world\n"


def test_get_handle_returns_completed_after_node_response(adapter, fake_queue, actor_superuser):
    """验证节点回报结果前后，句柄查询分别返回未完成与已完成的命令结果。"""
    handle = adapter.execute_on_node(actor_superuser, "node-uuid-c", "true", timeout_seconds=5)

    pending = adapter.get_command_handle(handle.handle_id)
    assert isinstance(pending, CommandResult)
    assert pending.exit_code is None
    assert pending.finished_at is None
    assert pending.truncated is False

    update_command_handle_completion(
        handle.handle_id, exit_code=0, finished_at=1_700_000_500, truncated=False
    )
    final = adapter.get_command_handle(handle.handle_id)
    assert final is not None
    assert final.exit_code == 0
    assert final.finished_at == 1_700_000_500
    assert final.truncated is False


def test_invalid_timeout_rejected(adapter, fake_queue, actor_superuser):
    """验证超时参数越界时被拒绝且不产生任何入队副作用。"""
    with pytest.raises(ValueError, match="timeout_seconds"):
        adapter.execute_on_node(actor_superuser, "node-x", "ls", timeout_seconds=0)
    with pytest.raises(ValueError, match="timeout_seconds"):
        adapter.execute_on_node(actor_superuser, "node-x", "ls", timeout_seconds=99999)
    assert fake_queue.enqueued == []


def test_empty_shell_rejected(adapter, fake_queue, actor_superuser):
    """验证空白命令内容被拒绝。"""
    with pytest.raises(ValueError, match="shell"):
        adapter.execute_on_node(actor_superuser, "node-x", "   ", timeout_seconds=5)


def test_node_command_support_requires_capability_and_safe_flag():
    """验证节点支持命令执行需同时声明能力与放行 execute_command 安全标记。"""
    from types import SimpleNamespace

    assert CommandPortAdapter._node_supports_command(SimpleNamespace(
        capabilities=["node:exec_shell_single"],
        safe_flags={"execute_command": True},
    )) is True
    assert CommandPortAdapter._node_supports_command(SimpleNamespace(
        capabilities=[],
        safe_flags={"execute_command": True},
    )) is False
    assert CommandPortAdapter._node_supports_command(SimpleNamespace(
        capabilities=["node:exec_shell_single"],
        safe_flags={"execute_command": False},
    )) is False


def test_execute_rejects_node_without_command_support(adapter, fake_queue, actor_superuser):
    """验证节点未启用命令能力时执行被拒绝且不产生入队副作用。"""
    with patch.object(
        CommandPortAdapter,
        "_check_node_command_support",
        side_effect=PermissionError("节点未启用通用单节点命令能力"),
    ):
        with pytest.raises(PermissionError, match="通用单节点命令能力"):
            adapter.execute_on_node(actor_superuser, "node-x", "ls", timeout_seconds=5)
    assert fake_queue.enqueued == []


def test_get_handle_returns_none_for_unknown(adapter):
    """验证查询未知或空的句柄 ID 返回 None。"""
    assert adapter.get_command_handle("non-existent") is None
    assert adapter.get_command_handle("") is None


def test_command_handle_dataclass_is_frozen():
    """验证命令句柄为冻结数据类，创建后不可改写。"""
    handle = CommandHandle(handle_id="abc", node_uuid="n", started_at=1)
    with pytest.raises(Exception):
        handle.handle_id = "x"  # type: ignore[misc]


def test_command_output_chunk_validates_fields():
    """验证输出分块对句柄 ID、流名称、序号与字节类型做完整校验。"""
    with pytest.raises(ValueError):
        CommandOutputChunk(handle_id="", stream="stdout", seq=0, bytes=b"")
    with pytest.raises(ValueError):
        CommandOutputChunk(handle_id="h", stream="bogus", seq=0, bytes=b"")
    with pytest.raises(ValueError):
        CommandOutputChunk(handle_id="h", stream="stdout", seq=-1, bytes=b"")
    with pytest.raises(ValueError):
        CommandOutputChunk(handle_id="h", stream="stdout", seq=0, bytes="not-bytes")


def test_actor_context_validates_user_id():
    """验证操作者上下文的 user_id 必须为正整数。"""
    with pytest.raises(ValueError):
        ActorContext(user_id=0)
    with pytest.raises(ValueError):
        ActorContext(user_id=-1)
