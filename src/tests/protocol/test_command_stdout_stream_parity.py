"""命令异步输出流（AsyncNodeEvent.command_async_output）契约测试。"""
from __future__ import annotations

import asyncio

from src.apps.node_manager.workers.gateway_async_handlers import ASYNC_PAYLOAD_HANDLERS
from src.gen.tenon_proto.tenon.gateway.v1 import async_events_pb2


def test_command_async_output_registered_in_proto_and_worker() -> None:
    """验证 command_async_output 已同时注册到 proto 定义与 worker 处理器。"""
    assert "command_async_output" in async_events_pb2.AsyncNodeEvent.DESCRIPTOR.fields_by_name
    assert "command_async_output" in ASYNC_PAYLOAD_HANDLERS


def test_stdout_chunk_handler_publishes_cache_chunk() -> None:
    """验证 stdout 分块处理器会把输出行写入命令输出流缓存键。"""
    from src.apps.group.commandExecution.utils.group_command_manager import GroupCommandManager
    import src.apps.group.commandExecution.utils.group_command_manager as manager_module

    saved = {}

    async def fake_check(self, data):
        """桩函数：始终放行节点在线检查。"""
        return True

    async def fake_get(key):
        """桩函数：从内存字典读取缓存值。"""
        return saved.get(key)

    async def fake_set(key, value, timeout=0):
        """桩函数：把值写入内存字典模拟缓存。"""
        saved[key] = value

    original_check = GroupCommandManager._check
    original_get = manager_module._cache_get
    original_set = manager_module._cache_set
    GroupCommandManager._check = fake_check
    manager_module._cache_get = fake_get
    manager_module._cache_set = fake_set
    try:
        manager = GroupCommandManager("node-1")
        asyncio.run(manager.stdout_chunk({"uuid": "task-1", "line": "hello", "seq": 1}))
    finally:
        GroupCommandManager._check = original_check
        manager_module._cache_get = original_get
        manager_module._cache_set = original_set

    assert saved["sm:command_stream:task-1"][0]["line"] == "hello"
    assert saved["sm:command_stream:task-1"][0]["node_uuid"] == "node-1"
