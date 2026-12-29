"""节点上线事件触发镜像仓库账户重同步的单元测试。"""
import asyncio
import threading
from unittest.mock import patch

import pytest
from asgiref.sync import sync_to_async

from src.apps.container_image.node_events import register_node_online_registry_sync
from src.apps.plugin.core.event_bus import EventBus


def test_node_online_event_resynchronizes_registry_accounts():
    """节点上线事件应触发对应节点的仓库账户同步。"""
    EventBus.reset()
    with patch('src.apps.container_image.node_events.sync_registry_accounts_to_node') as sync:
        register_node_online_registry_sync()
        EventBus().publish_sync('node.online', {'uuid': 'node-1', 'name': 'node-1'})

    sync.assert_called_once_with('node-1')


@pytest.mark.asyncio
async def test_registry_rpc_wait_does_not_occupy_shared_database_thread(monkeypatch):
    """仓库 RPC 尚未返回时，其他线程敏感的数据库任务仍可执行。"""
    from src.apps.container_image import node_events
    from src.apps.plugin.core.event_bus import Event

    started, release = threading.Event(), threading.Event()
    completed = []

    def wait_for_node(node_uuid: str) -> bool:
        """模拟仓库账户同步：node-1 阻塞等待释放，其余节点立即完成。"""
        if node_uuid == "node-1":
            started.set()
            assert release.wait(5)
        completed.append(node_uuid)
        return True

    monkeypatch.setattr(node_events, "sync_registry_accounts_to_node", wait_for_node)
    task = asyncio.create_task(node_events._sync_registry_accounts_when_node_online(
        Event("node.online", {"uuid": "node-1"})
    ))
    try:
        assert await asyncio.to_thread(started.wait, 2)
        assert await asyncio.wait_for(sync_to_async(lambda: 42, thread_sensitive=True)(), 2) == 42
        await asyncio.wait_for(node_events._sync_registry_accounts_when_node_online(
            Event("node.online", {"uuid": "node-2"})
        ), 2)
        assert completed == ["node-2"]
        assert not task.done()
    finally:
        release.set()
        await task
    assert completed == ["node-2", "node-1"]
