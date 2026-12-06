import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

from channels.exceptions import StopConsumer
from django.core.cache import cache
from django.test import SimpleTestCase, override_settings

from src.tests.base import BaseTestCase


class Round14SchedulerStateTests(SimpleTestCase):
    """Redis 客户端不可用时调度锁必须 fail-closed。

    注意：fail-closed 的判定点是 ``SchedulerLock._redis_client()`` 返回 None
    （get_redis_client 抛异常），而不是"环境里没有 Redis"。早先两条用例直接
    依赖宿主 Redis 缺失来触发该分支，一旦测试环境提供了 Redis（Lua 可用）
    就恒 pass-through 失败——故显式 patch 该静态方法，使语义与环境无关。
    """

    def test_scheduler_lock_does_not_release_without_atomic_redis(self):
        from src.apps.scheduler.locks import SchedulerLock

        lock = SchedulerLock("round14-lock")
        lock._owner = "owner-a"

        with patch.object(SchedulerLock, "_redis_client", return_value=None), \
                patch("src.apps.scheduler.locks.cache.get") as mock_get, \
                patch("src.apps.scheduler.locks.cache.delete") as mock_delete:
            self.assertFalse(lock.release())

        mock_get.assert_not_called()
        mock_delete.assert_not_called()

    def test_scheduler_lock_does_not_refresh_without_atomic_redis(self):
        from src.apps.scheduler.locks import SchedulerLock

        lock = SchedulerLock("round14-lock")
        lock._owner = "owner-a"

        with patch.object(SchedulerLock, "_redis_client", return_value=None), \
                patch("src.apps.scheduler.locks.cache.get") as mock_get, \
                patch("src.apps.scheduler.locks.cache.set") as mock_set:
            self.assertFalse(lock.refresh())

        mock_get.assert_not_called()
        mock_set.assert_not_called()

    def test_scheduler_runner_stop_only_releases_when_lock_was_acquired(self):
        from src.apps.scheduler.runner import SchedulerRunner

        runner = SchedulerRunner()
        runner._lock = MagicMock()
        runner._lock_acquired = False

        runner.stop()

        runner._lock.release.assert_not_called()


class Round14NodeControlStateTests(SimpleTestCase):
    def test_node_control_disconnect_resets_pending_requests(self):
        from src.apps.node_manager.control.consumer import node_control

        consumer = node_control()
        consumer._node_control__node = None
        session = consumer._node_control__session
        session.register_file_request(action="file:read", payload={"path": "/tmp/a"}, user_id=1)
        session.register_docker_request(action="docker:request", payload={"op": "ps"}, user_id=1)

        with self.assertRaises(StopConsumer):
            asyncio.run(consumer.disconnect(1000))

        self.assertEqual(session.file_requests.items, {})
        self.assertEqual(session.docker_requests.items, {})

    def test_node_control_state_is_instance_local(self):
        from src.apps.node_manager.control.consumer import node_control

        first = node_control()
        second = node_control()
        first._node_control__connect_terminal_flag = True

        self.assertTrue(first._node_control__connect_terminal_flag)
        self.assertFalse(second._node_control__connect_terminal_flag)


@override_settings(
    CACHES={
        "default": {
            "BACKEND": "django.core.cache.backends.locmem.LocMemCache",
        }
    },
)
class Round14NodeRuntimeStateTests(SimpleTestCase):
    def test_release_cache_key_if_owner_deletes_current_owner_only(self):
        from src.apps.node_manager.node_client.runtime import release_cache_key_if_owner

        cache.set("round14:owner-key", "owner-a", timeout=30)

        self.assertFalse(release_cache_key_if_owner("round14:owner-key", "owner-b"))
        self.assertEqual(cache.get("round14:owner-key"), "owner-a")
        self.assertTrue(release_cache_key_if_owner("round14:owner-key", "owner-a"))
        self.assertIsNone(cache.get("round14:owner-key"))

    def test_pending_overflow_accepts_request_user_id_and_caches_result(self):
        from src.apps.node_manager.node_client import runtime

        consumer = SimpleNamespace(_node_client__node_uuid="node-1")

        asyncio.run(runtime.send_pending_overflow(
            consumer,
            sender=None,
            event_type="file_manager_response",
            action="node_file:error",
            request_id="req-overflow",
            response_cache_key="round14:file:overflow",
            request_user_id=7,
        ))

        cached = cache.get("round14:file:overflow")
        self.assertEqual(cached["request_id"], "req-overflow")
        self.assertEqual(cached["node_uuid"], "node-1")
        self.assertEqual(cached["request_user_id"], 7)
        self.assertEqual(cached["result"]["code"], "TOO_MANY_PENDING_REQUESTS")


@override_settings(
    CACHES={
        "default": {
            "BACKEND": "django.core.cache.backends.locmem.LocMemCache",
        }
    },
    CHANNEL_LAYERS={
        "default": {
            "BACKEND": "channels.layers.InMemoryChannelLayer",
        }
    },
)
class Round14NodeDisconnectStateTests(BaseTestCase):
    def test_file_bridge_caches_result_for_agent_requests(self):
        from src.apps.node_manager.services.file_manager_bridge import FileManagerBridge

        bridge = FileManagerBridge(SimpleNamespace(), "node-uuid-1")
        bridge.register_request(
            "request-1",
            None,
            response_cache_key="round14:file:result",
            request_user_id=7,
        )

        asyncio.run(bridge.handle_result({
            "request_id": "request-1",
            "action": "read",
            "ok": True,
        }))

        cached = cache.get("round14:file:result")
        self.assertEqual(cached["request_id"], "request-1")
        self.assertEqual(cached["node_uuid"], "node-uuid-1")
        self.assertEqual(cached["request_user_id"], 7)
        self.assertTrue(cached["result"]["ok"])

    def test_docker_bridge_abort_all_notifies_waiters_and_clears_pending(self):
        from src.apps.node_manager.services.docker_bridge import DockerBridge

        consumer = SimpleNamespace()
        bridge = DockerBridge(consumer, "node-uuid-1")
        bridge.register_request(
            "request-1",
            "panel-channel",
            response_cache_key="round14:docker:result",
            request_user_id=7,
        )

        with patch(
            "src.apps.node_manager.services.docker_bridge.default_node_command_bus.send_channel_event",
            new=AsyncMock(),
        ) as mock_send:
            asyncio.run(bridge.abort_all("节点断开"))

        self.assertEqual(bridge._request_senders, {})
        cached = cache.get("round14:docker:result")
        self.assertEqual(cached["request_id"], "request-1")
        self.assertEqual(cached["request_user_id"], 7)
        self.assertEqual(cached["result"]["code"], "NODE_DISCONNECTED")
        mock_send.assert_awaited_once()
        self.assertEqual(mock_send.await_args.args[0], "panel-channel")
        self.assertEqual(mock_send.await_args.args[1].action, "docker:error")

    def test_node_session_cleanup_aborts_docker_requests(self):
        from src.apps.node_manager.services.node_session import NodeSession

        session = NodeSession(SimpleNamespace(channel_name="node-channel"), "node-uuid-1", "node-name")
        session.terminal.close_all = AsyncMock()
        session.command.abort_all = AsyncMock()
        session.task.abort_all = AsyncMock()
        session.file_manager.abort_all = AsyncMock()
        session.docker.abort_all = AsyncMock()

        asyncio.run(session.cleanup("节点断开"))

        session.docker.abort_all.assert_awaited_once_with("节点断开")

    def test_old_node_disconnect_does_not_mark_new_connection_offline(self):
        from src.apps.node_manager.models import Node_BaseInfo
        from src.apps.node_manager.node_client import lifecycle
        from src.util.cache_keys import CACHE_KEY_NODE_ONLINE

        node = self.create_node(name="round14-node")
        base_info = Node_BaseInfo.objects.create(node=node, online=True)
        cache.set(f"{CACHE_KEY_NODE_ONLINE}_{node.uuid}", "new-channel", timeout=30)
        session = SimpleNamespace(cleanup=AsyncMock())
        channel_layer = SimpleNamespace(group_discard=AsyncMock())
        consumer = SimpleNamespace(
            channel_name="old-channel",
            scope={"username": node.name, "client": ("127.0.0.1", 12345)},
            channel_layer=channel_layer,
            _node_client__auth=True,
            _node_client__node=node,
            _node_client__node_uuid=node.uuid,
            _node_client__node_base_info=base_info,
            _node_client__session=session,
            _node_client__check_get_process_list_activity_task=None,
            _node_client__check_node_timeout_task=None,
        )

        with self.assertRaises(StopConsumer):
            asyncio.run(lifecycle.disconnect(consumer, 1000))

        base_info.refresh_from_db()
        self.assertTrue(base_info.online)
        self.assertEqual(cache.get(f"{CACHE_KEY_NODE_ONLINE}_{node.uuid}"), "new-channel")
        session.cleanup.assert_awaited_once()
