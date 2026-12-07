from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from django.core.cache import cache
from django.test import SimpleTestCase, override_settings

from src.apps.node_manager.models import Node_BaseInfo
from src.apps.node_manager.workers.gateway_presence_handlers import handle_node_offline
from src.tests.base import BaseTestCase


class Round14SchedulerStateTests(SimpleTestCase):
    """Redis 客户端不可用时调度锁必须 fail-closed。"""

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


class Round14GatewayClientStateTests(SimpleTestCase):
    def test_gateway_client_close_all_sync_clears_pooled_channels(self):
        import asyncio
        import weakref
        from src.apps.core.realtime.gateway_client import GatewayGrpcClient, _PooledChannelEntry

        client = GatewayGrpcClient()
        fake_channel = MagicMock()
        dummy_loop = asyncio.new_event_loop()
        try:
            client._pool._entries[(12345, "127.0.0.1", 9090)] = _PooledChannelEntry(
                channel=fake_channel,
                loop_ref=weakref.ref(dummy_loop),
                host="127.0.0.1",
                port=9090,
            )
            closed = client.close_all_sync()
        finally:
            dummy_loop.close()
        self.assertEqual(closed, 1)
        self.assertEqual(client._pool._entries, {})
        fake_channel.close.assert_called_once()


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
)
class Round14NodeDisconnectStateTests(BaseTestCase):
    def test_offline_handler_notifies_system_ops_and_file_send_on_matching_epoch(self):
        node = self.create_node(name="round14-node-ops")
        base_info = Node_BaseInfo.objects.create(node=node, online=True)

        with (
            patch("src.apps.node_manager.utils.node_cache.get_node_gateway_route", return_value=None),
            patch("src.apps.node_manager.services.system_operations.NodeSystemOperationService.mark_node_offline") as ops_off,
            patch("src.apps.group.file_send.services.file_send_service_v2.FileSendServiceV2.mark_node_offline") as file_off,
            patch("src.apps.screen.utils.screenUtil.task_stop"),
            patch("src.apps.screen.utils.screenUtil.node_go_offline"),
            patch("src.apps.screen.utils.screenUtil.remove_alarming"),
            self.captureOnCommitCallbacks(execute=True),
        ):
            handle_node_offline(str(node.uuid), {"conn_epoch": "e-1", "reason": "disconnect"})

        base_info.refresh_from_db()
        self.assertFalse(base_info.online)
        ops_off.assert_called_once_with(str(node.uuid))
        file_off.assert_called_once_with(node_uuid=str(node.uuid), reason="disconnect")

    def test_old_gateway_disconnect_does_not_mark_new_connection_offline(self):
        node = self.create_node(name="round14-node")
        base_info = Node_BaseInfo.objects.create(node=node, online=True)

        with (
            patch(
                "src.apps.node_manager.utils.node_cache.get_node_gateway_route",
                return_value={"internal_grpc_addr": "10.0.0.1:9090", "conn_epoch": "new-epoch"},
            ),
            self.captureOnCommitCallbacks(execute=True),
        ):
            handle_node_offline(str(node.uuid), {"conn_epoch": "old-epoch"})

        base_info.refresh_from_db()
        self.assertTrue(base_info.online)
        cache.clear()
