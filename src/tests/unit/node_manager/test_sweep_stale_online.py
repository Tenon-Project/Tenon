"""节点在线状态网关路由对账任务测试 (sweep_stale_online_nodes)

验证 APScheduler/独立调度器 的节点存活对账任务：
- 对每个 online=True 的节点，检查网关路由 ``sm:gw:route:<uuid>`` 是否存在
- 缺失/过期则将节点置为 offline，发布 node.offline 事件
- 对每个 online=False 的节点，路由重新出现（同隧道心跳恢复、无新连接
  事件）则自愈回 online，发布 node.online 事件并恢复在线副作用
- Redis SETNX 单实例锁防止重复执行
"""
from __future__ import annotations

import uuid as _uuid
from unittest.mock import MagicMock, patch

from django.core.cache import cache
from django.test import TestCase

from src.apps.node_manager.models import Node, Node_BaseInfo
from src.apps.node_manager.tasks import tasks
from src.util.cache_keys import (
    CACHE_KEY_NODE_ALARM_TREND_LOCK,
    CACHE_KEY_NODE_SWEEP_LOCK,
    CACHE_PREFIX_ALARM_TREND,
    CACHE_PREFIX_NODE_ROUTE,
)


def _make_node(name: str = "test-node", online: bool = True) -> Node:
    """创建带基础信息的测试节点。"""
    node = Node.objects.create(
        name=name,
        token_hash=f"hash-{_uuid.uuid4().hex[:12]}",
        token_salt=f"salt-{_uuid.uuid4().hex[:12]}",
    )
    Node_BaseInfo.objects.create(node=node, online=online)
    return node


def _route_key(node: Node) -> str:
    """返回节点网关路由的缓存键。"""
    return f"{CACHE_PREFIX_NODE_ROUTE}{str(node.uuid).lower()}"


class SweepStaleOnlineNodesTests(TestCase):
    """sweep_stale_online_nodes 行为测试"""

    def setUp(self):
        """清空缓存并强制路由查询走 Django cache 分支。"""
        cache.clear()
        # 单元测试不依赖真实 Redis：强制 get_node_gateway_route 走 Django cache 分支。
        raw_redis_patcher = patch(
            "src.apps.node_manager.utils.node_cache._raw_redis",
            return_value=None,
        )
        raw_redis_patcher.start()
        self.addCleanup(raw_redis_patcher.stop)

    def tearDown(self):
        """清空缓存，避免影响其他测试。"""
        cache.clear()

    def test_node_with_live_route_stays_online(self):
        """网关路由存在的节点保持 online=True，不发布事件"""
        node = _make_node(name="live-node", online=True)
        cache.set(_route_key(node), {"gateway_id": "gw-1"}, timeout=120)

        with patch("src.apps.plugin.core.event_bus.EventBus") as event_bus_cls:
            instance = MagicMock()
            event_bus_cls.return_value = instance
            transitioned = tasks().sweep_stale_online_nodes()

        self.assertEqual(transitioned, 0)
        instance.publish_sync.assert_not_called()
        node.node_baseinfo.refresh_from_db()
        self.assertTrue(node.node_baseinfo.online)

    def test_node_with_missing_route_transitions_to_offline(self):
        """网关路由缺失/过期时，DB online=False 且发布 node.offline 事件"""
        node = _make_node(name="stale-node", online=True)
        # Note: 不写入 sm:gw:route:<uuid> — 模拟路由过期

        with patch("src.apps.plugin.core.event_bus.EventBus") as event_bus_cls:
            instance = MagicMock()
            event_bus_cls.return_value = instance
            transitioned = tasks().sweep_stale_online_nodes()

        self.assertEqual(transitioned, 1)
        node.node_baseinfo.refresh_from_db()
        self.assertFalse(node.node_baseinfo.online)
        instance.publish_sync.assert_called_once()
        args = instance.publish_sync.call_args
        self.assertEqual(args[0][0], "node.offline")
        payload = args[0][1]
        self.assertEqual(payload["uuid"], str(node.uuid))
        self.assertEqual(payload["name"], "stale-node")

    def test_already_offline_node_is_skipped(self):
        """已离线且无路由的节点被跳过：不修改 DB，不发布事件"""
        node = _make_node(name="offline-node", online=False)

        with patch("src.apps.plugin.core.event_bus.EventBus") as event_bus_cls:
            instance = MagicMock()
            event_bus_cls.return_value = instance
            transitioned = tasks().sweep_stale_online_nodes()

        self.assertEqual(transitioned, 0)
        instance.publish_sync.assert_not_called()
        node.node_baseinfo.refresh_from_db()
        self.assertFalse(node.node_baseinfo.online)

    def test_lock_prevents_concurrent_runs(self):
        """如果锁已被持有，本次扫描应直接返回 -1（未执行）"""
        # 预先占据锁
        cache.set(CACHE_KEY_NODE_SWEEP_LOCK, "other-instance", timeout=120)
        node = _make_node(name="locked-node", online=True)
        # 节点缺失网关路由 — 如果跑了应被标记 offline

        with patch("src.apps.plugin.core.event_bus.EventBus") as event_bus_cls:
            instance = MagicMock()
            event_bus_cls.return_value = instance
            result = tasks().sweep_stale_online_nodes()

        self.assertEqual(result, -1)
        instance.publish_sync.assert_not_called()
        node.node_baseinfo.refresh_from_db()
        self.assertTrue(node.node_baseinfo.online)

    def test_lock_is_released_after_run(self):
        """运行结束后锁应被释放，便于下次调度"""
        _make_node(name="release-node", online=False)

        with patch("src.apps.plugin.core.event_bus.EventBus"):
            tasks().sweep_stale_online_nodes()

        # 锁应不再持有，下次调度可以获取
        self.assertIsNone(cache.get(CACHE_KEY_NODE_SWEEP_LOCK))

    def test_mixed_nodes_handled_correctly(self):
        """混合场景：部分节点路由有效、部分过期、部分已离线"""
        live = _make_node(name="live-mixed", online=True)
        cache.set(_route_key(live), {"gateway_id": "gw-1"}, timeout=120)
        stale = _make_node(name="stale-mixed", online=True)
        # stale 无路由
        offline = _make_node(name="offline-mixed", online=False)

        with patch("src.apps.plugin.core.event_bus.EventBus") as event_bus_cls:
            instance = MagicMock()
            event_bus_cls.return_value = instance
            transitioned = tasks().sweep_stale_online_nodes()

        self.assertEqual(transitioned, 1)
        live.node_baseinfo.refresh_from_db()
        stale.node_baseinfo.refresh_from_db()
        offline.node_baseinfo.refresh_from_db()
        self.assertTrue(live.node_baseinfo.online)
        self.assertFalse(stale.node_baseinfo.online)
        self.assertFalse(offline.node_baseinfo.online)
        instance.publish_sync.assert_called_once()
        payload = instance.publish_sync.call_args[0][1]
        self.assertEqual(payload["uuid"], str(stale.uuid))

    def test_does_not_delete_gateway_route(self):
        """清扫不应删除网关路由键（由网关心跳维护）"""
        live = _make_node(name="key-owner", online=True)
        route = {"gateway_id": "gw-owner"}
        cache.set(_route_key(live), route, timeout=120)

        with patch("src.apps.plugin.core.event_bus.EventBus"):
            tasks().sweep_stale_online_nodes()

        # 路由键应原样保留
        self.assertEqual(cache.get(_route_key(live)), route)

    def test_alarm_trend_lock_prevents_duplicate_minute_writes(self):
        """同一分钟内仅一个调度实例写入告警趋势。"""
        current_minute = 2057

        with patch("src.apps.node_manager.tasks._current_minute", return_value=current_minute), \
                patch("src.apps.node_manager.tasks.get_node_warning_count", return_value=7) as warning_count:
            first = tasks().handle_alarm_trends()
            second = tasks().handle_alarm_trends()

        self.assertEqual(first, 7)
        self.assertEqual(second, -1)
        warning_count.assert_called_once()
        self.assertEqual(cache.get(f"{CACHE_PREFIX_ALARM_TREND}{current_minute}"), 7)
        self.assertEqual(cache.get(f"{CACHE_KEY_NODE_ALARM_TREND_LOCK}:{current_minute}"), "1")


class SweepSelfHealOnlineTests(TestCase):
    """online=False 但网关路由恢复的节点应自愈回在线（长任务心跳中断场景）"""

    def setUp(self):
        """清空缓存并强制路由查询走 Django cache 分支。"""
        cache.clear()
        raw_redis_patcher = patch(
            "src.apps.node_manager.utils.node_cache._raw_redis",
            return_value=None,
        )
        raw_redis_patcher.start()
        self.addCleanup(raw_redis_patcher.stop)

    def tearDown(self):
        """清空缓存，避免影响其他测试。"""
        cache.clear()

    def test_tunnel_only_route_recovery_skips_bundle_distribution(self):
        node = _make_node(name="healed-tunnel", online=False)
        node.capabilities = ["grpc_reverse_tunnel"]
        node.safe_flags = {}
        node.save(update_fields=["capabilities", "safe_flags"])
        cache.set(_route_key(node), {"gateway_id": "gw-1"}, timeout=120)
        with (
            patch("src.apps.plugin.core.event_bus.EventBus"),
            patch("src.apps.plugin.core.manager.plugin_manager") as manager,
            patch("src.apps.screen.utils.screenUtil.node_go_online"),
        ):
            self.assertEqual(tasks().sweep_stale_online_nodes(), 1)
        manager.sync_enabled_node_plugins_for_node.assert_not_called()
        manager.sync_disabled_plugins_for_node.assert_called_once_with(str(node.uuid))

    def test_offline_node_with_live_route_self_heals_to_online(self):
        """路由存在 + online=False → 置回 online，发布 node.online 并恢复副作用"""
        from src.apps.node_manager.models import Node_Event

        node = _make_node(name="healed-node", online=False)
        cache.set(_route_key(node), {"gateway_id": "gw-1"}, timeout=120)

        with patch("src.apps.plugin.core.event_bus.EventBus") as event_bus_cls, \
                patch("src.apps.plugin.core.manager.plugin_manager") as plugin_manager, \
                patch(
                    "src.apps.node_manager.services.system_operations"
                    ".NodeSystemOperationService.mark_node_online"
                ) as mark_online, \
                patch(
                    "src.apps.node_manager.utils.node_cache.sync_node_alarm_rule_cache"
                ) as sync_alarm, \
                patch(
                    "src.apps.node_manager.utils.node_cache.sync_node_init_config_cache"
                ) as sync_init:
            instance = MagicMock()
            event_bus_cls.return_value = instance
            transitioned = tasks().sweep_stale_online_nodes()

        self.assertEqual(transitioned, 1)
        node.node_baseinfo.refresh_from_db()
        self.assertTrue(node.node_baseinfo.online)
        instance.publish_sync.assert_called_once_with(
            "node.online",
            {"uuid": str(node.uuid), "name": "healed-node"},
            raise_on_error=False,
        )
        mark_online.assert_called_once_with(str(node.uuid))
        sync_alarm.assert_called_once_with(str(node.uuid))
        sync_init.assert_called_once_with(str(node.uuid))
        plugin_manager.sync_enabled_node_plugins_for_node.assert_called_once_with(str(node.uuid))
        plugin_manager.sync_disabled_plugins_for_node.assert_called_once_with(str(node.uuid))
        self.assertTrue(
            Node_Event.objects.filter(node=node, type="节点在线状态已恢复").exists()
        )

    def test_concurrent_heal_rowcount_zero_skips_side_effects(self):
        """并发竞写：快照读取后节点已被其他实例置在线 → 条件更新 rowcount=0 → 不计迁移且不发在线副作用"""
        from src.apps.node_manager.models import Node_Event

        node = _make_node(name="raced-node", online=False)

        def _route_check_with_race(node_uuid: str) -> object:
            # 模拟另一实例在快照与条件更新之间完成自愈：
            # 本次 sweep 的 filter(online=False).update 将返回 0 行
            """模拟另一实例在快照与条件更新之间完成在线自愈。"""
            if node_uuid == str(node.uuid):
                Node_BaseInfo.objects.filter(pk=node.node_baseinfo.pk).update(online=True)
            return {"gateway_id": "gw-race"}

        with patch(
            "src.apps.node_manager.tasks.get_node_gateway_route",
            side_effect=_route_check_with_race,
        ), \
                patch("src.apps.plugin.core.event_bus.EventBus") as event_bus_cls, \
                patch("src.apps.plugin.core.manager.plugin_manager") as plugin_manager:
            instance = MagicMock()
            event_bus_cls.return_value = instance
            transitioned = tasks().sweep_stale_online_nodes()

        self.assertEqual(transitioned, 0)
        instance.publish_sync.assert_not_called()
        plugin_manager.sync_enabled_node_plugins_for_node.assert_not_called()
        node.node_baseinfo.refresh_from_db()
        self.assertTrue(node.node_baseinfo.online)
        self.assertFalse(
            Node_Event.objects.filter(node=node, type="节点在线状态已恢复").exists()
        )

    def test_offline_node_without_route_stays_offline(self):
        """路由不存在 + online=False → 保持离线，无副作用"""
        node = _make_node(name="dead-node", online=False)

        with patch("src.apps.plugin.core.event_bus.EventBus") as event_bus_cls, \
                patch("src.apps.plugin.core.manager.plugin_manager") as plugin_manager:
            instance = MagicMock()
            event_bus_cls.return_value = instance
            transitioned = tasks().sweep_stale_online_nodes()

        self.assertEqual(transitioned, 0)
        instance.publish_sync.assert_not_called()
        plugin_manager.sync_enabled_node_plugins_for_node.assert_not_called()
        node.node_baseinfo.refresh_from_db()
        self.assertFalse(node.node_baseinfo.online)

    def test_mixed_nodes_offline_sweep_and_online_self_heal(self):
        """同一轮内：过期在线节点置离线 + 路由恢复离线节点自愈，各计一次迁移"""
        stale = _make_node(name="stale-online", online=True)
        recovered = _make_node(name="recovered-offline", online=False)
        cache.set(_route_key(recovered), {"gateway_id": "gw-2"}, timeout=120)

        with patch("src.apps.plugin.core.event_bus.EventBus") as event_bus_cls, \
                patch("src.apps.plugin.core.manager.plugin_manager") as plugin_manager:
            instance = MagicMock()
            event_bus_cls.return_value = instance
            transitioned = tasks().sweep_stale_online_nodes()

        self.assertEqual(transitioned, 2)
        stale.node_baseinfo.refresh_from_db()
        recovered.node_baseinfo.refresh_from_db()
        self.assertFalse(stale.node_baseinfo.online)
        self.assertTrue(recovered.node_baseinfo.online)
        published = {
            (c.args[0], c.args[1]["uuid"]) for c in instance.publish_sync.call_args_list
        }
        self.assertEqual(
            published,
            {("node.offline", str(stale.uuid)), ("node.online", str(recovered.uuid))},
        )
        plugin_manager.sync_enabled_node_plugins_for_node.assert_called_once_with(
            str(recovered.uuid)
        )

    def test_lock_held_blocks_self_heal(self):
        """锁被持有时自愈分支同样不执行"""
        cache.set(CACHE_KEY_NODE_SWEEP_LOCK, "other-instance", timeout=120)
        node = _make_node(name="locked-offline", online=False)
        cache.set(_route_key(node), {"gateway_id": "gw-3"}, timeout=120)

        with patch("src.apps.plugin.core.event_bus.EventBus") as event_bus_cls:
            instance = MagicMock()
            event_bus_cls.return_value = instance
            result = tasks().sweep_stale_online_nodes()

        self.assertEqual(result, -1)
        instance.publish_sync.assert_not_called()
        node.node_baseinfo.refresh_from_db()
        self.assertFalse(node.node_baseinfo.online)
