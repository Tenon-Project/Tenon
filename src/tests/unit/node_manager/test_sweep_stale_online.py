"""节点心跳超时清扫任务测试 (sweep_stale_online_nodes)

验证 APScheduler 调度的节点存活清扫任务：
- 对每个 online=True 的节点，检查 CACHE_KEY_NODE_ONLINE_<uuid> 是否存在
- 缺失/过期则将节点置为 offline，发布 node.offline 事件
- 仅 online→offline 单向转换；已离线节点不重复发布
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
    CACHE_KEY_NODE_ONLINE,
    CACHE_KEY_NODE_SWEEP_LOCK,
    CACHE_PREFIX_ALARM_TREND,
)


def _make_node(name: str = "test-node", online: bool = True) -> Node:
    node = Node.objects.create(
        name=name,
        token_hash=f"hash-{_uuid.uuid4().hex[:12]}",
        token_salt=f"salt-{_uuid.uuid4().hex[:12]}",
    )
    Node_BaseInfo.objects.create(node=node, online=online)
    return node


class SweepStaleOnlineNodesTests(TestCase):
    """sweep_stale_online_nodes 行为测试"""

    def setUp(self):
        cache.clear()

    def tearDown(self):
        cache.clear()

    def test_node_with_live_cache_key_stays_online(self):
        """缓存键存在的节点保持 online=True，不发布事件"""
        node = _make_node(name="live-node", online=True)
        cache.set(f"{CACHE_KEY_NODE_ONLINE}_{node.uuid}", "channel-name", timeout=60)

        with patch("src.apps.plugin.core.event_bus.EventBus") as event_bus_cls:
            instance = MagicMock()
            event_bus_cls.return_value = instance
            transitioned = tasks().sweep_stale_online_nodes()

        self.assertEqual(transitioned, 0)
        instance.publish_sync.assert_not_called()
        node.node_baseinfo.refresh_from_db()
        self.assertTrue(node.node_baseinfo.online)

    def test_node_with_missing_cache_key_transitions_to_offline(self):
        """缓存键缺失/过期时，DB online=False 且发布 node.offline 事件"""
        node = _make_node(name="stale-node", online=True)
        # Note: 不写入 CACHE_KEY_NODE_ONLINE_<uuid> — 模拟过期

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
        """已离线节点被跳过：不修改 DB，不发布事件"""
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
        # 节点缺失 cache key — 如果跑了应被标记 offline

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
        """混合场景：部分节点缓存有效、部分过期、部分已离线"""
        live = _make_node(name="live-mixed", online=True)
        cache.set(f"{CACHE_KEY_NODE_ONLINE}_{live.uuid}", "ch", timeout=60)
        stale = _make_node(name="stale-mixed", online=True)
        # stale 无缓存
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

    def test_does_not_delete_online_cache_key(self):
        """清扫不应删除 CACHE_KEY_NODE_ONLINE 键（由 WS 连接拥有）"""
        live = _make_node(name="key-owner", online=True)
        key = f"{CACHE_KEY_NODE_ONLINE}_{live.uuid}"
        cache.set(key, "channel-x", timeout=60)

        with patch("src.apps.plugin.core.event_bus.EventBus"):
            tasks().sweep_stale_online_nodes()

        # 缓存键应原样保留
        self.assertEqual(cache.get(key), "channel-x")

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
