"""大屏数据面板回归测试（审计操作者解析 + 趋势门面分流）。

背景（真实故障，来自生产日志）：

1. ``get_recent_audit_logs`` 里写了 ``e.user.username``，而
   ``user_manager.User`` 的用户名字段是驼峰 ``userName``，没有
   ``username`` 属性 → 每次调用都抛
   ``AttributeError: 'User' object has no attribute 'username'``
   并被外层 ``except`` 吞成空列表，审计面板恒空。
2. ``get_trend_data`` 曾绕过 ``TDengineQuery`` 门面手写 SQL，并且把 UUID
   的连字符替换成下划线后用于 TAG 过滤（TAG 里存的是原始 UUID）——
   TDengine 正常时趋势也是空的；TDengine 故障时也不读降级表。

本文件锁定：
- 审计操作者三态（关联用户 / 用户已删除但有快照 / 都没有）；
- 趋势数据在降级态读主库降级表，且带连字符 UUID 能正确聚合到序列。
"""

from __future__ import annotations

from django.core.cache import cache
from django.test import TransactionTestCase
from django.utils import timezone

from src.apps.screen.utils import screen_data
from src.apps.tdengine import degradation
from src.apps.tdengine.models import TelemetryNetworkUsage, TelemetryNodeUsage
from src.util.cache_keys import CACHE_KEY_TDENGINE_DEGRADED

NODE_UUID = 'cccc3333-4444-5555-6666-777777777777'


def _clear_degraded_key():
    """清掉降级状态键。"""
    try:
        cache.delete(CACHE_KEY_TDENGINE_DEGRADED)
    except Exception:
        pass


class TestAuditActorName(TransactionTestCase):
    """``_audit_actor_name`` 的三态解析。"""

    def setUp(self):
        """创建测试用审计操作者用户。"""
        from src.apps.user_manager.models import User

        User.objects.filter(userName='screen-audit-actor').delete()
        self.user = User.objects.create(
            userName='screen-audit-actor',
            password='x',
            passwordSalt='salt_screen_audit_actor',
        )

    def tearDown(self):
        """清理测试产生的审计记录与用户。"""
        from src.apps.audit.models import Audit
        from src.apps.user_manager.models import User

        Audit.objects.filter(module='screen-audit-test').delete()
        User.objects.filter(userName='screen-audit-actor').delete()
        super().tearDown()

    def _audit(self, **kwargs):
        """构造并保存一条审计测试记录。

        Args:
            **kwargs: 覆盖审计模型默认字段的关键字参数。

        Returns:
            新建的 ``Audit`` 实例。
        """
        from src.apps.audit.models import Audit

        return Audit.objects.create(
            action='test.action',
            module='screen-audit-test',
            content='',
            **kwargs,
        )

    def test_uses_user_name_field_not_username(self):
        """关联用户时读 ``userName``——这一行此前必抛 AttributeError。"""
        audit = self._audit(user=self.user)

        assert screen_data._audit_actor_name(audit) == 'screen-audit-actor'

    def test_falls_back_to_actor_snapshot_when_user_deleted(self):
        """用户已删除（user 为 NULL）时回退到写入时固化的快照。"""
        audit = self._audit(user=None, actor_snapshot={'username': 'deleted-user'})

        assert screen_data._audit_actor_name(audit) == 'deleted-user'

    def test_falls_back_to_system_when_nothing_available(self):
        """既无关联用户也无快照时显示"系统"。"""
        audit = self._audit(user=None, actor_snapshot={})

        assert screen_data._audit_actor_name(audit) == '系统'

    def test_empty_user_name_falls_through_to_snapshot(self):
        """``userName`` 为空串时不能返回空字符串，要继续回退。"""
        from src.apps.user_manager.models import User

        blank = User.objects.create(
            userName='',
            password='x',
            passwordSalt='salt_screen_blank_user',
        )
        try:
            audit = self._audit(user=blank, actor_snapshot={'username': 'snapshot-name'})
            assert screen_data._audit_actor_name(audit) == 'snapshot-name'
        finally:
            User.objects.filter(id=blank.id).delete()

    def test_malformed_snapshot_is_tolerated(self):
        """``actor_snapshot`` 不是 dict 时不能让面板崩。"""
        audit = self._audit(user=None, actor_snapshot=['not', 'a', 'dict'])

        assert screen_data._audit_actor_name(audit) == '系统'

    def test_get_recent_audit_logs_returns_rows(self):
        """端到端：审计列表不再因字段名错误而恒空。"""
        self._audit(user=self.user)

        rows = screen_data.get_recent_audit_logs()

        assert any(row['user'] == 'screen-audit-actor' for row in rows)


class TestTrendDataFacadeRouting(TransactionTestCase):
    """``get_trend_data`` 必须走门面并在降级态读降级表。"""

    def setUp(self):
        """清理降级标记并准备节点及遥测降级表测试数据。"""
        from src.apps.node_manager.models import Node, Node_BaseInfo

        _clear_degraded_key()
        TelemetryNodeUsage.objects.all().delete()
        TelemetryNetworkUsage.objects.all().delete()
        Node.objects.filter(uuid=NODE_UUID).delete()
        self.node = Node.objects.create(
            uuid=NODE_UUID,
            name='screen-trend-node',
            token_hash='th_screen_trend',
            token_salt='salt_screen_trend',
        )
        Node_BaseInfo.objects.create(node=self.node, online=True)
        now_ms = int(timezone.now().timestamp() * 1000)
        self.ts_ms = now_ms - 10_000
        TelemetryNodeUsage.objects.create(
            node_uuid=NODE_UUID, ts=self.ts_ms, cpu_usage=63, memory_used=4096,
            swap_used=0, disk_io_read=1024, disk_io_write=2048,
            loadavg_1m=1.5, loadavg_5m=1.0, loadavg_15m=0.5,
        )
        TelemetryNetworkUsage.objects.create(
            node_uuid=NODE_UUID, ts=self.ts_ms, port_name='eth0',
            bytes_sent=1024 * 1024, bytes_recv=2 * 1024 * 1024,
        )

    def tearDown(self):
        """清理降级标记、遥测记录及测试节点。"""
        from src.apps.node_manager.models import Node

        _clear_degraded_key()
        TelemetryNodeUsage.objects.all().delete()
        TelemetryNetworkUsage.objects.all().delete()
        Node.objects.filter(uuid=NODE_UUID).delete()
        super().tearDown()

    def test_degraded_mode_reads_fallback_tables(self):
        """降级态下趋势五图都有序列，且序列名解析为节点名。"""
        degradation.mark_degraded('测试')
        try:
            trends = screen_data.get_trend_data()
        finally:
            _clear_degraded_key()

        assert set(trends) == {
            'cpu_trend', 'memory_trend', 'load_trend', 'disk_io_trend', 'network_trend',
        }
        cpu = trends['cpu_trend']
        assert cpu['series'], 'CPU 趋势必须有序列（降级表里有数据）'
        assert cpu['series'][0]['name'] == 'screen-trend-node'
        assert cpu['series'][0]['values'][0] == 63
        # 网络是独立超级表，验证单独一轮降级读取也生效。
        assert trends['network_trend']['series'], '网络趋势必须有序列'

    def test_hyphenated_uuid_matches_fallback_rows(self):
        """带连字符 UUID 必须能匹配降级表行并聚合出负载/IO 双线。

        旧实现把 UUID 归一成下划线形态去匹配行，永远匹配不到，导致负载与
        磁盘 IO 退化成"取前 50 行"的兜底分支。

        可区分性设计：让 **filler 节点的行时间戳更早**（排在 rows 前部），
        本节点行更晚。匹配成功时 `values[0]` 是本节点的 1.5；匹配失败走
        `rows[:50]` 兜底时第一行是 filler 的 99.0 —— 两种实现结果不同，
        断言才有保护力（单节点或同序场景新旧实现结果相同，是假断言）。
        """
        from src.apps.node_manager.models import Node, Node_BaseInfo
        from src.apps.tdengine.models import TelemetryNodeUsage

        # filler 节点：按名称排序在 screen-trend-node 之后，且时间戳更早。
        other_uuid = 'dddd4444-5555-6666-7777-888888888888'
        earlier_ts = self.ts_ms - 60_000
        Node.objects.filter(uuid=other_uuid).delete()
        other = Node.objects.create(
            uuid=other_uuid, name='zzz-filler-node',
            token_hash='th_screen_filler', token_salt='salt_screen_filler',
        )
        Node_BaseInfo.objects.update_or_create(node=other, defaults={'online': True})
        TelemetryNodeUsage.objects.update_or_create(
            node_uuid=other_uuid, ts=earlier_ts,
            defaults={
                'cpu_usage': 5, 'memory_used': 1, 'swap_used': 0,
                'disk_io_read': 1, 'disk_io_write': 1,
                'loadavg_1m': 99.0, 'loadavg_5m': 99.0, 'loadavg_15m': 99.0,
            },
        )

        try:
            degradation.mark_degraded('测试')
            try:
                trends = screen_data.get_trend_data()
            finally:
                _clear_degraded_key()

            load = trends['load_trend']
            assert load['series'], '负载趋势必须有序列'
            # 匹配成功 → 首值来自本节点（1.5）；匹配失败走 rows[:50] 兜底
            # → 首值是更早的 filler 行（99.0）。
            assert load['series'][0]['values'][0] == 1.5, (
                f"UUID 匹配失败，取到了兜底行：{load['series'][0]['values'][:2]}"
            )
        finally:
            TelemetryNodeUsage.objects.filter(node_uuid=other_uuid).delete()
            Node_BaseInfo.objects.filter(node__uuid=other_uuid).delete()
            Node.objects.filter(uuid=other_uuid).delete()

    def test_connection_error_self_heals_to_fallback(self):
        """TDengine 已配置但不可达（降级键未置位）时也必须返回降级数据。"""
        from unittest.mock import patch as mpatch

        from src.apps.tdengine.client import TDengineConnectionError

        with mpatch(
            'src.apps.tdengine.query.tdengine_client.aquery',
            side_effect=TDengineConnectionError('Connection reset by peer'),
        ), mpatch(
            'src.apps.tdengine.degradation.is_tdengine_enabled',
            return_value=True,
        ):
            trends = screen_data.get_trend_data()

        assert trends['cpu_trend']['series'], '连接异常时必须自愈读降级表'
        _clear_degraded_key()

    def test_no_online_nodes_returns_empty_contract(self):
        """没有在线节点时返回空趋势契约，不查任何存储。"""
        from src.apps.node_manager.models import Node_BaseInfo

        Node_BaseInfo.objects.filter(node__uuid=NODE_UUID).update(online=False)
        try:
            trends = screen_data.get_trend_data()
            for chart in trends.values():
                assert chart == {'labels': [], 'series': []}
        finally:
            Node_BaseInfo.objects.filter(node__uuid=NODE_UUID).update(online=True)
