"""sweep_stale_drift_runs 分支覆盖测试。

覆盖分支：
1. 无超时节点 → return 0
2. 有超时节点 → 逐一标记 TIMEOUT + 计数
3. 多个超时节点属于同一 run → _update_run_counters 只调用一次
4. 多个超时节点属于不同 run → _update_run_counters 每个只调用一次
5. timeout_count > 0 → 日志输出
"""
import uuid as _uuid
from datetime import timedelta
from unittest.mock import patch, MagicMock

from django.utils import timezone
from django.test import TestCase

from src.tests.base import BaseTestCase

from src.apps.group.drift.models import (
    DriftProbe,
    DriftProfile,
    DriftRun,
    DriftRunNodeStatus,
)
from src.apps.group.drift.scheduler import sweep_stale_drift_runs


class SweepStaleDriftRunsTest(BaseTestCase):
    """sweep_stale_drift_runs 完整分支覆盖。"""

    def _create_profile_and_run(self, *, name="test-profile", node_count=1):
        """创建 DriftProfile + DriftRun + DriftRunNodeStatus。"""
        profile = DriftProfile.objects.create(
            name=name,
            group=self.create_group(f"group-{name}"),
            enabled=True,
            interval_minutes=60,
            created_by=self.admin_user,
        )
        DriftProbe.objects.create(
            profile=profile,
            name="probe-1",
            probe_type=DriftProbe.ProbeType.SERVICE_STATUS,
            config={"service_name": "sshd"},
        )
        run = DriftRun.objects.create(
            profile=profile,
            status=DriftRun.Status.COLLECTING,
            total_nodes=node_count,
            triggered_by=self.admin_user,
        )
        nodes = []
        for i in range(node_count):
            node = self.create_node(name=f"node-{name}-{i}")
            nodes.append(node)
        return profile, run, nodes

    def _create_stale_node_status(self, run, node, minutes_overdue=10):
        """创建一个超时的 PENDING 节点状态。"""
        now = timezone.now()
        return DriftRunNodeStatus.objects.create(
            run=run,
            node=node,
            status=DriftRunNodeStatus.NodeStatus.PENDING,
            expected_at=now - timedelta(minutes=minutes_overdue),
        )

    def test_no_stale_nodes_returns_zero(self):
        """无超时节点 → return 0。"""
        profile, run, nodes = self._create_profile_and_run(node_count=1)
        # 节点状态为 SUCCESS，不是 PENDING
        DriftRunNodeStatus.objects.create(
            run=run,
            node=nodes[0],
            status=DriftRunNodeStatus.NodeStatus.SUCCESS,
            expected_at=timezone.now() - timedelta(minutes=10),
        )
        result = sweep_stale_drift_runs(now=timezone.now())
        self.assertEqual(result, 0)

    def test_stale_nodes_marked_timeout(self):
        """有超时节点 → 标记 TIMEOUT 并返回计数。"""
        profile, run, nodes = self._create_profile_and_run(node_count=2)
        ns1 = self._create_stale_node_status(run, nodes[0], minutes_overdue=10)
        ns2 = self._create_stale_node_status(run, nodes[1], minutes_overdue=5)

        with patch("src.apps.group.drift.scheduler._update_run_counters") as mock_update:
            result = sweep_stale_drift_runs(now=timezone.now())

        self.assertEqual(result, 2)
        ns1.refresh_from_db()
        ns2.refresh_from_db()
        self.assertEqual(ns1.status, DriftRunNodeStatus.NodeStatus.TIMEOUT)
        self.assertEqual(ns2.status, DriftRunNodeStatus.NodeStatus.TIMEOUT)
        # 同一 run，_update_run_counters 只调用一次
        mock_update.assert_called_once_with(run)

    def test_stale_nodes_in_different_runs(self):
        """多个超时节点属于不同 run → _update_run_counters 每个只调用一次。"""
        profile1, run1, nodes1 = self._create_profile_and_run(name="p1", node_count=1)
        profile2, run2, nodes2 = self._create_profile_and_run(name="p2", node_count=1)
        self._create_stale_node_status(run1, nodes1[0], minutes_overdue=10)
        self._create_stale_node_status(run2, nodes2[0], minutes_overdue=5)

        with patch("src.apps.group.drift.scheduler._update_run_counters") as mock_update:
            result = sweep_stale_drift_runs(now=timezone.now())

        self.assertEqual(result, 2)
        # 每个不同 run 只调用一次
        called_runs = {call.args[0] for call in mock_update.call_args_list}
        self.assertEqual(len(called_runs), 2)

    def test_future_expected_at_not_swept(self):
        """expected_at 在未来 → 不被标记。"""
        profile, run, nodes = self._create_profile_and_run(node_count=1)
        now = timezone.now()
        DriftRunNodeStatus.objects.create(
            run=run,
            node=nodes[0],
            status=DriftRunNodeStatus.NodeStatus.PENDING,
            expected_at=now + timedelta(minutes=30),
        )
        result = sweep_stale_drift_runs(now=now)
        self.assertEqual(result, 0)

    def test_non_pending_not_swept(self):
        """非 PENDING 状态的节点不被扫描。"""
        profile, run, nodes = self._create_profile_and_run(node_count=1)
        now = timezone.now()
        DriftRunNodeStatus.objects.create(
            run=run,
            node=nodes[0],
            status=DriftRunNodeStatus.NodeStatus.SUCCESS,
            expected_at=now - timedelta(minutes=10),
        )
        result = sweep_stale_drift_runs(now=now)
        self.assertEqual(result, 0)

    def test_now_parameter_default(self):
        """不传 now 参数时使用 timezone.now()。"""
        profile, run, nodes = self._create_profile_and_run(node_count=1)
        ns = self._create_stale_node_status(run, nodes[0], minutes_overdue=10)

        with patch("src.apps.group.drift.scheduler._update_run_counters"):
            result = sweep_stale_drift_runs()

        self.assertEqual(result, 1)
        ns.refresh_from_db()
        self.assertEqual(ns.status, DriftRunNodeStatus.NodeStatus.TIMEOUT)

    def test_timeout_count_triggers_info_log(self):
        """timeout_count > 0 → Log.info 被调用。"""
        profile, run, nodes = self._create_profile_and_run(node_count=1)
        self._create_stale_node_status(run, nodes[0], minutes_overdue=10)

        with patch("src.apps.group.drift.scheduler._update_run_counters"), \
             patch("src.apps.group.drift.scheduler.Log") as mock_log:
            sweep_stale_drift_runs(now=timezone.now())

        mock_log.info.assert_called()
        self.assertTrue(any("超时扫描完成" in str(call) for call in mock_log.info.call_args_list))

    def test_zero_timeout_no_info_log(self):
        """timeout_count == 0 → Log.info 不被调用（超时扫描完成日志）。"""
        with patch("src.apps.group.drift.scheduler.Log") as mock_log:
            sweep_stale_drift_runs(now=timezone.now())

        # 不应有 "超时扫描完成" 日志
        self.assertFalse(any(
            "超时扫描完成" in str(call)
            for call in mock_log.info.call_args_list
        ))

    def test_single_run_multiple_stale_nodes_updates_counters_once(self):
        """同一 run 的多个超时节点，_update_run_counters 只调用一次。"""
        profile, run, nodes = self._create_profile_and_run(node_count=3)
        for node in nodes:
            self._create_stale_node_status(run, node, minutes_overdue=10)

        with patch("src.apps.group.drift.scheduler._update_run_counters") as mock_update:
            result = sweep_stale_drift_runs(now=timezone.now())

        self.assertEqual(result, 3)
        self.assertEqual(mock_update.call_count, 1)
