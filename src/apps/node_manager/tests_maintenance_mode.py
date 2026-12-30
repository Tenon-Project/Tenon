"""节点维护模式与集群滚动维护相关的系统测试。

覆盖维护窗口状态机、集群维护批次调度与健康门控、Agent 升级、系统日志、
诊断采集、SBOM、补丁评估、漏洞扫描、Docker 空间与维护预览、插件保护规则等
场景的持久化行为与 API 安全边界。
"""

from datetime import timedelta
import asyncio
import json
import uuid
from types import SimpleNamespace
from unittest.mock import patch

from django.utils import timezone

from src.tests.base import BaseTestCase


class NodeMaintenanceModeTests(BaseTestCase):
    """节点维护模式、集群滚动维护及周边能力的测试集。"""

    def setUp(self):
        """准备测试环境并固定离线确认票据的签发结果。"""
        super().setUp()
        ticket_patcher = patch(
            "src.apps.core.guard.confirm.offline.issue_ticket",
            lambda **_kwargs: "maintenance-mode-ticket",
        )
        ticket_patcher.start()
        self.addCleanup(ticket_patcher.stop)

    def test_cluster_maintenance_timeline_returns_only_run_bound_audits(self):
        """验证集群维护时间线只返回绑定到该运行记录的审计事件。"""
        from src.apps.audit.models import Audit, AuditExtension
        from src.apps.node_manager.models import ClusterMaintenanceRun

        node = self.create_node(name="cluster-maintenance-timeline-node")
        run = ClusterMaintenanceRun.objects.create(
            requested_by=self.admin_user,
            idempotency_key="cluster-maintenance-timeline-20260716-001",
            action_type="system_maintenance",
            action_snapshot={"operation": "clean_package_cache", "packages": [], "query": "", "package_kind": "formula"},
            target_snapshot=[{"node_uuid": str(node.uuid), "name": node.name, "group_ids": []}],
            batch_policy={"batch_size": 1, "canary": True, "max_unavailable": 1},
            deadline_at=timezone.now() + timedelta(hours=1),
        )
        audit = Audit.objects.create(user=self.admin_user, action="集群滚动维护", action_id="node_manager.cluster_maintenance", module="节点管理", content="集群滚动维护 waiting_approval")
        AuditExtension.objects.create(audit=audit, schema_id="node_manager.cluster_maintenance", target_type="cluster_maintenance_run", target_id=str(run.run_id), payload={"phase": "waiting_approval", "status": "waiting_approval"})
        unrelated = Audit.objects.create(user=self.admin_user, action="集群滚动维护", action_id="node_manager.cluster_maintenance", module="节点管理", content="其他维护")
        AuditExtension.objects.create(audit=unrelated, schema_id="node_manager.cluster_maintenance", target_type="cluster_maintenance_run", target_id="00000000-0000-4000-8000-000000000000", payload={"phase": "created", "status": "draft"})

        self.auth_client()
        response = self.client.get(f"/api/cluster-maintenance-runs/{run.run_id}/timeline/")

        self.assertEqual(response.status_code, 200)
        timeline = response.json()["data"]
        self.assertEqual(len(timeline), 1)
        self.assertEqual(timeline[0]["audit_id"], audit.id)
        self.assertEqual(timeline[0]["phase"], "waiting_approval")
        self.assertEqual(timeline[0]["status"], "waiting_approval")
        self.assertEqual(timeline[0]["content"], "集群滚动维护 waiting_approval")
        self.assertTrue(timeline[0]["time"])

    def test_agent_upgrade_persists_signed_request_and_node_lifecycle(self):
        """验证 Agent 升级请求落库、签名下发、幂等重放与节点生命周期事件驱动状态流转。"""
        from src.apps.node_manager.models import Node_BaseInfo
        from src.apps.node_manager.services.agent_upgrade import AgentUpgradeRequest, AgentUpgradeService

        node = self.create_node(name="agent-upgrade-node")
        node.safe_flags = {"node_upgrade": True}
        node.save(update_fields=["safe_flags"])
        Node_BaseInfo.objects.create(node=node, online=True)
        command = AgentUpgradeRequest(
            target_version="2.0.0", source_url="https://updates.example.test/agent.tar.gz", source_sha256="a" * 64,
            requirements_url="https://updates.example.test/requirements.txt", requirements_sha256="b" * 64,
            idempotency_key="agent-upgrade-20260716-001",
        )
        with patch("src.apps.node_manager.services.agent_upgrade.default_lifecycle_control_rpc.trigger_agent_upgrade") as send, self.captureOnCommitCallbacks(execute=True):
            operation = AgentUpgradeService.create(node_uuid=str(node.uuid), command=command, actor=self.admin_user)
        operation.refresh_from_db()
        self.assertEqual(operation.status, "sent")
        self.assertEqual(operation.payload["source_url"], command.source_url)
        send.assert_called_once()
        replay = AgentUpgradeService.create(node_uuid=str(node.uuid), command=command, actor=self.admin_user)
        self.assertEqual(replay.operation_id, operation.operation_id)
        event = {"request_id": str(operation.request_id), "version": "2.0.0"}
        AgentUpgradeService.handle_node_event(str(node.uuid), {**event, "message": "开始升级", "percent": 0}, "started")
        AgentUpgradeService.handle_node_event(str(node.uuid), {**event, "message": "更新依赖", "percent": 70}, "progress")
        AgentUpgradeService.handle_node_event(str(node.uuid), {**event, "message": "更新依赖", "percent": 70}, "progress")
        operation.refresh_from_db()
        self.assertEqual(operation.status, "running")
        self.assertEqual(operation.result["percent"], 70)
        self.assertEqual(len(operation.result["logs"]), 2)
        AgentUpgradeService.handle_node_event(str(node.uuid), {**event, "message": "升级完成", "percent": 100}, "completed")
        operation.refresh_from_db()
        self.assertEqual(operation.status, "succeeded")
        self.assertEqual(operation.result["percent"], 100)
        self.assertEqual([item["message"] for item in operation.result["logs"]], ["开始升级", "更新依赖", "升级完成"])
        from src.apps.node_manager.services.system_maintenance_events import _serialize_agent_upgrade_snapshot
        self.assertEqual(_serialize_agent_upgrade_snapshot(operation)["created_at"], operation.created_at.isoformat())
        self.auth_client()
        response = self.client.get(f"/api/nodes/{node.uuid}/system-maintenance/agent-upgrades")
        self.assertEqual(response.status_code, 200)
        item = response.json()["data"]["items"][0]
        self.assertTrue(item["created_at"])
        self.assertTrue(item["completed_at"])
        self.assertEqual(item["result"]["logs"][1]["message"], "更新依赖")

    def test_agent_upgrade_rejects_non_https_artifact_urls(self):
        """验证 Agent 升级拒绝非 HTTPS 的制品下载地址。"""
        from src.apps.node_manager.models import Node_BaseInfo
        from src.apps.node_manager.services.agent_upgrade import AgentUpgradeError, AgentUpgradeRequest, AgentUpgradeService

        node = self.create_node(name="agent-upgrade-https-node")
        node.safe_flags = {"node_upgrade": True}; node.save(update_fields=["safe_flags"])
        Node_BaseInfo.objects.create(node=node, online=True)
        with self.assertRaises(AgentUpgradeError) as context:
            AgentUpgradeService.create(node_uuid=str(node.uuid), command=AgentUpgradeRequest("", "http://updates.example.test/a", "a" * 64, "https://updates.example.test/r", "b" * 64, "agent-upgrade-https-20260716"), actor=self.admin_user)
        self.assertEqual(context.exception.code, "AGENT_UPGRADE_PAYLOAD_INVALID")

    def test_agent_upgrade_timeout_releases_the_active_operation_slot(self):
        """验证超时的 Agent 升级操作被标记为 TIMEOUT 并释放活跃操作占位。"""
        from src.apps.node_manager.models import NodeAgentUpgradeOperation
        from src.apps.node_manager.services.agent_upgrade import AgentUpgradeService

        node = self.create_node(name="agent-upgrade-timeout-node")
        operation = NodeAgentUpgradeOperation.objects.create(
            node=node, requested_by=self.admin_user, request_id=uuid.uuid4(),
            idempotency_key="agent-upgrade-timeout-20260716-001", target_version="2.4.0",
            payload={}, status=NodeAgentUpgradeOperation.Status.RUNNING,
            deadline_at=timezone.now() - timedelta(minutes=1),
        )

        with self.captureOnCommitCallbacks(execute=True):
            self.assertEqual(AgentUpgradeService.expire_overdue(), 1)

        operation.refresh_from_db()
        self.assertEqual(operation.status, NodeAgentUpgradeOperation.Status.TIMEOUT)
        self.assertEqual(operation.error_code, "AGENT_UPGRADE_TIMEOUT")

    @patch("src.apps.node_manager.services.agent_upgrade.AgentUpgradeService.expire_overdue", return_value=2)
    def test_agent_upgrade_expiry_task_delegates_to_persistent_service(self, expire_overdue):
        """验证 Agent 升级过期周期任务委托给持久化服务处理。"""
        from src.apps.node_manager.tasks import tasks

        self.assertEqual(tasks().expire_agent_upgrades(), 2)
        expire_overdue.assert_called_once_with()

    def test_inventory_change_records_recent_maintenance_context_without_task_details(self):
        """验证资产变更记录关联近期维护窗口上下文且不携带任务详情。"""
        from src.apps.node_manager.models import NodeInventoryChange, NodeMaintenanceWindow
        from src.apps.node_manager.services.inventory import handle_inventory_result

        node = self.create_node(name="inventory-maintenance-context-node")
        window = NodeMaintenanceWindow.objects.create(
            node=node,
            requested_by=self.admin_user,
            idempotency_key="inventory-maintenance-context-20260716-001",
            reason="系统升级后核验资产变化",
            status=NodeMaintenanceWindow.Status.COMPLETED,
            expires_at=timezone.now() + timedelta(hours=1),
            completed_at=timezone.now(),
        )
        handle_inventory_result(str(node.uuid), {"request_id": str(uuid.uuid4()), "ok": True, "result": {"kernel": "6.1", "gpus": [{"name": "GPU-A"}]}})
        handle_inventory_result(str(node.uuid), {"request_id": str(uuid.uuid4()), "ok": True, "result": {"kernel": "6.2", "gpus": [{"name": "GPU-B"}]}})

        changes = list(NodeInventoryChange.objects.filter(node=node).order_by("field"))
        self.assertEqual([change.field for change in changes], ["gpus", "kernel"])
        self.assertTrue(all(change.severity == "warning" for change in changes))
        self.assertTrue(all(change.maintenance_context == {
            "maintenance_window_id": str(window.window_id),
            "maintenance_status": "completed",
            "cluster_run_id": "",
        } for change in changes))

    def test_cluster_maintenance_api_rejects_unknown_snapshot_fields_and_allows_global_update(self):
        """验证集群维护 API 拒绝快照未知字段与危险覆盖项，允许合法的全局更新操作。"""
        from src.apps.node_manager.models import ClusterMaintenanceRun, Node_BaseInfo

        node = self.create_node(name="cluster-maintenance-api-node")
        Node_BaseInfo.objects.create(node=node, online=True)
        self.auth_client()
        response = self.client.post(
            "/api/cluster-maintenance-runs/",
            data=json.dumps({
                "node_uuids": [str(node.uuid)],
                "action_type": "system_maintenance",
                "action_snapshot": {"operation": "clean_package_cache", "shell": "rm -rf /"},
                "batch_size": 1,
                "canary": True,
                "max_unavailable": 1,
                "deadline_minutes": 30,
                "idempotency_key": "cluster-maintenance-api-20260716-001",
            }),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 400)
        self.assertFalse(ClusterMaintenanceRun.objects.exists())

        response = self.client.post(
            "/api/cluster-maintenance-runs/",
            data=json.dumps({
                "node_uuids": [str(node.uuid)], "action_type": "system_maintenance",
                "action_snapshot": {"operation": "clean_package_cache"}, "batch_size": 1,
                "max_unavailable": 1, "deadline_minutes": 30,
                "health_policy": {"minimum_agent_version": "1.2", "unsafe_override": True},
                "idempotency_key": "cluster-maintenance-api-health-20260716-001",
            }), content_type="application/json",
        )
        self.assertEqual(response.status_code, 400)
        self.assertFalse(ClusterMaintenanceRun.objects.exists())

        response = self.client.post(
            "/api/cluster-maintenance-runs/",
            data=json.dumps({
                "node_uuids": [str(node.uuid)],
                "action_type": "system_maintenance",
                "action_snapshot": {"operation": "upgrade_all_packages", "packages": [], "query": "", "package_kind": "formula"},
                "batch_size": 1,
                "canary": True,
                "max_unavailable": 1,
                "deadline_minutes": 30,
                "idempotency_key": "cluster-maintenance-api-20260716-002",
            }),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 202)
        run = ClusterMaintenanceRun.objects.get()
        self.assertEqual(run.action_snapshot["operation"], "upgrade_all_packages")

    def test_cluster_maintenance_rejects_direct_package_cache_cleanup_without_frozen_preview(self):
        """验证未提供冻结预览时集群维护拒绝直接执行包缓存清理。"""
        from src.apps.node_manager.services.cluster_maintenance import ClusterMaintenanceError, validate_action_snapshot

        with self.assertRaises(ClusterMaintenanceError) as context:
            validate_action_snapshot("system_maintenance", {"operation": "clean_package_cache"})
        self.assertEqual(context.exception.code, "CLUSTER_ACTION_ADAPTER_MISSING")

    def test_cluster_manual_release_allows_timed_out_health_gate(self):
        """验证人工放行可将超时的健康门控转为手动放行并推进批次。"""
        from src.apps.node_manager.models import (
            ClusterMaintenanceBatch,
            ClusterMaintenanceNodeRun,
            ClusterMaintenanceRun,
            HealthGateResult,
        )
        from src.apps.node_manager.services.cluster_maintenance import ClusterMaintenanceService

        node = self.create_node(name="cluster-manual-release-node")
        run = ClusterMaintenanceRun.objects.create(
            requested_by=self.admin_user,
            idempotency_key="cluster-maintenance-manual-20260716-001",
            action_type="system_operation",
            action_snapshot={"operation": "reboot"},
            target_snapshot=[{"node_uuid": str(node.uuid), "name": node.name, "group_ids": []}],
            batch_policy={"batch_size": 1, "canary": True, "max_unavailable": 1},
            status=ClusterMaintenanceRun.Status.WAITING_MANUAL_RELEASE,
            deadline_at=timezone.now() + timedelta(hours=1),
        )
        batch = ClusterMaintenanceBatch.objects.create(
            run=run,
            ordinal=1,
            target_snapshot=run.target_snapshot,
            status=ClusterMaintenanceBatch.Status.PAUSED,
        )
        node_run = ClusterMaintenanceNodeRun.objects.create(
            run=run,
            batch=batch,
            node=node,
            target_snapshot=run.target_snapshot[0],
            operation_snapshot=run.action_snapshot,
            status=ClusterMaintenanceNodeRun.Status.WAITING_HEALTH_GATE,
        )
        gate = HealthGateResult.objects.create(
            run=run,
            batch=batch,
            check_name="node_online",
            status=HealthGateResult.Status.TIMED_OUT,
        )
        with self.captureOnCommitCallbacks(execute=False) as callbacks:
            released = ClusterMaintenanceService.manual_release(
                str(batch.batch_id), actor=self.admin_user, reason="经人工核验允许继续",
            )
        self.assertEqual(released.status, ClusterMaintenanceBatch.Status.SUCCEEDED)
        self.assertEqual(len(callbacks), 2)
        node_run.refresh_from_db()
        gate.refresh_from_db()
        run.refresh_from_db()
        self.assertEqual(node_run.status, ClusterMaintenanceNodeRun.Status.SUCCEEDED)
        self.assertEqual(gate.status, HealthGateResult.Status.MANUALLY_RELEASED)
        self.assertEqual(gate.manual_released_by, self.admin_user)
        self.assertEqual(run.status, ClusterMaintenanceRun.Status.WAITING_HEALTH_GATE)

    def test_cluster_health_gate_batches_one_thousand_nodes(self):
        from django.db import connection
        from django.test.utils import CaptureQueriesContext
        from src.apps.node_manager.models import (
            ClusterMaintenanceBatch, ClusterMaintenanceNodeRun, ClusterMaintenanceRun,
            HealthGateResult, Node, NodeInventorySnapshot, NodePackageSnapshot, Node_BaseInfo,
        )
        from src.apps.node_manager.services.cluster_maintenance import ClusterMaintenanceService

        nodes = Node.objects.bulk_create([
            Node(name=f"gate-{i}", token_hash=uuid.uuid4().hex, token_salt=uuid.uuid4().hex)
            for i in range(1000)
        ])
        Node_BaseInfo.objects.bulk_create([Node_BaseInfo(node=node, online=True) for node in nodes])
        run = ClusterMaintenanceRun.objects.create(
            requested_by=self.admin_user, idempotency_key="gate-batch", action_type="system_maintenance",
            action_snapshot={}, target_snapshot=[],
            batch_policy={"health_policy": {"minimum_agent_version": "1.2.0", "require_time_synchronized": True, "max_attempts": 1}},
            status=ClusterMaintenanceRun.Status.WAITING_HEALTH_GATE, deadline_at=timezone.now() + timedelta(hours=1),
        )
        batch = ClusterMaintenanceBatch.objects.create(
            run=run, ordinal=1, target_snapshot=[], status=ClusterMaintenanceBatch.Status.WAITING_HEALTH_GATE)
        ClusterMaintenanceNodeRun.objects.bulk_create([
            ClusterMaintenanceNodeRun(run=run, batch=batch, node=node,
                status=ClusterMaintenanceNodeRun.Status.WAITING_HEALTH_GATE) for node in nodes
        ])
        gate = HealthGateResult.objects.create(run=run, batch=batch, check_name="node_online", deadline_at=run.deadline_at)
        with self.captureOnCommitCallbacks(execute=False), CaptureQueriesContext(connection) as queries:
            ClusterMaintenanceService.evaluate_health_gate(str(batch.batch_id))
        for model in (Node_BaseInfo, NodeInventorySnapshot, NodePackageSnapshot):
            self.assertEqual(sum(model._meta.db_table in q["sql"] for q in queries), 5)
        gate.refresh_from_db()
        self.assertEqual(gate.status, HealthGateResult.Status.FAILED)
        self.assertEqual(len(gate.result["failures"]), 2000)

    def test_cluster_health_gate_enforces_frozen_agent_and_time_policy(self):
        """验证健康门控按冻结策略校验 Agent 最低版本与时间同步状态，失败时暂停批次。"""
        from src.apps.node_manager.models import (
            ClusterMaintenanceBatch, ClusterMaintenanceNodeRun, ClusterMaintenanceRun,
            HealthGateResult, NodeInventorySnapshot, NodePackageSnapshot, Node_BaseInfo,
        )
        from src.apps.node_manager.services.cluster_maintenance import ClusterMaintenanceService

        node = self.create_node(name="cluster-health-policy-node")
        Node_BaseInfo.objects.create(node=node, online=True)
        NodePackageSnapshot.objects.create(node=node, request_id=uuid.uuid4(), platform="linux", package_manager="apt-get", agent_version="1.0.0", content_sha256="h" * 64, packages=[])
        NodeInventorySnapshot.objects.create(node=node, request_id=uuid.uuid4(), content_sha256="i" * 64, inventory={"time_synchronization_state": "unsynchronized"})
        target = [{"node_uuid": str(node.uuid), "name": node.name, "group_ids": []}]
        run = ClusterMaintenanceRun.objects.create(
            requested_by=self.admin_user, idempotency_key="cluster-health-policy-20260716-001", action_type="system_maintenance",
            action_snapshot={"operation": "clean_package_cache"}, target_snapshot=target,
            batch_policy={"health_policy": {"minimum_agent_version": "1.2.0", "require_time_synchronized": True, "max_attempts": 1}},
            status=ClusterMaintenanceRun.Status.WAITING_HEALTH_GATE, deadline_at=timezone.now() + timedelta(hours=1),
        )
        batch = ClusterMaintenanceBatch.objects.create(run=run, ordinal=1, target_snapshot=target, status=ClusterMaintenanceBatch.Status.WAITING_HEALTH_GATE)
        ClusterMaintenanceNodeRun.objects.create(run=run, batch=batch, node=node, target_snapshot=target[0], operation_snapshot=run.action_snapshot, status=ClusterMaintenanceNodeRun.Status.WAITING_HEALTH_GATE)
        gate = HealthGateResult.objects.create(run=run, batch=batch, check_name="node_online", deadline_at=run.deadline_at)

        with self.captureOnCommitCallbacks(execute=False):
            ClusterMaintenanceService.evaluate_health_gate(str(batch.batch_id))
        gate.refresh_from_db()
        batch.refresh_from_db()
        self.assertEqual(gate.status, HealthGateResult.Status.FAILED)
        self.assertEqual(batch.status, ClusterMaintenanceBatch.Status.PAUSED)
        self.assertEqual(len(gate.result["failures"]), 2)

    def test_cluster_health_gate_retries_then_times_out_without_advancing(self):
        """验证健康门控先重试、超时后失败且不推进批次，最终转入等待人工放行。"""
        from src.apps.node_manager.models import ClusterMaintenanceBatch, ClusterMaintenanceNodeRun, ClusterMaintenanceRun, HealthGateResult, Node_BaseInfo
        from src.apps.node_manager.services.cluster_maintenance import ClusterMaintenanceService

        node = self.create_node(name="cluster-health-retry-node")
        Node_BaseInfo.objects.create(node=node, online=False)
        target = [{"node_uuid": str(node.uuid), "name": node.name, "group_ids": []}]
        run = ClusterMaintenanceRun.objects.create(
            requested_by=self.admin_user, idempotency_key="cluster-health-retry-20260716-001",
            action_type="system_maintenance", action_snapshot={"operation": "clean_package_cache"},
            target_snapshot=target,
            batch_policy={"health_policy": {"timeout_seconds": 30, "retry_interval_seconds": 10, "max_attempts": 2}},
            status=ClusterMaintenanceRun.Status.WAITING_HEALTH_GATE, deadline_at=timezone.now() + timedelta(hours=1),
        )
        batch = ClusterMaintenanceBatch.objects.create(run=run, ordinal=1, target_snapshot=target, status=ClusterMaintenanceBatch.Status.WAITING_HEALTH_GATE)
        ClusterMaintenanceNodeRun.objects.create(run=run, batch=batch, node=node, target_snapshot=target[0], operation_snapshot=run.action_snapshot, status=ClusterMaintenanceNodeRun.Status.WAITING_HEALTH_GATE)
        gate = HealthGateResult.objects.create(run=run, batch=batch, check_name="node_online", deadline_at=timezone.now() + timedelta(minutes=1))

        with self.captureOnCommitCallbacks(execute=False):
            ClusterMaintenanceService.evaluate_health_gate(str(batch.batch_id))
        gate.refresh_from_db()
        self.assertEqual(gate.status, HealthGateResult.Status.PENDING)
        self.assertEqual(gate.attempt, 1)
        self.assertEqual(gate.result["remaining_attempts"], 1)
        HealthGateResult.objects.filter(result_id=gate.result_id).update(checked_at=timezone.now() - timedelta(seconds=11))
        with self.captureOnCommitCallbacks(execute=False):
            ClusterMaintenanceService.evaluate_health_gate(str(batch.batch_id))
        gate.refresh_from_db(); batch.refresh_from_db(); run.refresh_from_db()
        self.assertEqual(gate.status, HealthGateResult.Status.FAILED)
        self.assertEqual(batch.status, ClusterMaintenanceBatch.Status.PAUSED)
        self.assertEqual(run.status, ClusterMaintenanceRun.Status.WAITING_MANUAL_RELEASE)

    def test_cluster_health_gate_timeout_requires_manual_release(self):
        """验证健康门控超时后批次暂停并需要人工放行。"""
        from src.apps.node_manager.models import ClusterMaintenanceBatch, ClusterMaintenanceRun, HealthGateResult
        from src.apps.node_manager.services.cluster_maintenance import ClusterMaintenanceService

        node = self.create_node(name="cluster-health-timeout-node")
        target = [{"node_uuid": str(node.uuid), "name": node.name, "group_ids": []}]
        run = ClusterMaintenanceRun.objects.create(
            requested_by=self.admin_user, idempotency_key="cluster-health-timeout-20260716-001",
            action_type="system_maintenance", action_snapshot={"operation": "clean_package_cache"}, target_snapshot=target,
            batch_policy={"health_policy": {}}, status=ClusterMaintenanceRun.Status.WAITING_HEALTH_GATE,
            deadline_at=timezone.now() + timedelta(hours=1),
        )
        batch = ClusterMaintenanceBatch.objects.create(run=run, ordinal=1, target_snapshot=target, status=ClusterMaintenanceBatch.Status.WAITING_HEALTH_GATE)
        gate = HealthGateResult.objects.create(run=run, batch=batch, check_name="node_online", deadline_at=timezone.now() - timedelta(seconds=1))
        with self.captureOnCommitCallbacks(execute=False):
            ClusterMaintenanceService.evaluate_health_gate(str(batch.batch_id))
        gate.refresh_from_db(); batch.refresh_from_db(); run.refresh_from_db()
        self.assertEqual(gate.status, HealthGateResult.Status.TIMED_OUT)
        self.assertEqual(batch.status, ClusterMaintenanceBatch.Status.PAUSED)
        self.assertEqual(run.status, ClusterMaintenanceRun.Status.WAITING_MANUAL_RELEASE)

    def test_cluster_health_gate_persists_batch_deadline_from_frozen_policy(self):
        """验证协调器按冻结策略把健康门控截止时间持久化到批次。"""
        from src.apps.node_manager.models import ClusterMaintenanceBatch, ClusterMaintenanceNodeRun, ClusterMaintenanceRun, HealthGateResult, Node_BaseInfo
        from src.apps.node_manager.services.cluster_maintenance import ClusterMaintenanceService

        node = self.create_node(name="cluster-health-deadline-node")
        Node_BaseInfo.objects.create(node=node, online=True)
        target = [{"node_uuid": str(node.uuid), "name": node.name, "group_ids": []}]
        run = ClusterMaintenanceRun.objects.create(
            requested_by=self.admin_user, idempotency_key="cluster-health-deadline-20260716-001",
            action_type="system_maintenance", action_snapshot={"operation": "clean_package_cache"}, target_snapshot=target,
            batch_policy={"health_policy": {"timeout_seconds": 30}}, status=ClusterMaintenanceRun.Status.EXECUTING,
            deadline_at=timezone.now() + timedelta(hours=1),
        )
        batch = ClusterMaintenanceBatch.objects.create(run=run, ordinal=1, target_snapshot=target, status=ClusterMaintenanceBatch.Status.EXECUTING)
        ClusterMaintenanceNodeRun.objects.create(run=run, batch=batch, node=node, target_snapshot=target[0], operation_snapshot=run.action_snapshot, status=ClusterMaintenanceNodeRun.Status.WAITING_HEALTH_GATE)
        with self.captureOnCommitCallbacks(execute=False):
            ClusterMaintenanceService.reconcile(str(run.run_id))
        batch.refresh_from_db()
        gate = HealthGateResult.objects.get(run=run, batch=batch, check_name="node_online")
        self.assertIsNotNone(batch.health_deadline_at)
        self.assertEqual(batch.health_deadline_at, gate.deadline_at)
        self.assertLessEqual(batch.health_deadline_at, timezone.now() + timedelta(seconds=31))

    def test_cluster_failure_recovers_maintenance_window_only_after_node_operation_is_terminal(self):
        """验证失败批次恢复时仅在节点操作到达终态后才退出维护窗口。"""
        from src.apps.node_manager.models import ClusterMaintenanceBatch, ClusterMaintenanceNodeRun, ClusterMaintenanceRun, NodeMaintenanceWindow
        from src.apps.node_manager.services.cluster_maintenance import ClusterMaintenanceService

        node = self.create_node(name="cluster-recovery-window-node")
        target = [{"node_uuid": str(node.uuid), "name": node.name, "group_ids": []}]
        run = ClusterMaintenanceRun.objects.create(
            requested_by=self.admin_user, idempotency_key="cluster-recovery-window-20260716-001",
            action_type="system_maintenance", action_snapshot={"operation": "clean_package_cache"}, target_snapshot=target,
            batch_policy={}, status=ClusterMaintenanceRun.Status.PAUSED, deadline_at=timezone.now() + timedelta(hours=1),
        )
        batch = ClusterMaintenanceBatch.objects.create(run=run, ordinal=1, target_snapshot=target, status=ClusterMaintenanceBatch.Status.PAUSED)
        window = NodeMaintenanceWindow.objects.create(
            node=node, requested_by=self.admin_user, cluster_run=run,
            idempotency_key="cluster-recovery-window-mode-20260716-001", reason="失败批次恢复",
            status=NodeMaintenanceWindow.Status.ACTIVE, expires_at=timezone.now() + timedelta(hours=1),
        )
        node_run = ClusterMaintenanceNodeRun.objects.create(
            run=run, batch=batch, node=node, target_snapshot=target[0], operation_snapshot=run.action_snapshot,
            maintenance_window=window, status=ClusterMaintenanceNodeRun.Status.EXECUTING,
        )
        ClusterMaintenanceService._recover_paused_batch(str(batch.batch_id))
        node_run.refresh_from_db()
        self.assertEqual(node_run.status, ClusterMaintenanceNodeRun.Status.EXECUTING)

        node_run.status = ClusterMaintenanceNodeRun.Status.FAILED
        node_run.save(update_fields=["status"])
        with patch("src.apps.node_manager.services.maintenance_mode.NodeMaintenanceModeService.exit") as exit_window:
            with self.captureOnCommitCallbacks(execute=True):
                ClusterMaintenanceService._recover_paused_batch(str(batch.batch_id))
        exit_window.assert_called_once_with(str(window.window_id))
        node_run.refresh_from_db()
        self.assertEqual(node_run.status, ClusterMaintenanceNodeRun.Status.FAILED)
        self.assertEqual(node_run.recovery_action["status"], "succeeded")

    def test_cluster_maintenance_recovery_pauses_only_overdue_runs(self):
        """验证集群维护恢复任务只暂停超过截止时间的运行记录。"""
        from src.apps.cluster_maintenance.tasks import reconcile_active_runs
        from src.apps.node_manager.models import ClusterMaintenanceBatch, ClusterMaintenanceRun

        node = self.create_node(name="cluster-recovery-node")
        run = ClusterMaintenanceRun.objects.create(
            requested_by=self.admin_user,
            idempotency_key="cluster-maintenance-recovery-20260716-001",
            action_type="system_operation",
            action_snapshot={"operation": "reboot"},
            target_snapshot=[{"node_uuid": str(node.uuid), "name": node.name, "group_ids": []}],
            batch_policy={"batch_size": 1, "canary": True, "max_unavailable": 1},
            status=ClusterMaintenanceRun.Status.EXECUTING,
            deadline_at=timezone.now() - timedelta(minutes=1),
        )
        batch = ClusterMaintenanceBatch.objects.create(
            run=run,
            ordinal=1,
            target_snapshot=run.target_snapshot,
            status=ClusterMaintenanceBatch.Status.EXECUTING,
        )
        with self.captureOnCommitCallbacks(execute=False):
            result = reconcile_active_runs()
        run.refresh_from_db()
        batch.refresh_from_db()
        self.assertEqual(result["paused_overdue"], 1)
        self.assertEqual(run.status, ClusterMaintenanceRun.Status.PAUSED)
        self.assertIn("截止时间", run.failure_reason)
        self.assertEqual(batch.status, ClusterMaintenanceBatch.Status.PAUSED)

    def test_cluster_maintenance_freezes_targets_and_separates_shared_group_nodes(self):
        """验证集群维护冻结目标快照并把共享节点组的节点分批隔离。"""
        from src.apps.group.manager.repositories.node_membership_repository import node_membership_repo
        from src.apps.node_manager.models import ClusterMaintenanceNodeRun, Node_BaseInfo
        from src.apps.node_manager.services.cluster_maintenance import ClusterMaintenanceRequest, ClusterMaintenanceService

        first, second, third = (self.create_node(name=f"cluster-maintenance-{index}") for index in range(3))
        for node in (first, second, third):
            Node_BaseInfo.objects.create(node=node, online=True)
        group = self.create_group("cluster-maintenance-ha")
        node_membership_repo.add_node_to_group(first, group)
        node_membership_repo.add_node_to_group(second, group)
        run = ClusterMaintenanceService.create(ClusterMaintenanceRequest(
            node_uuids=(str(first.uuid), str(second.uuid), str(third.uuid)),
            action_type="system_maintenance",
            action_snapshot={"operation": "install_system_updates"},
            batch_size=2,
            canary=True,
            max_unavailable=2,
            idempotency_key="cluster-maintenance-20260716-001",
            deadline_at=timezone.now() + timedelta(hours=2),
        ), actor=self.admin_user)
        batches = list(run.batches.order_by("ordinal"))
        self.assertEqual(len(batches[0].target_snapshot), 1)
        self.assertEqual(ClusterMaintenanceNodeRun.objects.filter(run=run).count(), 3)
        for batch in batches:
            group_sets = [set(item["group_ids"]) for item in batch.target_snapshot]
            for left, right in zip(group_sets, group_sets[1:]):
                self.assertFalse(left.intersection(right))

    def test_cluster_maintenance_uses_frozen_percentage_batch_policy(self):
        """验证集群维护按冻结的百分比批次策略计算生效批次大小并切分批次。"""
        from src.apps.node_manager.models import Node_BaseInfo
        from src.apps.node_manager.services.cluster_maintenance import ClusterMaintenanceRequest, ClusterMaintenanceService

        nodes = [self.create_node(name=f"cluster-percentage-{index}") for index in range(3)]
        for node in nodes:
            Node_BaseInfo.objects.create(node=node, online=True)
        run = ClusterMaintenanceService.create(ClusterMaintenanceRequest(
            node_uuids=tuple(str(node.uuid) for node in nodes), action_type="system_maintenance",
            action_snapshot={"operation": "install_system_updates"}, batch_size=1, batch_percentage=50,
            canary=False, max_unavailable=2, idempotency_key="cluster-maintenance-percentage-20260716-001",
            deadline_at=timezone.now() + timedelta(hours=2),
        ), actor=self.admin_user)

        self.assertEqual(run.batch_policy["batch_percentage"], 50)
        self.assertEqual(run.batch_policy["effective_batch_size"], 2)
        self.assertEqual([len(batch.target_snapshot) for batch in run.batches.order_by("ordinal")], [2, 1])

    def test_cluster_maintenance_rejects_idempotency_key_reused_with_different_target_or_policy(self):
        """验证幂等键被用于不同目标或批次策略时返回冲突错误。"""
        from src.apps.node_manager.models import Node_BaseInfo
        from src.apps.node_manager.services.cluster_maintenance import (
            ClusterMaintenanceError,
            ClusterMaintenanceRequest,
            ClusterMaintenanceService,
        )

        first = self.create_node(name="cluster-idempotency-first")
        second = self.create_node(name="cluster-idempotency-second")
        for node in (first, second):
            Node_BaseInfo.objects.create(node=node, online=True)
        request = ClusterMaintenanceRequest(
            node_uuids=(str(first.uuid),), action_type="system_maintenance",
            action_snapshot={"operation": "install_system_updates"}, batch_size=1, canary=True,
            max_unavailable=1, idempotency_key="cluster-idempotency-20260716-001",
            deadline_at=timezone.now() + timedelta(hours=2),
        )
        created = ClusterMaintenanceService.create(request, actor=self.admin_user)
        self.assertEqual(ClusterMaintenanceService.create(request, actor=self.admin_user).run_id, created.run_id)

        with self.assertRaises(ClusterMaintenanceError) as target_conflict:
            ClusterMaintenanceService.create(
                ClusterMaintenanceRequest(
                    node_uuids=(str(second.uuid),), action_type=request.action_type,
                    action_snapshot=request.action_snapshot, batch_size=1, canary=True,
                    max_unavailable=1, idempotency_key=request.idempotency_key,
                    deadline_at=request.deadline_at,
                ),
                actor=self.admin_user,
            )
        self.assertEqual(target_conflict.exception.code, "IDEMPOTENCY_KEY_CONFLICT")

        with self.assertRaises(ClusterMaintenanceError) as policy_conflict:
            ClusterMaintenanceService.create(
                ClusterMaintenanceRequest(
                    node_uuids=request.node_uuids, action_type=request.action_type,
                    action_snapshot=request.action_snapshot, batch_size=1, canary=False,
                    max_unavailable=1, idempotency_key=request.idempotency_key,
                    deadline_at=request.deadline_at,
                ),
                actor=self.admin_user,
            )
        self.assertEqual(policy_conflict.exception.code, "IDEMPOTENCY_KEY_CONFLICT")

    def test_cluster_maintenance_caps_effective_batch_by_frozen_max_concurrency(self):
        """验证生效批次大小被冻结的最大并发数封顶。"""
        from src.apps.node_manager.models import Node_BaseInfo
        from src.apps.node_manager.services.cluster_maintenance import ClusterMaintenanceRequest, ClusterMaintenanceService

        nodes = [self.create_node(name=f"cluster-concurrency-{index}") for index in range(3)]
        for node in nodes:
            Node_BaseInfo.objects.create(node=node, online=True)
        run = ClusterMaintenanceService.create(ClusterMaintenanceRequest(
            node_uuids=tuple(str(node.uuid) for node in nodes), action_type="system_maintenance",
            action_snapshot={"operation": "install_system_updates"}, batch_size=3, batch_percentage=100,
            max_concurrent=1, canary=False, max_unavailable=1,
            idempotency_key="cluster-maintenance-concurrency-20260716-001", deadline_at=timezone.now() + timedelta(hours=2),
        ), actor=self.admin_user)
        self.assertEqual(run.batch_policy["requested_batch_size"], 3)
        self.assertEqual(run.batch_policy["effective_batch_size"], 1)
        self.assertEqual(run.batch_policy["max_concurrent"], 1)
        self.assertEqual([len(batch.target_snapshot) for batch in run.batches.order_by("ordinal")], [1, 1, 1])

    def test_cluster_maintenance_dispatches_agent_upgrade_through_persistent_operation(self):
        """验证集群维护批次通过持久化操作记录派发 Agent 升级。"""
        from src.apps.node_manager.models import ClusterMaintenanceBatch, ClusterMaintenanceNodeRun, ClusterMaintenanceRun, Node_BaseInfo
        from src.apps.node_manager.services.cluster_maintenance import ClusterMaintenanceService, validate_action_snapshot

        node = self.create_node(name="cluster-agent-upgrade-node")
        node.safe_flags = {"node_upgrade": True}; node.save(update_fields=["safe_flags"])
        Node_BaseInfo.objects.create(node=node, online=True)
        snapshot = validate_action_snapshot("agent_upgrade", {"target_version": "2.0", "source_url": "https://updates.example.test/a", "source_sha256": "a" * 64, "requirements_url": "https://updates.example.test/r", "requirements_sha256": "b" * 64})
        target = [{"node_uuid": str(node.uuid), "name": node.name, "group_ids": []}]
        run = ClusterMaintenanceRun.objects.create(requested_by=self.admin_user, idempotency_key="cluster-agent-upgrade-20260716-001", action_type="agent_upgrade", action_snapshot=snapshot, target_snapshot=target, batch_policy={}, status=ClusterMaintenanceRun.Status.EXECUTING, deadline_at=timezone.now() + timedelta(hours=1))
        batch = ClusterMaintenanceBatch.objects.create(run=run, ordinal=1, target_snapshot=target, status=ClusterMaintenanceBatch.Status.EXECUTING)
        node_run = ClusterMaintenanceNodeRun.objects.create(run=run, batch=batch, node=node, target_snapshot=target[0], operation_snapshot=snapshot, status=ClusterMaintenanceNodeRun.Status.DRAINING)
        with patch("src.apps.node_manager.services.agent_upgrade.default_lifecycle_control_rpc.trigger_agent_upgrade"), self.captureOnCommitCallbacks(execute=True):
            ClusterMaintenanceService._dispatch_batch(str(run.run_id), str(batch.batch_id))
        node_run.refresh_from_db()
        self.assertEqual(node_run.status, "executing")
        self.assertIsNotNone(node_run.operation_request_id)

    def test_cluster_maintenance_cancel_stops_package_operation_after_commit_and_exits_window(self):
        """验证取消集群维护在事务提交后停止包操作并退出维护窗口。"""
        import uuid
        from src.apps.node_manager.models import ClusterMaintenanceBatch, ClusterMaintenanceNodeRun, ClusterMaintenanceRun, NodeMaintenanceWindow
        from src.apps.node_manager.services.cluster_maintenance import ClusterMaintenanceService

        node = self.create_node(name="cluster-cancel-maintenance-node")
        run = ClusterMaintenanceRun.objects.create(
            requested_by=self.admin_user, idempotency_key="cluster-cancel-maintenance-20260716-001",
            action_type="system_maintenance", action_snapshot={"operation": "clean_package_cache", "packages": [], "query": "", "package_kind": "formula"},
            target_snapshot=[{"node_uuid": str(node.uuid), "name": node.name, "group_ids": []}],
            batch_policy={"batch_size": 1, "canary": True, "max_unavailable": 1},
            status=ClusterMaintenanceRun.Status.EXECUTING, deadline_at=timezone.now() + timedelta(hours=1),
        )
        batch = ClusterMaintenanceBatch.objects.create(run=run, ordinal=1, target_snapshot=run.target_snapshot, status=ClusterMaintenanceBatch.Status.EXECUTING)
        window = NodeMaintenanceWindow.objects.create(
            node=node, requested_by=self.admin_user, cluster_run=run, reason="滚动维护", task_strategy="drain",
            idempotency_key="cluster-cancel-window-20260716-001", status=NodeMaintenanceWindow.Status.ACTIVE,
            expires_at=timezone.now() + timedelta(hours=1),
        )
        node_run = ClusterMaintenanceNodeRun.objects.create(
            run=run, batch=batch, node=node, target_snapshot=run.target_snapshot[0], operation_snapshot=run.action_snapshot,
            status=ClusterMaintenanceNodeRun.Status.EXECUTING, operation_request_id=uuid.uuid4(), maintenance_window=window,
        )
        with patch("src.apps.node_manager.services.system_maintenance.NodeMaintenanceService.cancel") as cancel_operation, patch(
            "src.apps.node_manager.services.maintenance_mode.NodeMaintenanceModeService.exit"
        ) as exit_window, self.captureOnCommitCallbacks(execute=True):
            cancelled = ClusterMaintenanceService.cancel(str(run.run_id))
        self.assertEqual(cancelled.status, ClusterMaintenanceRun.Status.CANCELLED)
        node_run.refresh_from_db()
        batch.refresh_from_db()
        self.assertEqual(node_run.status, ClusterMaintenanceNodeRun.Status.CANCELLED)
        self.assertEqual(batch.status, ClusterMaintenanceBatch.Status.CANCELLED)
        cancel_operation.assert_called_once()
        self.assertEqual(cancel_operation.call_args.args[:2], (str(node_run.operation_request_id), self.admin_user))
        self.assertEqual(str(cancel_operation.call_args.kwargs["node"].uuid), str(node.uuid))
        exit_window.assert_called_once_with(str(window.window_id))

    def test_cluster_maintenance_cancel_rejects_dispatched_power_operation(self):
        """验证已派发的电源操作（如重启）不允许取消集群维护。"""
        import uuid
        from src.apps.node_manager.models import ClusterMaintenanceBatch, ClusterMaintenanceNodeRun, ClusterMaintenanceRun
        from src.apps.node_manager.services.cluster_maintenance import ClusterMaintenanceError, ClusterMaintenanceService

        node = self.create_node(name="cluster-cancel-power-node")
        run = ClusterMaintenanceRun.objects.create(
            requested_by=self.admin_user, idempotency_key="cluster-cancel-power-20260716-001",
            action_type="system_operation", action_snapshot={"operation": "reboot"},
            target_snapshot=[{"node_uuid": str(node.uuid), "name": node.name, "group_ids": []}],
            batch_policy={"batch_size": 1, "canary": True, "max_unavailable": 1},
            status=ClusterMaintenanceRun.Status.EXECUTING, deadline_at=timezone.now() + timedelta(hours=1),
        )
        batch = ClusterMaintenanceBatch.objects.create(run=run, ordinal=1, target_snapshot=run.target_snapshot, status=ClusterMaintenanceBatch.Status.EXECUTING)
        ClusterMaintenanceNodeRun.objects.create(
            run=run, batch=batch, node=node, target_snapshot=run.target_snapshot[0], operation_snapshot=run.action_snapshot,
            status=ClusterMaintenanceNodeRun.Status.EXECUTING, operation_request_id=uuid.uuid4(),
        )
        with self.assertRaises(ClusterMaintenanceError) as raised:
            ClusterMaintenanceService.cancel(str(run.run_id))
        self.assertEqual(raised.exception.code, "CLUSTER_CANCEL_UNSAFE")
        run.refresh_from_db()
        self.assertEqual(run.status, ClusterMaintenanceRun.Status.EXECUTING)

    def test_cluster_maintenance_cancel_rejects_dispatched_agent_upgrade(self):
        """验证已派发的 Agent 升级不允许取消集群维护。"""
        import uuid
        from src.apps.node_manager.models import ClusterMaintenanceBatch, ClusterMaintenanceNodeRun, ClusterMaintenanceRun
        from src.apps.node_manager.services.cluster_maintenance import ClusterMaintenanceError, ClusterMaintenanceService

        node = self.create_node(name="cluster-cancel-agent-upgrade-node")
        target = [{"node_uuid": str(node.uuid), "name": node.name, "group_ids": []}]
        run = ClusterMaintenanceRun.objects.create(
            requested_by=self.admin_user, idempotency_key="cluster-cancel-agent-upgrade-20260716-001",
            action_type="agent_upgrade", action_snapshot={}, target_snapshot=target,
            batch_policy={"batch_size": 1, "canary": True, "max_unavailable": 1},
            status=ClusterMaintenanceRun.Status.EXECUTING, deadline_at=timezone.now() + timedelta(hours=1),
        )
        batch = ClusterMaintenanceBatch.objects.create(
            run=run, ordinal=1, target_snapshot=target, status=ClusterMaintenanceBatch.Status.EXECUTING,
        )
        ClusterMaintenanceNodeRun.objects.create(
            run=run, batch=batch, node=node, target_snapshot=target[0], operation_snapshot={},
            status=ClusterMaintenanceNodeRun.Status.EXECUTING, operation_request_id=uuid.uuid4(),
        )

        with self.assertRaises(ClusterMaintenanceError) as raised:
            ClusterMaintenanceService.cancel(str(run.run_id))

        self.assertEqual(raised.exception.code, "CLUSTER_CANCEL_UNSAFE")
        run.refresh_from_db()
        self.assertEqual(run.status, ClusterMaintenanceRun.Status.EXECUTING)

    def test_cluster_system_management_snapshot_rejects_unknown_fields_and_allows_typed_service_restart(self):
        """验证系统管理快照拒绝未知字段，并允许类型化的服务重启操作通过校验。"""
        from src.apps.node_manager.services.cluster_maintenance import ClusterMaintenanceError, validate_action_snapshot

        with self.assertRaises(ClusterMaintenanceError) as raised:
            validate_action_snapshot("system_management", {
                "domain": "service", "operation": "restart", "resource_id": "sshd", "shell": "systemctl restart sshd",
            })
        self.assertEqual(raised.exception.code, "CLUSTER_ACTION_SNAPSHOT_INVALID")
        self.assertEqual(
            validate_action_snapshot("system_management", {
                "domain": "service", "operation": "restart", "resource_id": "sshd",
            }),
            {
                "domain": "service", "operation": "restart", "resource_id": "sshd", "service_ids": [],
                "rule": None, "preview_operation": "create",
            },
        )

        with self.assertRaises(ClusterMaintenanceError) as raised:
            validate_action_snapshot("system_management", {
                "domain": "firewall", "operation": "update", "resource_id": "ufw-1",
                "rule": {"name": "allow-https", "direction": "in", "action": "allow", "protocol": "tcp", "destination_ports": ["443"]},
            })
        self.assertEqual(raised.exception.code, "CLUSTER_ACTION_ADAPTER_MISSING")

    def test_parent_approved_system_update_dispatches_without_a_second_approval(self):
        """验证父级审批通过的系统更新直接派发，不再二次审批，且幂等键冲突被拒绝。"""
        from src.apps.node_manager.models import Node_BaseInfo, NodeMaintenanceOperation, NodeSystemProfile
        from src.apps.node_manager.services.system_maintenance import MaintenanceRequest, NodeMaintenanceService

        node = self.create_node(name="parent-approved-system-update-node")
        node.safe_flags = {"system_maintenance": True}
        node.save(update_fields=["safe_flags"])
        Node_BaseInfo.objects.create(node=node, online=True)
        NodeSystemProfile.objects.create(
            node=node, support_state="supported", elevated=True, capabilities=["install_system_updates"],
        )
        command = MaintenanceRequest(
            operation="install_system_updates", packages=(), query="", package_kind="formula",
            idempotency_key="parent-approved-system-update-20260716-001",
        )
        with patch.object(NodeMaintenanceService, "dispatch") as dispatch, self.captureOnCommitCallbacks(execute=True):
            operation, confirmation = NodeMaintenanceService.create(
                node=node, actor=self.admin_user, command=command, parent_approval_granted=True,
            )
        self.assertEqual(confirmation, "")
        self.assertEqual(operation.status, NodeMaintenanceOperation.Status.PENDING)
        self.assertIsNone(operation.approval_request_id)
        dispatch.assert_called_once_with(str(operation.operation_id))
        from src.apps.node_manager.services.system_maintenance import MaintenanceError
        with self.assertRaises(MaintenanceError) as context:
            NodeMaintenanceService.create(
                node=node,
                actor=self.admin_user,
                command=MaintenanceRequest(
                    operation="upgrade_all_packages", packages=(), query="", package_kind="formula",
                    idempotency_key=command.idempotency_key,
                ),
                parent_approval_granted=True,
            )
        self.assertEqual(context.exception.code, "IDEMPOTENCY_KEY_CONFLICT")

    def test_system_update_without_parent_approval_waits_for_guard(self):
        """验证无父级审批时系统更新进入等待审批状态，确认后经 Guard outbox 派发。"""
        from datetime import timedelta

        from src.apps.core.guard.models import GuardConfirmation, GuardOutbox
        from src.apps.core.guard.services import dispatch as guard_dispatch
        from src.apps.core.guard.services.entry import GuardEntry
        from src.apps.node_manager.models import Node_BaseInfo, NodeMaintenanceOperation, NodeSystemProfile
        from src.apps.node_manager.services.system_maintenance import MaintenanceRequest, NodeMaintenanceService

        node = self.create_node(name="guard-approved-system-update-node")
        node.safe_flags = {"system_maintenance": True}
        node.save(update_fields=["safe_flags"])
        Node_BaseInfo.objects.create(node=node, online=True)
        NodeSystemProfile.objects.create(
            node=node,
            support_state="supported",
            elevated=True,
            capabilities=["install_system_updates"],
        )
        command = MaintenanceRequest(
            operation="install_system_updates",
            packages=(),
            query="",
            package_kind="formula",
            idempotency_key="guard-system-update-20261205-001",
        )
        with patch.object(NodeMaintenanceService, "dispatch") as dispatch:
            operation, _ = NodeMaintenanceService.create(
                node=node,
                actor=self.admin_user,
                command=command,
            )
            self.assertEqual(
                operation.status,
                NodeMaintenanceOperation.Status.WAITING_APPROVAL,
            )
            confirmation = GuardConfirmation.objects.get(
                id=operation.approval_request_id,
            )
            self.assertEqual(confirmation.kind_id, "node.maintenance.window")
            GuardEntry().confirm(
                str(confirmation.id),
                actor_user_id=self.admin_user.id,
                phrase="window",
                step_up_method="totp",
            )
            past = timezone.now() - timedelta(seconds=1)
            GuardConfirmation.objects.filter(id=confirmation.id).update(
                cooldown_until=past,
            )
            GuardOutbox.objects.update(next_attempt_at=past)
            with self.captureOnCommitCallbacks(execute=True):
                guard_dispatch.dispatch_due(limit=5)

        operation.refresh_from_db()
        self.assertEqual(operation.status, NodeMaintenanceOperation.Status.PENDING)
        dispatch.assert_called_once_with(str(operation.operation_id))

    def test_parent_approved_package_removal_uses_cluster_approval_as_confirmation(self):
        """验证父级审批通过的包移除以集群审批作为确认，不再单独确认。"""
        from src.apps.node_manager.models import Node_BaseInfo, NodeMaintenanceOperation, NodeSystemProfile
        from src.apps.node_manager.services.system_maintenance import MaintenanceRequest, NodeMaintenanceService

        node = self.create_node(name="parent-approved-package-removal-node")
        node.safe_flags = {"system_maintenance": True}
        node.save(update_fields=["safe_flags"])
        Node_BaseInfo.objects.create(node=node, online=True)
        NodeSystemProfile.objects.create(
            node=node, support_state="supported", elevated=True, capabilities=["remove_packages"],
        )
        command = MaintenanceRequest(
            operation="remove_packages", packages=("unused-package",), query="", package_kind="formula",
            idempotency_key="parent-approved-package-removal-20260716-001",
        )
        with patch.object(NodeMaintenanceService, "dispatch") as dispatch, self.captureOnCommitCallbacks(execute=True):
            operation, confirmation = NodeMaintenanceService.create(
                node=node, actor=self.admin_user, command=command, parent_approval_granted=True,
            )
        self.assertEqual(confirmation, "")
        self.assertEqual(operation.status, NodeMaintenanceOperation.Status.PENDING)
        self.assertEqual(operation.confirmation_hash, "")
        dispatch.assert_called_once_with(str(operation.operation_id))

    def test_cluster_docker_maintenance_freezes_one_preview_per_target_node(self):
        """验证集群 Docker 维护为每个目标节点冻结一份维护预览并进入等待审批。"""
        import uuid
        from src.apps.node_manager.models import MaintenancePreviewItem, NodeMaintenancePreview, Node_BaseInfo
        from src.apps.node_manager.services.cluster_maintenance import ClusterMaintenanceRequest, ClusterMaintenanceService

        node = self.create_node(name="cluster-docker-preview-node")
        node.protocol_version = 22
        node.save(update_fields=["protocol_version"])
        Node_BaseInfo.objects.create(node=node, online=True)
        preview = NodeMaintenancePreview.objects.create(
            node=node, requested_by=self.admin_user, request_id=uuid.uuid4(), status=NodeMaintenancePreview.Status.READY,
            snapshot_sha256="a" * 64, expires_at=timezone.now() + timedelta(minutes=10),
        )
        MaintenancePreviewItem.objects.create(
            preview=preview, resource_type="image", resource_id="sha256:unused", size_bytes=32, reclaimable_bytes=32,
        )
        run = ClusterMaintenanceService.create(ClusterMaintenanceRequest(
            node_uuids=(str(node.uuid),), action_type="maintenance_preview",
            action_snapshot={"selections": [{
                "node_uuid": str(node.uuid), "preview_id": str(preview.preview_id), "snapshot_sha256": "a" * 64,
                "resource_ids": ["sha256:unused"], "allow_volume_deletion": False,
            }]}, batch_size=1, canary=True, max_unavailable=1,
            idempotency_key="cluster-docker-preview-20260716-001", deadline_at=timezone.now() + timedelta(hours=1),
        ), actor=self.admin_user)
        preview.refresh_from_db()
        node_run = run.node_runs.get()
        self.assertEqual(preview.status, NodeMaintenancePreview.Status.WAITING_APPROVAL)
        self.assertEqual(node_run.operation_snapshot["preview_id"], str(preview.preview_id))
        self.assertEqual(node_run.operation_snapshot["execution_request_id"], str(preview.execution_request_id))

    def test_cluster_package_cache_maintenance_freezes_cache_preview_per_target_node(self):
        """验证集群包缓存维护为每个目标节点冻结缓存预览，且卷删除选项被拒绝。"""
        import uuid
        from src.apps.node_manager.models import MaintenancePreviewItem, NodeMaintenancePreview, Node_BaseInfo
        from src.apps.node_manager.services.cluster_maintenance import ClusterMaintenanceRequest, ClusterMaintenanceService

        node = self.create_node(name="cluster-package-cache-preview-node")
        node.protocol_version = 20
        node.save(update_fields=["protocol_version"])
        Node_BaseInfo.objects.create(node=node, online=True)
        preview = NodeMaintenancePreview.objects.create(
            node=node, requested_by=self.admin_user, request_id=uuid.uuid4(), kind="package_cache",
            status=NodeMaintenancePreview.Status.READY, snapshot_sha256="b" * 64, expires_at=timezone.now() + timedelta(minutes=10),
        )
        MaintenancePreviewItem.objects.create(
            preview=preview, resource_type="package_cache", resource_id="apt-get:download", size_bytes=32,
            reclaimable_bytes=32, labels={"package_manager": "apt-get", "category": "download"},
        )
        run = ClusterMaintenanceService.create(ClusterMaintenanceRequest(
            node_uuids=(str(node.uuid),), action_type="package_cache_preview",
            action_snapshot={"selections": [{
                "node_uuid": str(node.uuid), "preview_id": str(preview.preview_id), "snapshot_sha256": "b" * 64,
                "resource_ids": ["apt-get:download"], "allow_volume_deletion": False,
            }]}, batch_size=1, canary=True, max_unavailable=1,
            idempotency_key="cluster-package-cache-preview-20260716-001", deadline_at=timezone.now() + timedelta(hours=1),
        ), actor=self.admin_user)
        preview.refresh_from_db()
        self.assertEqual(preview.status, NodeMaintenancePreview.Status.WAITING_APPROVAL)
        self.assertEqual(run.node_runs.get().operation_snapshot["preview_id"], str(preview.preview_id))

        invalid = {"selections": [{
            "node_uuid": str(node.uuid), "preview_id": str(preview.preview_id), "snapshot_sha256": "b" * 64,
            "resource_ids": ["apt-get:download"], "allow_volume_deletion": True,
        }]}
        from src.apps.node_manager.services.cluster_maintenance import ClusterMaintenanceError, validate_action_snapshot
        with self.assertRaises(ClusterMaintenanceError):
            validate_action_snapshot("package_cache_preview", invalid)

    def test_cluster_docker_dispatch_uses_parent_approved_preview_recovery(self):
        """验证集群 Docker 批次派发经父级审批恢复预览执行并记录执行请求。"""
        import uuid
        from src.apps.node_manager.models import ClusterMaintenanceBatch, ClusterMaintenanceNodeRun, ClusterMaintenanceRun, Node_BaseInfo
        from src.apps.node_manager.services.cluster_maintenance import ClusterMaintenanceService

        node = self.create_node(name="cluster-docker-dispatch-node")
        Node_BaseInfo.objects.create(node=node, online=True)
        preview_id, execution_request_id = uuid.uuid4(), uuid.uuid4()
        run = ClusterMaintenanceRun.objects.create(
            requested_by=self.admin_user, idempotency_key="cluster-docker-dispatch-20260716-001", action_type="maintenance_preview",
            action_snapshot={"selections": [], "volume_deletion": False}, target_snapshot=[{"node_uuid": str(node.uuid), "name": node.name, "group_ids": []}],
            batch_policy={"batch_size": 1, "canary": True, "max_unavailable": 1}, status=ClusterMaintenanceRun.Status.EXECUTING,
            deadline_at=timezone.now() + timedelta(hours=1),
        )
        batch = ClusterMaintenanceBatch.objects.create(run=run, ordinal=1, target_snapshot=run.target_snapshot, status=ClusterMaintenanceBatch.Status.EXECUTING)
        node_run = ClusterMaintenanceNodeRun.objects.create(
            run=run, batch=batch, node=node, target_snapshot=run.target_snapshot[0],
            operation_snapshot={"preview_id": str(preview_id), "execution_request_id": str(execution_request_id)}, status=ClusterMaintenanceNodeRun.Status.DRAINING,
        )
        with patch("src.apps.node_manager.services.maintenance_preview.MaintenancePreviewService.resume_parent_approved_execution", return_value=SimpleNamespace(execution_request_id=execution_request_id)) as resume, self.captureOnCommitCallbacks(execute=True):
            ClusterMaintenanceService._dispatch_batch(str(run.run_id), str(batch.batch_id))
        resume.assert_called_once_with(str(preview_id))
        node_run.refresh_from_db()
        self.assertEqual(node_run.status, ClusterMaintenanceNodeRun.Status.EXECUTING)
        self.assertEqual(node_run.operation_request_id, execution_request_id)

    def test_cluster_package_cache_dispatch_uses_frozen_preview_recovery(self):
        """验证集群包缓存批次派发经冻结预览恢复执行并记录执行请求。"""
        import uuid
        from src.apps.node_manager.models import ClusterMaintenanceBatch, ClusterMaintenanceNodeRun, ClusterMaintenanceRun, Node_BaseInfo
        from src.apps.node_manager.services.cluster_maintenance import ClusterMaintenanceService

        node = self.create_node(name="cluster-package-cache-dispatch-node")
        Node_BaseInfo.objects.create(node=node, online=True)
        preview_id, execution_request_id = uuid.uuid4(), uuid.uuid4()
        target = [{"node_uuid": str(node.uuid), "name": node.name, "group_ids": []}]
        run = ClusterMaintenanceRun.objects.create(
            requested_by=self.admin_user, idempotency_key="cluster-package-cache-dispatch-20260716-001",
            action_type="package_cache_preview", action_snapshot={"selections": [], "volume_deletion": False},
            target_snapshot=target, batch_policy={"batch_size": 1, "canary": True, "max_unavailable": 1},
            status=ClusterMaintenanceRun.Status.EXECUTING, deadline_at=timezone.now() + timedelta(hours=1),
        )
        batch = ClusterMaintenanceBatch.objects.create(
            run=run, ordinal=1, target_snapshot=target, status=ClusterMaintenanceBatch.Status.EXECUTING,
        )
        node_run = ClusterMaintenanceNodeRun.objects.create(
            run=run, batch=batch, node=node, target_snapshot=target[0],
            operation_snapshot={"preview_id": str(preview_id), "execution_request_id": str(execution_request_id)},
            status=ClusterMaintenanceNodeRun.Status.DRAINING,
        )

        with patch(
            "src.apps.node_manager.services.maintenance_preview.MaintenancePreviewService.resume_parent_approved_execution",
            return_value=SimpleNamespace(execution_request_id=execution_request_id),
        ) as resume, self.captureOnCommitCallbacks(execute=True):
            ClusterMaintenanceService._dispatch_batch(str(run.run_id), str(batch.batch_id))

        resume.assert_called_once_with(str(preview_id))
        node_run.refresh_from_db()
        self.assertEqual(node_run.status, ClusterMaintenanceNodeRun.Status.EXECUTING)
        self.assertEqual(node_run.operation_request_id, execution_request_id)

    def test_cluster_dispatch_reuses_global_approval_for_typed_firewall_operation(self):
        """验证集群派发类型化防火墙操作时复用全局审批并携带父级审批标记。"""
        import uuid
        from src.apps.node_manager.models import ClusterMaintenanceBatch, ClusterMaintenanceNodeRun, ClusterMaintenanceRun, Node_BaseInfo, NodeSystemManagementProfile
        from src.apps.node_manager.services.cluster_maintenance import ClusterMaintenanceService

        node = self.create_node(name="cluster-management-firewall-node")
        Node_BaseInfo.objects.create(node=node, online=True)
        NodeSystemManagementProfile.objects.create(
            node=node, firewall_backend="ufw", firewall_capabilities=["create"],
        )
        snapshot = {
            "domain": "firewall", "operation": "create", "resource_id": "", "service_ids": [], "preview_operation": "create",
            "rule": {"name": "allow-https", "direction": "in", "action": "allow", "protocol": "tcp", "destination_ports": ["443"]},
        }
        run = ClusterMaintenanceRun.objects.create(
            requested_by=self.admin_user, idempotency_key="cluster-system-management-firewall-20260716-001",
            action_type="system_management", action_snapshot=snapshot,
            target_snapshot=[{"node_uuid": str(node.uuid), "name": node.name, "group_ids": []}],
            batch_policy={"batch_size": 1, "canary": True, "max_unavailable": 1}, status=ClusterMaintenanceRun.Status.EXECUTING,
            deadline_at=timezone.now() + timedelta(hours=1),
        )
        batch = ClusterMaintenanceBatch.objects.create(run=run, ordinal=1, target_snapshot=run.target_snapshot, status=ClusterMaintenanceBatch.Status.EXECUTING)
        node_run = ClusterMaintenanceNodeRun.objects.create(
            run=run, batch=batch, node=node, target_snapshot=run.target_snapshot[0], operation_snapshot=snapshot,
            status=ClusterMaintenanceNodeRun.Status.DRAINING,
        )
        operation_id = uuid.uuid4()
        with patch("src.apps.node_manager.services.system_management.NodeSystemManagementService.create", return_value=SimpleNamespace(operation_id=operation_id)) as create, self.captureOnCommitCallbacks(execute=True):
            ClusterMaintenanceService._dispatch_batch(str(run.run_id), str(batch.batch_id))
        create.assert_called_once()
        self.assertTrue(create.call_args.kwargs["parent_approval_granted"])
        node_run.refresh_from_db()
        self.assertEqual(node_run.status, ClusterMaintenanceNodeRun.Status.EXECUTING)
        self.assertEqual(node_run.operation_request_id, operation_id)

    def test_parent_approved_firewall_operation_dispatches_without_a_second_approval(self):
        """验证父级审批通过的防火墙操作直接派发，幂等键冲突时返回冲突错误。"""
        from src.apps.node_manager.models import Node_BaseInfo, NodeSystemManagementOperation, NodeSystemManagementProfile
        from src.apps.node_manager.services.system_management import ManagementRequest, NodeSystemManagementService, SystemManagementError

        node = self.create_node(name="parent-approved-firewall-node")
        node.safe_flags = {"system_firewall_management": True}
        node.save(update_fields=["safe_flags"])
        Node_BaseInfo.objects.create(node=node, online=True)
        NodeSystemManagementProfile.objects.create(node=node, firewall_backend="ufw", firewall_capabilities=["create"])
        request = ManagementRequest(
            domain="firewall", operation="create", resource_id="", service_ids=(), preview_operation="create",
            idempotency_key="parent-approved-firewall-20260716-001",
            rule={"name": "deny-ssh", "direction": "in", "action": "deny", "protocol": "tcp", "destination_ports": ["22"]},
        )
        with patch.object(NodeSystemManagementService, "dispatch") as dispatch, self.captureOnCommitCallbacks(execute=True):
            item = NodeSystemManagementService.create(
                node=node, actor=self.admin_user, request=request, parent_approval_granted=True,
            )
        self.assertEqual(item.status, NodeSystemManagementOperation.Status.PENDING)
        self.assertIsNone(item.approval_request_id)
        dispatch.assert_called_once_with(str(item.operation_id), approved=True)

        conflicting_request = ManagementRequest(
            domain="firewall", operation="create", resource_id="different-rule", service_ids=(), preview_operation="create",
            idempotency_key=request.idempotency_key,
            rule={"name": "allow-https", "direction": "in", "action": "allow", "protocol": "tcp", "destination_ports": ["443"]},
        )
        with self.assertRaises(SystemManagementError) as raised:
            NodeSystemManagementService.create(
                node=node, actor=self.admin_user, request=conflicting_request, parent_approval_granted=True,
            )
        self.assertEqual(raised.exception.code, "conflict_detected")

    def test_parent_approved_firewall_operation_marks_node_command_as_risk_approved(self):
        """验证父级审批通过的防火墙操作在节点命令载荷中标记风险已审批。"""
        from src.apps.node_manager.models import Node_BaseInfo, NodeSystemManagementOperation, NodeSystemManagementProfile
        from src.apps.node_manager.services.system_management import ManagementRequest, NodeSystemManagementService

        node = self.create_node(name="parent-approved-firewall-dispatch-node")
        node.safe_flags = {"system_firewall_management": True}
        node.save(update_fields=["safe_flags"])
        Node_BaseInfo.objects.create(node=node, online=True)
        NodeSystemManagementProfile.objects.create(node=node, firewall_backend="ufw", firewall_capabilities=["create"])
        request = ManagementRequest(
            domain="firewall", operation="create", resource_id="", service_ids=(), preview_operation="create",
            idempotency_key="parent-approved-firewall-dispatch-20260716-001",
            rule={"name": "deny-ssh", "direction": "in", "action": "deny", "protocol": "tcp", "destination_ports": ["22"]},
        )
        with patch("src.apps.node_manager.services.system_management.default_system_management_rpc") as rpc_mock, self.captureOnCommitCallbacks(execute=True):
            rpc_mock.apply_management_operation.return_value = {}
            item = NodeSystemManagementService.create(
                node=node, actor=self.admin_user, request=request, parent_approval_granted=True,
            )
        item.refresh_from_db()
        self.assertEqual(item.status, NodeSystemManagementOperation.Status.SENT)
        payload = rpc_mock.apply_management_operation.call_args.args[1]
        self.assertTrue(payload["risk_approved"])

    def test_package_cache_preview_detail_preserves_protection_and_execution_evidence(self):
        """验证包缓存预览详情接口保留保护标记与执行结果证据。"""
        import uuid
        from src.apps.node_manager.models import MaintenancePreviewItem, NodeMaintenancePreview

        node = self.create_node(name="package-preview-detail-node")
        preview = NodeMaintenancePreview.objects.create(
            node=node, requested_by=self.admin_user, request_id=uuid.uuid4(), kind="package_cache",
            status=NodeMaintenancePreview.Status.EXECUTED, snapshot={"estimated_reclaimable_bytes": 128},
            snapshot_sha256="a" * 64, expires_at=timezone.now() + timedelta(minutes=5),
            execution_result={"actual_freed_bytes": 96, "before_reclaimable_bytes": 128, "after_reclaimable_bytes": 32},
        )
        MaintenancePreviewItem.objects.create(
            preview=preview, resource_type="package_cache", resource_id="apt-get:download", size_bytes=128,
            reclaimable_bytes=128, protected=True, protection_reason="policy_retention", selectable=False,
        )
        self.auth_client()
        response = self.client.get(f"/api/nodes/{node.uuid}/maintenance-previews/package-cache/{preview.preview_id}")
        self.assertEqual(response.status_code, 200)
        data = response.json()["data"]
        self.assertTrue(data["items"][0]["protected"])
        self.assertEqual(data["items"][0]["protection_reason"], "policy_retention")
        self.assertEqual(data["execution_result"]["actual_freed_bytes"], 96)
    def test_inventory_result_deduplicates_equal_snapshots_and_records_changes(self):
        """验证资产采集结果对相同内容去重、记录字段变更且不持久化未知字段。"""
        import uuid
        from src.apps.node_manager.models import NodeInventoryChange, NodeInventorySnapshot
        from src.apps.node_manager.services.inventory import handle_inventory_result
        node = self.create_node(name="inventory-node")
        first_id, second_id, third_id = str(uuid.uuid4()), str(uuid.uuid4()), str(uuid.uuid4())
        handle_inventory_result(str(node.uuid), {"request_id": first_id, "ok": True, "result": {"hostname": "one", "memory_total_bytes": 8}})
        handle_inventory_result(str(node.uuid), {"request_id": second_id, "ok": True, "result": {"hostname": "one", "memory_total_bytes": 8}})
        self.assertEqual(NodeInventorySnapshot.objects.filter(node=node).count(), 1)
        handle_inventory_result(str(node.uuid), {"request_id": third_id, "ok": True, "result": {"hostname": "one", "memory_total_bytes": 4}})
        self.assertEqual(NodeInventorySnapshot.objects.filter(node=node).count(), 2)
        self.assertTrue(NodeInventoryChange.objects.filter(node=node, field="memory_total_bytes").exists())
        handle_inventory_result(str(node.uuid), {
            "request_id": str(uuid.uuid4()), "ok": True,
            "result": {"hostname": "one", "untrusted_extra": "must-not-persist"},
        })
        self.assertEqual(NodeInventorySnapshot.objects.filter(node=node).count(), 2)
        handle_inventory_result(str(node.uuid), {
            "request_id": first_id, "ok": True,
            "result": {"hostname": "replayed-with-different-content"},
        })
        self.assertEqual(NodeInventorySnapshot.objects.filter(node=node).count(), 2)

    def test_inventory_history_returns_snapshot_summaries_with_change_counts(self):
        """验证资产历史接口返回快照摘要与变更计数，详情接口返回完整资产内容。"""
        from src.apps.node_manager.services.inventory import handle_inventory_result

        node = self.create_node(name="inventory-history-node")
        handle_inventory_result(str(node.uuid), {"request_id": str(uuid.uuid4()), "ok": True, "result": {"kernel": "6.1"}})
        handle_inventory_result(str(node.uuid), {"request_id": str(uuid.uuid4()), "ok": True, "result": {"kernel": "6.2"}})
        self.auth_client()

        response = self.client.get(f"/api/nodes/{node.uuid}/inventory/history")

        self.assertEqual(response.status_code, 200)
        items = response.json()["data"]["items"]
        self.assertEqual(len(items), 2)
        self.assertTrue(items[0]["is_current"])
        self.assertEqual(items[0]["change_count"], 1)
        self.assertEqual(items[0]["maintenance_related_changes"], 0)
        detail = self.client.get(f"/api/nodes/{node.uuid}/inventory/history/{items[1]['snapshot_id']}")
        self.assertEqual(detail.status_code, 200)
        self.assertEqual(detail.json()["data"]["inventory"], {"kernel": "6.1"})

    def test_package_inventory_result_is_deduplicated_and_rejects_unknown_package_fields(self):
        """验证软件包盘点结果去重、拒绝未知包字段与非法请求标识。"""
        import uuid
        from src.apps.node_manager.models import NodePackageSnapshot
        from src.apps.node_manager.services.inventory import handle_package_inventory_result

        node = self.create_node(name="package-inventory-node")
        result = {
            "platform": "linux", "package_manager": "apt-get", "agent_version": "",
            "reboot_required": False, "truncated": False,
            "packages": [{"name": "bash", "version": "5.2", "source": "apt-get"}],
        }
        first_request_id = uuid.uuid4()
        handle_package_inventory_result(str(node.uuid), {"request_id": str(first_request_id), "ok": True, "result": result})
        handle_package_inventory_result(str(node.uuid), {"request_id": str(uuid.uuid4()), "ok": True, "result": result})
        self.assertEqual(NodePackageSnapshot.objects.filter(node=node).count(), 1)
        changed_replay = {**result, "packages": [{"name": "bash", "version": "5.3", "source": "apt-get"}]}
        handle_package_inventory_result(str(node.uuid), {"request_id": str(first_request_id), "ok": True, "result": changed_replay})
        self.assertEqual(NodePackageSnapshot.objects.filter(node=node).count(), 1)
        current = NodePackageSnapshot.objects.get(node=node)
        NodePackageSnapshot.objects.create(
            node=node,
            request_id=uuid.uuid4(),
            platform=current.platform,
            package_manager=current.package_manager,
            agent_version=current.agent_version,
            content_sha256=current.content_sha256,
            packages=current.packages,
            truncated=current.truncated,
            reboot_required=current.reboot_required,
            is_current=True,
        )
        handle_package_inventory_result(str(node.uuid), {"request_id": str(uuid.uuid4()), "ok": True, "result": result})
        self.assertEqual(NodePackageSnapshot.objects.filter(node=node, is_current=True).count(), 1)
        invalid = {**result, "packages": [{"name": "bash", "version": "5.3", "source": "apt-get", "shell": "id"}]}
        handle_package_inventory_result(str(node.uuid), {"request_id": str(uuid.uuid4()), "ok": True, "result": invalid})
        handle_package_inventory_result(str(node.uuid), {"request_id": "not-a-uuid", "ok": True, "result": result})
        self.assertEqual(NodePackageSnapshot.objects.filter(node=node).count(), 2)
        self.assertEqual(NodePackageSnapshot.objects.filter(node=node, is_current=True).count(), 1)

    def test_package_inventory_history_persists_diff_events_and_maintenance_context(self):
        """验证软件包盘点历史持久化差异事件并关联维护窗口上下文。"""
        from src.apps.node_manager.models import NodeMaintenanceWindow, NodePackageChange, NodePackageSnapshot
        from src.apps.node_manager.services.inventory import handle_package_inventory_result

        node = self.create_node(name="package-history-node")
        window = NodeMaintenanceWindow.objects.create(
            node=node,
            requested_by=self.admin_user,
            idempotency_key="package-history-maintenance-20260716-001",
            reason="软件包升级后核验差异",
            status=NodeMaintenanceWindow.Status.COMPLETED,
            expires_at=timezone.now() + timedelta(hours=1),
            completed_at=timezone.now(),
        )
        initial = {
            "platform": "linux", "package_manager": "apt-get", "agent_version": "1.0",
            "reboot_required": False, "truncated": False,
            "packages": [
                {"name": "bash", "version": "5.2", "source": "apt-get"},
                {"name": "curl", "version": "8.0", "source": "apt-get"},
            ],
        }
        updated = {
            **initial,
            "reboot_required": True,
            "packages": [
                {"name": "bash", "version": "5.3", "source": "apt-get"},
                {"name": "jq", "version": "1.7", "source": "apt-get"},
            ],
        }
        handle_package_inventory_result(str(node.uuid), {"request_id": str(uuid.uuid4()), "ok": True, "result": initial})
        handle_package_inventory_result(str(node.uuid), {"request_id": str(uuid.uuid4()), "ok": True, "result": updated})

        self.assertEqual(NodePackageSnapshot.objects.filter(node=node).count(), 2)
        changes = list(NodePackageChange.objects.filter(node=node).order_by("package_name"))
        self.assertEqual([(item.package_name, item.kind) for item in changes], [("bash", "version_changed"), ("curl", "removed"), ("jq", "added")])
        self.assertEqual(changes[0].before_version, "5.2")
        self.assertEqual(changes[0].after_version, "5.3")
        self.assertTrue(all(item.maintenance_context["maintenance_window_id"] == str(window.window_id) for item in changes))

        self.auth_client()
        response = self.client.get(f"/api/nodes/{node.uuid}/inventory/packages/history")
        self.assertEqual(response.status_code, 200)
        items = response.json()["data"]["items"]
        self.assertEqual(len(items), 2)
        self.assertEqual(items[0]["change_count"], 3)
        self.assertEqual(items[0]["maintenance_related_changes"], 3)
        detail = self.client.get(f"/api/nodes/{node.uuid}/inventory/packages/history/{items[0]['snapshot_id']}")
        self.assertEqual(detail.status_code, 200)
        self.assertEqual(detail.json()["data"]["changes"][0]["package_name"], "bash")

    def test_package_inventory_history_does_not_disclose_other_nodes(self):
        """验证普通用户无权访问节点软件包盘点历史接口。"""
        from src.apps.node_manager.models import NodePackageSnapshot

        node = self.create_node(name="package-history-scope-node")
        NodePackageSnapshot.objects.create(
            node=node, request_id=uuid.uuid4(), platform="linux", package_manager="apt-get",
            content_sha256="b" * 64, packages=[], is_current=True,
        )
        self.auth_client(self.regular_token)

        response = self.client.get(f"/api/nodes/{node.uuid}/inventory/packages/history")

        self.assertEqual(response.status_code, 403)

    @patch("src.apps.node_manager.services.inventory.default_audit_publisher.write")
    @patch("src.apps.node_manager.services.inventory.default_diagnostics_rpc")
    def test_inventory_collection_requests_are_audited_after_dispatch(self, diag_rpc, write_audit):
        """验证资产采集请求派发后写入审计且硬件与软件包分别记录采集类别。"""
        diag_rpc.collect_inventory.return_value = {}
        diag_rpc.collect_package_inventory.return_value = {}
        from src.apps.node_manager.models import Node_BaseInfo

        node = self.create_node(name="inventory-audit-node")
        node.protocol_version = 17
        node.save(update_fields=["protocol_version"])
        Node_BaseInfo.objects.create(node=node, online=True)
        self.auth_client()

        hardware = self.client.post(f"/api/nodes/{node.uuid}/inventory", data=json.dumps({"idempotency_key": "inventory-audit-hardware-20260716"}), content_type="application/json")
        packages = self.client.post(f"/api/nodes/{node.uuid}/inventory/packages", data=json.dumps({"idempotency_key": "inventory-audit-packages-20260716"}), content_type="application/json")

        self.assertEqual(hardware.status_code, 202)
        self.assertEqual(packages.status_code, 202)
        diag_rpc.collect_inventory.assert_called_once()
        diag_rpc.collect_package_inventory.assert_called_once()
        self.assertNotEqual(hardware.json()["data"]["request_id"], packages.json()["data"]["request_id"])
        self.assertEqual([item.kwargs["payload"]["collection_kind"] for item in write_audit.call_args_list], ["硬件与系统", "软件包"])
        self.assertTrue(all(item.kwargs["action_id"] == "node_manager.inventory_collected" for item in write_audit.call_args_list))

    @patch("src.apps.node_manager.services.inventory.default_diagnostics_rpc")
    def test_inventory_collection_reuses_the_same_request_id_for_an_idempotent_retry(self, diag_rpc):
        """验证幂等重试的资产采集复用同一请求标识。"""
        diag_rpc.collect_inventory.return_value = {}
        diag_rpc.collect_package_inventory.return_value = {}
        from src.apps.node_manager.models import Node_BaseInfo

        node = self.create_node(name="inventory-idempotency-node")
        node.protocol_version = 17
        node.save(update_fields=["protocol_version"])
        Node_BaseInfo.objects.create(node=node, online=True)
        self.auth_client()
        payload = {"idempotency_key": "inventory-retry-20260716-001"}

        first = self.client.post(f"/api/nodes/{node.uuid}/inventory", data=json.dumps(payload), content_type="application/json")
        second = self.client.post(f"/api/nodes/{node.uuid}/inventory", data=json.dumps(payload), content_type="application/json")

        self.assertEqual(first.status_code, 202)
        self.assertEqual(second.status_code, 202)
        self.assertEqual(first.json()["data"]["request_id"], second.json()["data"]["request_id"])
        self.assertEqual(
            [call.kwargs["request_id"] for call in diag_rpc.collect_inventory.call_args_list],
            [first.json()["data"]["request_id"], first.json()["data"]["request_id"]],
        )

    def test_inventory_collection_rejects_offline_and_legacy_agents_before_dispatch(self):
        """验证资产采集在派发前拒绝离线节点与低协议版本 Agent。"""
        from src.apps.node_manager.models import Node_BaseInfo

        node = self.create_node(name="inventory-protocol-node")
        Node_BaseInfo.objects.create(node=node, online=True)
        self.auth_client()
        payload = {"idempotency_key": "inventory-protocol-20260716-001"}

        legacy = self.client.post(f"/api/nodes/{node.uuid}/inventory", data=json.dumps(payload), content_type="application/json")
        self.assertEqual(legacy.status_code, 409)
        self.assertEqual(legacy.json()["code"], "NODE_PROTOCOL_UNSUPPORTED")
        node.protocol_version = 16
        node.save(update_fields=["protocol_version"])
        package_legacy = self.client.post(f"/api/nodes/{node.uuid}/inventory/packages", data=json.dumps(payload), content_type="application/json")
        self.assertEqual(package_legacy.status_code, 409)
        self.assertEqual(package_legacy.json()["code"], "NODE_PROTOCOL_UNSUPPORTED")
        Node_BaseInfo.objects.filter(node=node).update(online=False)
        offline = self.client.post(f"/api/nodes/{node.uuid}/inventory", data=json.dumps(payload), content_type="application/json")
        self.assertEqual(offline.status_code, 409)
        self.assertEqual(offline.json()["code"], "NODE_OFFLINE")

    @patch("src.apps.node_manager.services.maintenance_protection_rules.default_audit_publisher.write")
    def test_maintenance_protection_rule_api_scopes_node_rules_and_audits_mutations(self, write_audit):
        """验证维护保护规则 API 按节点隔离规则并对增删改写入审计。"""
        node = self.create_node(name="maintenance-protection-api-node")
        other = self.create_node(name="maintenance-protection-other-node")
        self.auth_client()
        payload = {
            "scope": "node", "resource_type": "image",
            "selector": {"labels": {"tenon.managed": "true"}}, "enabled": True,
        }

        with self.captureOnCommitCallbacks(execute=True):
            created = self.client.post(f"/api/nodes/{node.uuid}/maintenance-protection-rules", data=json.dumps(payload), content_type="application/json")
            self.assertEqual(created.status_code, 201)
            rule_id = created.json()["data"]["rule_id"]
            self.assertEqual(created.json()["data"]["node_uuid"], str(node.uuid))
            cross_node = self.client.put(
                f"/api/nodes/{other.uuid}/maintenance-protection-rules/{rule_id}",
                data=json.dumps(payload),
                content_type="application/json",
            )
            self.assertEqual(cross_node.status_code, 404)

            updated = self.client.put(
                f"/api/nodes/{node.uuid}/maintenance-protection-rules/{rule_id}",
                data=json.dumps({**payload, "scope": "global", "selector": {"resource_ids": ["sha256:protected"]}}),
                content_type="application/json",
            )
            self.assertEqual(updated.status_code, 200)
            self.assertEqual(updated.json()["data"]["scope"], "global")
            self.assertEqual(self.client.get(f"/api/nodes/{other.uuid}/maintenance-protection-rules").status_code, 200)
            deleted = self.client.delete(f"/api/nodes/{node.uuid}/maintenance-protection-rules/{rule_id}")
            self.assertEqual(deleted.status_code, 200)
        self.assertEqual([call.kwargs["payload"]["phase"] for call in write_audit.call_args_list], ["created", "updated", "deleted"])

    def test_maintenance_protection_rule_api_rejects_unknown_and_empty_selectors(self):
        """验证维护保护规则 API 拒绝未知字段与空选择器。"""
        node = self.create_node(name="maintenance-protection-invalid-node")
        self.auth_client()
        response = self.client.post(
            f"/api/nodes/{node.uuid}/maintenance-protection-rules",
            data=json.dumps({"scope": "node", "resource_type": "image", "selector": {}, "enabled": True, "shell": "rm -rf /"}),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 400)
    @patch("src.apps.node_manager.services.system_logs.default_diagnostics_rpc.query_system_logs", return_value={})
    def test_system_log_query_is_idempotent_and_persists_bounded_result(self, send_message):
        """验证系统日志查询幂等、持久化受限结果且幂等键冲突被拒绝。"""
        from src.apps.node_manager.models import Node_BaseInfo
        from src.apps.node_manager.services.system_logs import NodeSystemLogService, SystemLogRequest

        node = self.create_node(name="system-log-node")
        node.protocol_version = 24
        node.save(update_fields=["protocol_version"])
        Node_BaseInfo.objects.create(node=node, online=True)
        request = SystemLogRequest(str(node.uuid), "agent", 60, 20, "", "", "system-log-20260716-001", severity="warning")
        with self.captureOnCommitCallbacks(execute=True):
            item = NodeSystemLogService.create(request, actor=self.admin_user)
        replay = NodeSystemLogService.create(request, actor=self.admin_user)
        item.refresh_from_db()
        self.assertEqual(item.export_id, replay.export_id)
        from src.apps.node_manager.services.system_logs import SystemLogError
        with self.assertRaises(SystemLogError) as context:
            NodeSystemLogService.create(
                SystemLogRequest(str(node.uuid), "agent", 60, 20, "", "", request.idempotency_key, severity="error"),
                actor=self.admin_user,
            )
        self.assertEqual(context.exception.code, "IDEMPOTENCY_KEY_CONFLICT")
        self.assertEqual(send_message.call_args.kwargs["severity"], "warning")
        NodeSystemLogService.handle_result(str(node.uuid), {"request_id": str(item.request_id), "ok": True, "result": {"source": "agent", "entries": ["line one"], "truncated": False}})
        item.refresh_from_db()
        self.assertEqual(item.status, "succeeded")
        self.assertEqual(item.severity, "warning")
        self.assertEqual(item.result["entries"], ["line one"])

    @patch("src.apps.workers.task_queue.TaskQueue.enqueue", return_value="follow-task-1")
    def test_system_log_follow_is_idempotent_and_finishes_from_node_result(self, enqueue_mock):
        """验证系统日志跟随幂等创建，并由节点结果完成会话与计数。"""
        from src.apps.node_manager.models import Node_BaseInfo
        from src.apps.node_manager.services.system_log_follow import NodeSystemLogFollowService, SystemLogFollowRequest

        node = self.create_node(name="system-log-follow-node")
        node.protocol_version = 21
        node.save(update_fields=["protocol_version"])
        Node_BaseInfo.objects.create(node=node, online=True)
        request = SystemLogFollowRequest(str(node.uuid), "agent", "", "warning", 60, "system-log-follow-20260716-001")
        with self.captureOnCommitCallbacks(execute=True):
            item = NodeSystemLogFollowService.create(request, actor=self.admin_user)
        replay = NodeSystemLogFollowService.create(request, actor=self.admin_user)
        self.assertEqual(item.follow_id, replay.follow_id)
        from src.apps.node_manager.services.system_log_follow import SystemLogFollowError
        with self.assertRaises(SystemLogFollowError) as context:
            NodeSystemLogFollowService.create(
                SystemLogFollowRequest(str(node.uuid), "agent", "", "error", 60, request.idempotency_key),
                actor=self.admin_user,
            )
        self.assertEqual(context.exception.code, "IDEMPOTENCY_KEY_CONFLICT")
        self.assertEqual(enqueue_mock.call_args.args[1], "node_manager.system_log_follow_stream")
        NodeSystemLogFollowService.handle_started(str(node.uuid), {"request_id": str(item.request_id)})
        NodeSystemLogFollowService.handle_entry(str(node.uuid), {"request_id": str(item.request_id), "sequence": 1, "entry": "warning redacted"})
        NodeSystemLogFollowService.handle_result(str(node.uuid), {"request_id": str(item.request_id), "status": "completed"})
        item.refresh_from_db()
        self.assertEqual(item.status, "completed")
        self.assertEqual(item.entry_count, 1)

    def test_system_log_follow_output_limit_dispatches_stop_then_preserves_failure(self):
        """验证日志跟随超出输出上限时先派发停止，节点确认后保留失败状态。"""
        import uuid
        from src.apps.node_manager.models import NodeLogFollowSession
        from src.apps.node_manager.services.system_log_follow import NodeSystemLogFollowService

        node = self.create_node(name="system-log-follow-limit-node")
        item = NodeLogFollowSession.objects.create(
            node=node, requested_by=self.admin_user, request_id=uuid.uuid4(),
            idempotency_key="system-log-follow-limit-20260716-001", source="agent",
            max_seconds=60, status=NodeLogFollowSession.Status.RUNNING,
            entry_count=1000, expires_at=timezone.now() + timedelta(minutes=2),
        )
        with self.captureOnCommitCallbacks(execute=True):
            NodeSystemLogFollowService.handle_entry(str(node.uuid), {"request_id": str(item.request_id), "sequence": 1, "entry": "one more"})
        item.refresh_from_db()
        self.assertEqual(item.status, NodeLogFollowSession.Status.STOPPING)
        NodeSystemLogFollowService.handle_result(str(node.uuid), {"request_id": str(item.request_id), "status": "stopped"})
        item.refresh_from_db()
        self.assertEqual(item.status, NodeLogFollowSession.Status.FAILED)
        self.assertEqual(item.error_code, "OUTPUT_LIMIT_EXCEEDED")

    def test_node_sbom_is_deterministic_and_scoped_to_the_current_package_snapshot(self):
        """验证节点 SBOM 生成确定性且绑定当前软件包快照，支持 SPDX 与 CycloneDX 格式。"""
        import uuid
        from src.apps.node_manager.models import NodePackageSnapshot
        from src.apps.node_manager.services.sbom import NodeSbomService

        node = self.create_node(name="node-sbom-node")
        NodePackageSnapshot.objects.create(
            node=node,
            request_id=uuid.uuid4(),
            platform="linux",
            package_manager="apt-get",
            content_sha256="a" * 64,
            packages=[{"name": "bash", "version": "5.2", "source": "apt-get"}],
        )
        artifact = NodeSbomService.create_current(
            node_uuid=str(node.uuid),
            format_name="spdx-json",
            actor=self.admin_user,
        )
        replay = NodeSbomService.create_current(
            node_uuid=str(node.uuid),
            format_name="spdx-json",
            actor=self.admin_user,
        )
        self.assertEqual(artifact.artifact_id, replay.artifact_id)
        self.assertEqual(artifact.document["spdxVersion"], "SPDX-2.3")
        self.assertEqual(artifact.document["packages"][0]["name"], "bash")
        self.assertEqual(artifact.document["creationInfo"]["created"][-1], "Z")

        self.auth_client()
        response = self.client.post(
            f"/api/nodes/{node.uuid}/inventory/sbom",
            data=json.dumps({"format": "cyclonedx-json"}),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 201)
        generated = response.json()["data"]
        self.assertEqual(generated["format"], "cyclonedx-json")
        self.assertNotIn("document", generated)
        downloaded = self.client.get(f"/api/nodes/{node.uuid}/inventory/sbom/{generated['artifact_id']}/download")
        self.assertEqual(downloaded.status_code, 200)
        self.assertEqual(json.loads(downloaded.content)["specVersion"], "1.5")

    def test_patch_assessment_separates_missing_versions_and_truncated_coverage(self):
        """验证补丁评估区分缺失软件包、版本不符与快照截断导致的未知状态。"""
        import uuid
        from src.apps.node_manager.models import NodePackageSnapshot
        from src.apps.node_manager.services.patch_assessment import PatchAssessmentService, PatchBaselineRequest

        node = self.create_node(name="patch-assessment-node")
        snapshot = NodePackageSnapshot.objects.create(node=node, request_id=uuid.uuid4(), platform="linux", package_manager="apt-get", content_sha256="b" * 64, packages=[{"name": "bash", "version": "5.1", "source": "apt-get"}])
        baseline = PatchAssessmentService.create_baseline(PatchBaselineRequest("linux-critical", "", "linux", "apt-get", ({"name": "bash", "version": "5.2", "source": "apt-get"}, {"name": "openssl", "version": "3", "source": "apt-get"}), True), actor=self.admin_user)
        assessment = PatchAssessmentService.assess_current(node_uuid=str(node.uuid), baseline_id=str(baseline.baseline_id), actor=self.admin_user)
        self.assertEqual(assessment.status, "noncompliant")
        self.assertEqual({item["status"] for item in assessment.findings}, {"missing", "version_mismatch"})
        snapshot.truncated = True; snapshot.save(update_fields=["truncated"])
        baseline_two = PatchAssessmentService.create_baseline(PatchBaselineRequest("linux-truncated", "", "linux", "apt-get", ({"name": "bash", "version": "", "source": "apt-get"},), True), actor=self.admin_user)
        partial = PatchAssessmentService.assess_current(node_uuid=str(node.uuid), baseline_id=str(baseline_two.baseline_id), actor=self.admin_user)
        self.assertEqual(partial.status, "unknown")

    def test_patch_assessment_enforces_scope_minimum_versions_and_os_support_expiry(self):
        """验证补丁评估执行作用域最低版本、内核/Agent 版本与操作系统支持到期检查。"""
        from datetime import timedelta
        from src.apps.node_manager.models import NodeInventorySnapshot, NodePackageSnapshot
        from src.apps.node_manager.services.patch_assessment import PatchAssessmentService, PatchBaselineRequest

        group = self.create_group("patch-baseline-scope")
        node = self.create_node(name="patch-assessment-support-node")
        node.group = group
        node.save(update_fields=["group"])
        NodeInventorySnapshot.objects.create(
            node=node, request_id=uuid.uuid4(), content_sha256="e" * 64, inventory={"kernel": "6.1.0"},
        )
        NodePackageSnapshot.objects.create(
            node=node, request_id=uuid.uuid4(), platform="linux", package_manager="apt-get", agent_version="1.4.0",
            content_sha256="f" * 64, reboot_required=True, packages=[{"name": "openssl", "version": "3.0.3", "source": "apt-get"}],
        )
        baseline = PatchAssessmentService.create_baseline(
            PatchBaselineRequest(
                "linux-support-expired", "", "linux", "apt-get", ({"name": "openssl", "version": "3.0.1", "source": "apt-get"},), True,
                (group.id,), (), "6.2.0", "1.5.0", timezone.localdate() - timedelta(days=1), timezone.now() + timedelta(days=1),
            ), actor=self.admin_user,
        )

        assessment = PatchAssessmentService.assess_current(node_uuid=str(node.uuid), baseline_id=str(baseline.baseline_id), actor=self.admin_user)

        self.assertEqual(assessment.status, "noncompliant")
        self.assertEqual({item["status"] for item in assessment.findings}, {"kernel_version_mismatch", "agent_version_mismatch", "os_support_ended"})
        self.assertTrue(assessment.summary["os_support_ended"])
        self.assertTrue(assessment.summary["maintenance_deferred"])
        self.assertTrue(assessment.summary["reboot_required"])

        from src.apps.node_manager.services.patch_assessment import PatchAssessmentError
        with self.assertRaises(PatchAssessmentError) as context:
            PatchAssessmentService.create_baseline(
                PatchBaselineRequest("invalid-patch-scope", "", "linux", "apt-get", ({"name": "openssl", "version": "3.0.1", "source": "apt-get"},), True, (999999,)),
                actor=self.admin_user,
            )
        self.assertEqual(context.exception.code, "PATCH_BASELINE_SCOPE_INVALID")

    def test_patch_assessment_rejects_prohibited_versions_and_exposes_authorized_posture(self):
        """验证补丁评估标记禁用版本，并向有权限用户暴露补丁态势汇总。"""
        from src.apps.node_manager.models import NodePackageSnapshot
        from src.apps.node_manager.services.patch_assessment import PatchAssessmentService, PatchBaselineRequest

        node = self.create_node(name="patch-prohibited-version-node")
        group = self.create_group("patch-posture-group")
        node.group = group
        node.save(update_fields=["group"])
        NodePackageSnapshot.objects.create(
            node=node, request_id=uuid.uuid4(), platform="linux", package_manager="apt-get", content_sha256="g" * 64,
            reboot_required=True, packages=[{"name": "openssl", "version": "3.0.0", "source": "apt-get"}],
        )
        baseline = PatchAssessmentService.create_baseline(
            PatchBaselineRequest(
                name="linux-prohibited-version", description="", platform="linux", package_manager="apt-get",
                required_packages=({"name": "openssl", "version": "3.0", "source": "apt-get"},), enabled=True,
                prohibited_packages=({"name": "openssl", "version": "3.0.0", "source": "apt-get"},),
            ), actor=self.admin_user,
        )
        assessment = PatchAssessmentService.assess_current(node_uuid=str(node.uuid), baseline_id=str(baseline.baseline_id), actor=self.admin_user)

        self.assertEqual(assessment.status, "noncompliant")
        self.assertEqual(assessment.summary["prohibited_match_count"], 1)
        self.assertEqual(assessment.findings[0]["status"], "prohibited_version")

        self.auth_client()
        response = self.client.get("/api/nodes/patch-posture")
        self.assertEqual(response.status_code, 200)
        posture = response.json()["data"]
        self.assertEqual(posture["totals"]["nodes"], 1)
        self.assertEqual(posture["totals"]["noncompliant"], 1)
        self.assertEqual(posture["totals"]["reboot_required"], 1)
        self.assertEqual(posture["group_distribution"], [{"group_id": group.id, "group_name": group.name, "count": 1}])
        self.assertEqual(posture["platform_distribution"], [{"platform": "linux", "count": 1}])
        self.assertEqual(posture["finding_status_distribution"], [{"status": "prohibited_version", "count": 1}])

    def test_patch_posture_requires_patch_view_permission(self):
        """验证补丁态势接口要求补丁查看权限，无权限用户被拒绝。"""
        from src.apps.user_manager.models import User
        from src.util.jwtUtils import generate_access_token

        user = User.objects.create(userName="patch-posture-view-denied", password="password")
        self.auth_client(generate_access_token(user.id, user.userName))
        response = self.client.get("/api/nodes/patch-posture")
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json()["code"], "PERMISSION_DENIED")

    def test_vulnerability_scan_freezes_source_configuration_and_separates_match_status(self):
        """验证漏洞扫描冻结源配置、区分确认与疑似匹配并幂等处理扫描请求。"""
        import uuid
        from src.apps.node_manager.models import NodePackageSnapshot, VulnerabilityFinding
        from src.apps.node_manager.services.vulnerability_assessment import (
            VulnerabilityAssessmentService,
            VulnerabilityScanRequest,
            VulnerabilitySourceRequest,
        )
        from src.apps.node_manager.services.vulnerability_providers import (
            VulnerabilityMatch,
            default_vulnerability_provider_registry,
        )

        class TestProvider:
            """测试用漏洞情报提供器，按通道配置校验并返回固定匹配结果。"""

            provider_id = "test-advisory"

            def validate_configuration(self, configuration):
                """校验通道配置只接受 stable / next 两个取值。"""
                if set(configuration) != {"channel"} or configuration["channel"] not in {"stable", "next"}:
                    raise ValueError("invalid config")
                return {"channel": configuration["channel"]}

            def lookup(self, candidate, configuration):
                """仅对 openssl 返回确认与疑似两条漏洞匹配，其余包无结果。"""
                if candidate.package_name != "openssl":
                    return ()
                return (
                    VulnerabilityMatch(
                        "CVE-2026-0001", "confirmed", "high", f"{configuration['channel']} confirmed",
                        data_version="2026.07.16", match_rule="exact-package-version", fixed_version="3.0.1",
                        patch_available=True, confidence="confirmed", source_updated_at=timezone.now(),
                    ),
                    VulnerabilityMatch("CVE-2026-0002", "possible", "medium", "possible match"),
                )

        default_vulnerability_provider_registry.unregister("test-advisory")
        default_vulnerability_provider_registry.register(TestProvider())
        try:
            node = self.create_node(name="vulnerability-scan-node")
            NodePackageSnapshot.objects.create(
                node=node,
                request_id=uuid.uuid4(),
                platform="linux",
                package_manager="apt-get",
                content_sha256="c" * 64,
                packages=[
                    {"name": "openssl", "version": "3.0.0", "source": "apt-get"},
                    {"name": "bash", "version": "5.2", "source": "apt-get"},
                ],
            )
            source = VulnerabilityAssessmentService.create_source(
                VulnerabilitySourceRequest("test-advisory", {"channel": "stable"}, True), actor=self.admin_user,
            )
            from src.apps.node_manager.services.vulnerability_assessment import source_to_dict
            self.assertNotIn("configuration", source_to_dict(source))
            self.assertEqual(source_to_dict(source, include_configuration=True)["configuration"], {"channel": "stable"})
            with self.captureOnCommitCallbacks(execute=False):
                scan = VulnerabilityAssessmentService.request_scan(
                    VulnerabilityScanRequest(str(node.uuid), str(source.source_id), "vulnerability-scan-20260716-001"),
                    actor=self.admin_user,
                )
            self.assertEqual(scan.status, "queued")
            self.assertEqual(scan.source_configuration, {"channel": "stable"})
            VulnerabilityAssessmentService.update_source(
                source_id=str(source.source_id),
                request=VulnerabilitySourceRequest("test-advisory", {"channel": "next"}, True),
                actor=self.admin_user,
            )
            completed = VulnerabilityAssessmentService.execute_scan(str(scan.scan_id))
            self.assertEqual(completed.status, "succeeded")
            self.assertEqual(completed.summary["confirmed_count"], 1)
            self.assertEqual(completed.summary["possible_count"], 1)
            findings = list(VulnerabilityFinding.objects.filter(scan=completed).order_by("vulnerability_id"))
            self.assertEqual([item.match_status for item in findings], ["confirmed", "possible"])
            self.assertEqual(findings[0].summary, "stable confirmed")
            self.assertEqual(findings[0].source_data_version, "2026.07.16")
            self.assertEqual(findings[0].match_rule, "exact-package-version")
            self.assertEqual(findings[0].fixed_version, "3.0.1")
            self.assertTrue(findings[0].patch_available)
            self.assertEqual(findings[0].confidence, "confirmed")
            self.assertIsNotNone(findings[0].source_updated_at)
            replay = VulnerabilityAssessmentService.request_scan(
                VulnerabilityScanRequest(str(node.uuid), str(source.source_id), "vulnerability-scan-20260716-001"),
                actor=self.admin_user,
            )
            self.assertEqual(replay.scan_id, scan.scan_id)
            from src.apps.node_manager.services.vulnerability_assessment import VulnerabilityAssessmentError
            with self.assertRaises(VulnerabilityAssessmentError) as context:
                VulnerabilityAssessmentService.request_scan(
                    VulnerabilityScanRequest(str(uuid.uuid4()), str(source.source_id), "vulnerability-scan-20260716-001"),
                    actor=self.admin_user,
                )
            self.assertEqual(context.exception.code, "IDEMPOTENCY_KEY_CONFLICT")
        finally:
            default_vulnerability_provider_registry.unregister("test-advisory")

    def test_vulnerability_api_rejects_unknown_fields_and_cross_node_scan_access(self):
        """验证漏洞 API 拒绝未知字段与非法查询参数。"""
        import uuid
        from src.apps.node_manager.models import NodePackageSnapshot
        from src.apps.node_manager.services.vulnerability_assessment import VulnerabilityAssessmentService, VulnerabilitySourceRequest
        from src.apps.node_manager.services.vulnerability_providers import default_vulnerability_provider_registry

        class TestProvider:
            """测试用空漏洞情报提供器，不返回任何匹配结果。"""

            provider_id = "test-api-advisory"

            def validate_configuration(self, configuration):
                """原样返回配置字典。"""
                return dict(configuration)

            def lookup(self, candidate, configuration):
                """始终返回空匹配元组。"""
                return ()

        default_vulnerability_provider_registry.unregister("test-api-advisory")
        default_vulnerability_provider_registry.register(TestProvider())
        try:
            node = self.create_node(name="vulnerability-api-node")
            NodePackageSnapshot.objects.create(
                node=node, request_id=uuid.uuid4(), platform="linux", package_manager="apt-get",
                content_sha256="d" * 64, packages=[{"name": "bash", "version": "5.2", "source": "apt-get"}],
            )
            source = VulnerabilityAssessmentService.create_source(
                VulnerabilitySourceRequest("test-api-advisory", {}, True), actor=self.admin_user,
            )
            self.auth_client()
            response = self.client.post(
                f"/api/nodes/{node.uuid}/vulnerability-scans",
                data=json.dumps({"source_id": str(source.source_id), "idempotency_key": "vulnerability-api-20260716-001", "shell": "curl"}),
                content_type="application/json",
            )
            self.assertEqual(response.status_code, 400)
            response = self.client.get(f"/api/nodes/{node.uuid}/vulnerabilities?unknown=true")
            self.assertEqual(response.status_code, 400)
        finally:
            default_vulnerability_provider_registry.unregister("test-api-advisory")

    def test_system_log_result_rejects_a_source_different_from_the_authorized_query(self):
        """验证节点回传日志来源与授权查询不一致时导出被标记失败。"""
        import uuid
        from src.apps.node_manager.models import NodeLogExport
        from src.apps.node_manager.services.system_logs import NodeSystemLogService
        node = self.create_node(name="system-log-source-mismatch-node")
        item = NodeLogExport.objects.create(node=node, requested_by=self.admin_user, request_id=uuid.uuid4(), idempotency_key="system-log-source-mismatch-20260716", source="agent", status="running", expires_at=timezone.now() + timedelta(hours=1))
        NodeSystemLogService.handle_result(str(node.uuid), {"request_id": str(item.request_id), "ok": True, "result": {"source": "kernel", "entries": [], "truncated": False}})
        item.refresh_from_db()
        self.assertEqual(item.status, "failed")

    def test_system_log_result_rejects_extra_or_non_string_entries(self):
        """验证日志结果含多余字段或非字符串条目时按非法节点结果处理。"""
        import uuid
        from src.apps.node_manager.models import NodeLogExport
        from src.apps.node_manager.services.system_logs import NodeSystemLogService

        node = self.create_node(name="system-log-result-shape-node")
        item = NodeLogExport.objects.create(
            node=node,
            requested_by=self.admin_user,
            request_id=uuid.uuid4(),
            idempotency_key="system-log-result-shape-20260716",
            source="system",
            status=NodeLogExport.Status.RUNNING,
            expires_at=timezone.now() + timedelta(hours=1),
        )
        NodeSystemLogService.handle_result(str(node.uuid), {
            "request_id": str(item.request_id),
            "ok": True,
            "result": {"source": "system", "entries": ["valid", 42], "truncated": False, "exit_code": 0},
        })
        item.refresh_from_db()
        self.assertEqual(item.status, NodeLogExport.Status.FAILED)
        self.assertEqual(item.error_code, "INVALID_NODE_RESULT")

    def test_system_log_api_rejects_unknown_fields(self):
        """验证系统日志查询 API 拒绝未知字段与非法严重级别且不创建导出。"""
        from src.apps.node_manager.models import Node_BaseInfo, NodeLogExport
        node = self.create_node(name="system-log-api-node")
        Node_BaseInfo.objects.create(node=node, online=True)
        self.auth_client()
        response = self.client.post(f"/api/nodes/{node.uuid}/system-logs/queries", data=json.dumps({"source": "agent", "idempotency_key": "system-log-api-20260716-001", "shell": "journalctl --all"}), content_type="application/json")
        self.assertEqual(response.status_code, 400)
        self.assertFalse(NodeLogExport.objects.filter(node=node).exists())
        response = self.client.post(
            f"/api/nodes/{node.uuid}/system-logs/queries",
            data=json.dumps({"source": "agent", "severity": "fatal", "idempotency_key": "system-log-api-20260716-002"}),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 400)
        self.assertFalse(NodeLogExport.objects.filter(node=node).exists())

    def test_system_log_follow_api_rejects_unknown_fields(self):
        """验证日志跟随 API 拒绝未知字段且不创建跟随会话。"""
        from src.apps.node_manager.models import Node_BaseInfo, NodeLogFollowSession
        node = self.create_node(name="system-log-follow-api-node")
        Node_BaseInfo.objects.create(node=node, online=True)
        self.auth_client()
        response = self.client.post(
            f"/api/nodes/{node.uuid}/system-logs/follows",
            data=json.dumps({"source": "agent", "max_seconds": 60, "idempotency_key": "system-log-follow-api-20260716-001", "shell": "journalctl -f"}),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 400)
        self.assertFalse(NodeLogFollowSession.objects.filter(node=node).exists())

    def test_expired_system_log_result_is_removed(self):
        """验证到期的系统日志导出被标记过期并清空结果内容。"""
        import uuid
        from src.apps.node_manager.models import NodeLogExport
        from src.apps.node_manager.services.system_logs import NodeSystemLogService

        node = self.create_node(name="expired-system-log-node")
        item = NodeLogExport.objects.create(
            node=node,
            requested_by=self.admin_user,
            request_id=uuid.uuid4(),
            idempotency_key="system-log-expire-20260716-001",
            source="agent",
            status=NodeLogExport.Status.SUCCEEDED,
            result={"entries": ["sensitive line"]},
            expires_at=timezone.now() - timedelta(minutes=1),
        )
        self.assertEqual(NodeSystemLogService.expire_due(), 1)
        item.refresh_from_db()
        self.assertEqual(item.status, NodeLogExport.Status.EXPIRED)
        self.assertEqual(item.result, {})

    @patch("src.apps.node_manager.services.system_logs.default_diagnostics_rpc.query_system_logs", return_value={})
    @patch("src.apps.node_manager.services.system_logs.system_log_retention_hours", return_value=2)
    def test_system_log_export_uses_configured_retention(self, _retention, _send_message):
        """验证系统日志导出过期时间按配置的保留时长计算。"""
        from src.apps.node_manager.models import Node_BaseInfo
        from src.apps.node_manager.services.system_logs import NodeSystemLogService, SystemLogRequest

        node = self.create_node(name="configured-system-log-retention-node")
        node.protocol_version = 24
        node.save(update_fields=["protocol_version"])
        Node_BaseInfo.objects.create(node=node, online=True)
        before = timezone.now()
        with self.captureOnCommitCallbacks(execute=True):
            item = NodeSystemLogService.create(SystemLogRequest(
                str(node.uuid), "agent", 60, 20, "", "", "configured-system-log-retention-20260716",
            ), actor=self.admin_user)
        self.assertGreaterEqual(item.expires_at, before + timedelta(hours=2) - timedelta(seconds=1))
        self.assertLessEqual(item.expires_at, timezone.now() + timedelta(hours=2, seconds=1))

    @patch("src.apps.node_manager.services.diagnostics.diagnostic_retention_days", return_value=2)
    def test_diagnostic_job_uses_configured_retention(self, _retention):
        """验证诊断任务过期时间按配置的保留天数计算。"""
        from src.apps.node_manager.models import Node_BaseInfo
        from src.apps.node_manager.services.diagnostics import DiagnosticJobRequest, NodeDiagnosticService

        node = self.create_node(name="configured-diagnostic-retention-node")
        node.protocol_version = 14
        node.save(update_fields=["protocol_version"])
        Node_BaseInfo.objects.create(node=node, online=True)
        before = timezone.now()
        with self.captureOnCommitCallbacks(execute=False):
            job = NodeDiagnosticService.create(DiagnosticJobRequest(
                str(node.uuid), "network", "configured-diagnostic-retention-20260716",
            ), actor=self.admin_user)
        self.assertGreaterEqual(job.expires_at, before + timedelta(days=2) - timedelta(seconds=1))
        self.assertLessEqual(job.expires_at, timezone.now() + timedelta(days=2, seconds=1))

    @patch("src.apps.node_manager.services.diagnostics.default_diagnostics_rpc.collect_diagnostic", return_value={})
    def test_diagnostic_job_is_idempotent_and_uses_fixed_collect_action(self, send_message):
        """验证诊断任务幂等创建、低协议版本被拒绝且使用固定采集动作。"""
        from src.apps.node_manager.models import Node_BaseInfo
        from src.apps.node_manager.services.diagnostics import DiagnosticError, DiagnosticJobRequest, NodeDiagnosticService

        node = self.create_node(name="diagnostic-job-node")
        Node_BaseInfo.objects.create(node=node, online=True)
        request = DiagnosticJobRequest(str(node.uuid), "network", "diagnostic-job-20260716-001")
        with self.assertRaises(DiagnosticError) as raised:
            NodeDiagnosticService.create(request, actor=self.admin_user)
        self.assertEqual(raised.exception.code, "NODE_PROTOCOL_UNSUPPORTED")
        node.protocol_version = 14
        node.save(update_fields=["protocol_version"])
        with self.captureOnCommitCallbacks(execute=True):
            first = NodeDiagnosticService.create(request, actor=self.admin_user)
        replay = NodeDiagnosticService.create(request, actor=self.admin_user)
        first.refresh_from_db()
        self.assertEqual(first.job_id, replay.job_id)
        self.assertEqual(first.status, "collecting")
        send_message.assert_called_once()

    @patch("src.apps.node_manager.services.diagnostics.default_file_rpc.artifact_upload", return_value=SimpleNamespace(accepted=True))
    @patch("src.apps.node_manager.services.diagnostics.default_diagnostics_rpc.collect_diagnostic", return_value={})
    @patch("src.apps.node_manager.services.diagnostics.get_presigned_put_url", return_value="https://storage.example/upload")
    def test_diagnostic_collection_result_transitions_to_verified_artifact(self, _presign, _collect_rpc, upload_rpc):
        """验证诊断采集结果经上传、校验后落为已验证制品并驱动状态流转。"""
        from types import SimpleNamespace
        from src.apps.node_manager.models import Node_BaseInfo
        from src.apps.node_manager.services.diagnostics import DiagnosticJobRequest, NodeDiagnosticService
        from unittest.mock import patch

        node = self.create_node(name="diagnostic-artifact-node")
        node.protocol_version = 14
        node.save(update_fields=["protocol_version"])
        Node_BaseInfo.objects.create(node=node, online=True)
        with self.captureOnCommitCallbacks(execute=True):
            job = NodeDiagnosticService.create(DiagnosticJobRequest(str(node.uuid), "disk", "diagnostic-job-20260716-002"), actor=self.admin_user)
        with self.captureOnCommitCallbacks(execute=True):
            NodeDiagnosticService.handle_collection_result(str(node.uuid), {"request_id": str(job.request_id), "ok": True, "local_path": "/var/lib/tenon/diagnostics/x.tar.gz", "size_bytes": 42})
        job.refresh_from_db()
        self.assertEqual(job.status, "uploading")
        upload_rpc.assert_called_once()
        self.assertIsNotNone(job.upload_authorization_expires_at)
        self.assertLessEqual(job.upload_authorization_expires_at, job.execution_deadline_at)
        self.assertLessEqual(_presign.call_args.kwargs["expires"], 1800)
        with patch("src.apps.workers.task_queue.TaskQueue.enqueue") as enqueue:
            with self.captureOnCommitCallbacks(execute=True):
                self.assertTrue(NodeDiagnosticService.handle_upload_result(str(node.uuid), {
                    "request_id": str(job.upload_request_id),
                    "status": "completed",
                    # Worker 必须忽略节点自报的 size，以对象存储的实际值为准。
                    "size_bytes": 1,
                    "checksum_hex": "a" * 64,
                }))
        job.refresh_from_db()
        self.assertEqual(job.status, "verifying")
        enqueue.assert_called_once()
        self.assertEqual(
            enqueue.call_args.kwargs["payload"],
            {"job_id": str(job.job_id), "reported_checksum_hex": "a" * 64},
        )
        with (
            patch(
                "src.apps.node_manager.services.diagnostics.get_s3_object_info",
                side_effect=[
                    SimpleNamespace(size=42, etag="staging-etag"),
                    SimpleNamespace(size=42, etag="staging-etag"),
                    SimpleNamespace(size=42, etag="verified-etag"),
                ],
            ),
            patch(
                "src.apps.node_manager.services.diagnostics.calculate_s3_object_digest",
                side_effect=["a" * 64, "a" * 64],
            ),
            patch("src.apps.node_manager.services.diagnostics.copy_s3_object", return_value=True),
            patch("src.apps.node_manager.services.diagnostics.delete_file_from_s3", return_value=True),
        ):
            result = NodeDiagnosticService.verify_uploaded_artifact_worker({
                "job_id": str(job.job_id),
                "reported_checksum_hex": "a" * 64,
            })
        self.assertEqual(result["status"], "completed")
        job.refresh_from_db()
        self.assertEqual(job.status, "succeeded")
        self.assertEqual(job.artifact.size_bytes, 42)
        self.assertEqual(job.artifact.checksum_sha256, "a" * 64)
        self.assertIn("/verified/", job.artifact.object_key)

    def test_diagnostic_upload_checksum_is_server_verified_before_completion(self):
        """验证诊断上传完成前由服务端校验校验和，不一致则任务失败并清理制品。"""
        from types import SimpleNamespace
        from src.apps.node_manager.models import DiagnosticArtifact, NodeDiagnosticJob
        from src.apps.node_manager.services.diagnostics import NodeDiagnosticService

        node = self.create_node(name="diagnostic-upload-checksum-node")
        job = NodeDiagnosticJob.objects.create(
            node=node,
            requested_by=self.admin_user,
            request_id=uuid.uuid4(),
            upload_request_id=uuid.uuid4(),
            idempotency_key="diagnostic-upload-checksum-20260821",
            template="disk",
            status=NodeDiagnosticJob.Status.UPLOADING,
            execution_deadline_at=timezone.now() + timedelta(minutes=10),
            expires_at=timezone.now() + timedelta(days=7),
        )
        DiagnosticArtifact.objects.create(
            job=job,
            object_key=f"node-diagnostics/staging/{node.uuid}/{job.job_id}.tar.gz",
        )
        with patch("src.apps.workers.task_queue.TaskQueue.enqueue"):
            with self.captureOnCommitCallbacks(execute=True):
                self.assertTrue(NodeDiagnosticService.handle_upload_result(str(node.uuid), {
                    "request_id": str(job.upload_request_id),
                    "status": "completed",
                    "size_bytes": 42,
                    "checksum_hex": "a" * 64,
                }))
        with (
            patch(
                "src.apps.node_manager.services.diagnostics.get_s3_object_info",
                side_effect=[
                    SimpleNamespace(size=42, etag="etag"),
                    SimpleNamespace(size=42, etag="etag"),
                ],
            ),
            patch("src.apps.node_manager.services.diagnostics.calculate_s3_object_digest", return_value="b" * 64),
        ):
            result = NodeDiagnosticService.verify_uploaded_artifact_worker({
                "job_id": str(job.job_id),
                "reported_checksum_hex": "a" * 64,
            })
        self.assertEqual(result["status"], "failed")
        job.refresh_from_db()
        self.assertEqual(job.status, NodeDiagnosticJob.Status.FAILED)
        self.assertEqual(job.error_code, "ARTIFACT_VERIFY_FAILED")
        self.assertFalse(DiagnosticArtifact.objects.filter(job=job).exists())

    @patch("src.apps.node_manager.services.diagnostics.default_file_rpc.artifact_upload", return_value=SimpleNamespace(accepted=True))
    @patch("src.apps.node_manager.services.diagnostics.default_diagnostics_rpc.collect_diagnostic", return_value={})
    @patch("src.apps.node_manager.services.diagnostics.get_presigned_put_url", return_value="https://storage.example/upload")
    def test_diagnostic_upload_authorization_is_deferred_until_transaction_commit(self, presign, _collect_rpc, _upload_rpc):
        """验证诊断上传授权延迟到事务提交后才签发预签名地址。"""
        from src.apps.node_manager.models import Node_BaseInfo
        from src.apps.node_manager.services.diagnostics import DiagnosticJobRequest, NodeDiagnosticService

        node = self.create_node(name="diagnostic-upload-transaction-node")
        node.protocol_version = 14
        node.save(update_fields=["protocol_version"])
        Node_BaseInfo.objects.create(node=node, online=True)
        with self.captureOnCommitCallbacks(execute=True):
            job = NodeDiagnosticService.create(
                DiagnosticJobRequest(str(node.uuid), "disk", "diagnostic-job-20260716-transaction"),
                actor=self.admin_user,
            )
        with self.captureOnCommitCallbacks(execute=False) as callbacks:
            NodeDiagnosticService.handle_collection_result(str(node.uuid), {
                "request_id": str(job.request_id),
                "ok": True,
                "local_path": "/var/lib/tenon/diagnostics/x.tar.gz",
                "size_bytes": 42,
            })
        presign.assert_not_called()
        self.assertEqual(len(callbacks), 1)
        callbacks[0]()
        presign.assert_called_once()

    def test_diagnostic_api_rejects_unknown_fields_without_creating_job(self):
        """验证诊断 API 拒绝未知字段且不创建诊断任务。"""
        from src.apps.node_manager.models import Node_BaseInfo, NodeDiagnosticJob
        node = self.create_node(name="diagnostic-api-node")
        Node_BaseInfo.objects.create(node=node, online=True)
        self.auth_client()
        response = self.client.post(f"/api/nodes/{node.uuid}/diagnostics", data=json.dumps({"template": "network", "idempotency_key": "diagnostic-api-20260716-001", "shell": "cat /etc/shadow"}), content_type="application/json")
        self.assertEqual(response.status_code, 400)
        self.assertFalse(NodeDiagnosticJob.objects.filter(node=node).exists())

    @patch("src.apps.node_manager.services.diagnostics.delete_file_from_s3", return_value=True)
    def test_expired_diagnostic_artifact_is_deleted_before_status_changes(self, delete_object):
        """验证到期诊断任务先删除对象存储制品再变更状态。"""
        from src.apps.node_manager.models import DiagnosticArtifact, NodeDiagnosticJob
        from src.apps.node_manager.services.diagnostics import NodeDiagnosticService
        import uuid
        node = self.create_node(name="expired-diagnostic-node")
        job = NodeDiagnosticJob.objects.create(node=node, requested_by=self.admin_user, request_id=uuid.uuid4(), idempotency_key="diagnostic-expire-20260716-001", template="disk", status="succeeded", expires_at=timezone.now() - timedelta(minutes=1))
        DiagnosticArtifact.objects.create(job=job, object_key="node-diagnostics/test/expired.tar.gz")
        self.assertEqual(NodeDiagnosticService.expire_due(), 1)
        job.refresh_from_db()
        self.assertEqual(job.status, "expired")
        delete_object.assert_called_once_with("node-diagnostics/test/expired.tar.gz")

    def test_stalled_diagnostic_job_is_recovered_after_agent_callback_is_lost(self):
        """验证 Agent 回调丢失后停滞的诊断任务按超时恢复为失败。"""
        from src.apps.node_manager.models import NodeDiagnosticJob
        from src.apps.node_manager.services.diagnostics import NodeDiagnosticService

        node = self.create_node(name="stalled-diagnostic-node")
        job = NodeDiagnosticJob.objects.create(
            node=node, requested_by=self.admin_user, request_id=uuid.uuid4(),
            idempotency_key="diagnostic-stalled-20260717-001", template="network",
            status=NodeDiagnosticJob.Status.UPLOADING,
            execution_deadline_at=timezone.now() - timedelta(seconds=1),
            expires_at=timezone.now() + timedelta(days=7),
        )

        self.assertEqual(NodeDiagnosticService.expire_due(), 1)
        job.refresh_from_db()
        self.assertEqual(job.status, NodeDiagnosticJob.Status.FAILED)
        self.assertEqual(job.error_code, "AGENT_TIMEOUT")
        self.assertEqual(NodeDiagnosticService.expire_due(), 0)

    @patch("src.apps.node_manager.services.diagnostics.delete_file_from_s3", return_value=True)
    def test_stalled_upload_cleans_artifact_after_success_callback_is_lost(self, delete_object):
        """验证上传成功回调丢失后停滞的任务清理制品并按超时标记失败。"""
        from src.apps.node_manager.models import DiagnosticArtifact, NodeDiagnosticJob
        from src.apps.node_manager.services.diagnostics import NodeDiagnosticService

        node = self.create_node(name="stalled-diagnostic-artifact-node")
        job = NodeDiagnosticJob.objects.create(
            node=node, requested_by=self.admin_user, request_id=uuid.uuid4(),
            idempotency_key="diagnostic-artifact-stalled-20260717-001", template="disk",
            status=NodeDiagnosticJob.Status.UPLOADING,
            execution_deadline_at=timezone.now() - timedelta(seconds=1),
            expires_at=timezone.now() + timedelta(days=7),
        )
        artifact = DiagnosticArtifact.objects.create(job=job, object_key="node-diagnostics/test/stalled-upload.tar.gz")

        self.assertEqual(NodeDiagnosticService.expire_due(), 1)
        job.refresh_from_db()
        self.assertEqual(job.status, NodeDiagnosticJob.Status.FAILED)
        self.assertEqual(job.error_code, "AGENT_TIMEOUT")
        self.assertFalse(DiagnosticArtifact.objects.filter(artifact_id=artifact.artifact_id).exists())
        delete_object.assert_called_once_with("node-diagnostics/test/stalled-upload.tar.gz")

    @patch("src.apps.node_manager.services.diagnostics.delete_file_from_s3", side_effect=(False, True))
    def test_stalled_upload_retries_artifact_cleanup_before_marking_timeout(self, delete_object):
        """验证制品清理失败时停滞上传保持待清理状态并在下轮重试后再标记超时。"""
        from src.apps.node_manager.models import DiagnosticArtifact, NodeDiagnosticJob
        from src.apps.node_manager.services.diagnostics import NodeDiagnosticService

        node = self.create_node(name="stalled-diagnostic-cleanup-retry-node")
        job = NodeDiagnosticJob.objects.create(
            node=node, requested_by=self.admin_user, request_id=uuid.uuid4(),
            idempotency_key="diagnostic-cleanup-retry-20260717-001", template="disk",
            status=NodeDiagnosticJob.Status.UPLOADING,
            execution_deadline_at=timezone.now() - timedelta(seconds=1),
            expires_at=timezone.now() + timedelta(days=7),
        )
        artifact = DiagnosticArtifact.objects.create(job=job, object_key="node-diagnostics/test/cleanup-retry.tar.gz")

        self.assertEqual(NodeDiagnosticService.expire_due(), 0)
        job.refresh_from_db()
        self.assertEqual(job.status, NodeDiagnosticJob.Status.UPLOADING)
        self.assertEqual(job.error_code, "ARTIFACT_CLEANUP_PENDING")
        self.assertEqual(NodeDiagnosticService.expire_due(), 1)
        job.refresh_from_db()
        self.assertEqual(job.status, NodeDiagnosticJob.Status.FAILED)
        self.assertFalse(DiagnosticArtifact.objects.filter(artifact_id=artifact.artifact_id).exists())
        self.assertEqual(delete_object.call_count, 2)

    @patch("src.apps.node_manager.services.diagnostics.delete_file_from_s3", return_value=True)
    def test_late_upload_after_timeout_is_rejected_and_tombstone_deletes_it_again(self, delete_object):
        """验证超时后迟到的上传回调被拒绝，墓碑机制在宽限期后再次删除对象。"""
        from pathlib import Path
        import re
        from src.apps.node_manager.models import DiagnosticArtifact, NodeDiagnosticJob
        from src.apps.node_manager.services.diagnostics import (
            DIAGNOSTIC_UPLOAD_CLEANUP_GRACE,
            DIAGNOSTIC_UPLOAD_COMPLETION_WINDOW,
            NodeDiagnosticService,
        )

        node = self.create_node(name="late-upload-tombstone-node")
        job = NodeDiagnosticJob.objects.create(
            node=node, requested_by=self.admin_user, request_id=uuid.uuid4(), upload_request_id=uuid.uuid4(),
            idempotency_key="diagnostic-late-upload-20260717-001", template="disk",
            status=NodeDiagnosticJob.Status.UPLOADING,
            execution_deadline_at=timezone.now() - timedelta(seconds=1),
            upload_authorization_expires_at=timezone.now() - timedelta(seconds=1),
            expires_at=timezone.now() + timedelta(days=7),
        )
        artifact = DiagnosticArtifact.objects.create(job=job, object_key="node-diagnostics/test/late-upload.tar.gz")

        self.assertEqual(NodeDiagnosticService.expire_due(), 1)
        job.refresh_from_db()
        self.assertEqual(job.status, NodeDiagnosticJob.Status.FAILED)
        self.assertEqual(job.cleanup_object_key, artifact.object_key)
        self.assertGreaterEqual(
            job.cleanup_not_before_at,
            job.upload_authorization_expires_at
            + DIAGNOSTIC_UPLOAD_COMPLETION_WINDOW
            + DIAGNOSTIC_UPLOAD_CLEANUP_GRACE,
        )
        node_upload_source = (
            Path(__file__).resolve().parents[3] / "node"
            / "node_agent/services/artifact_upload.py"
        ).read_text(encoding="utf-8")
        node_timeout = re.search(r"^UPLOAD_TIMEOUT_SECONDS\s*=\s*(\d+)$", node_upload_source, re.MULTILINE)
        self.assertIsNotNone(node_timeout)
        self.assertGreaterEqual(
            int(DIAGNOSTIC_UPLOAD_COMPLETION_WINDOW.total_seconds()),
            int(node_timeout.group(1)),
        )
        self.assertFalse(NodeDiagnosticService.handle_upload_result(str(node.uuid), {
            "request_id": str(job.upload_request_id), "status": "completed", "size_bytes": 42,
        }))
        NodeDiagnosticJob.objects.filter(job_id=job.job_id).update(cleanup_not_before_at=timezone.now() - timedelta(seconds=1))
        self.assertEqual(NodeDiagnosticService.expire_due(), 1)
        job.refresh_from_db()
        self.assertEqual(job.cleanup_object_key, "")
        self.assertIsNone(job.cleanup_not_before_at)
        self.assertEqual(delete_object.call_args_list[0].args[0], artifact.object_key)
        self.assertEqual(delete_object.call_args_list[1].args[0], artifact.object_key)

    @patch("src.apps.node_manager.services.network_diagnostics.default_diagnostics_rpc.network_diagnose", return_value={})
    def test_network_diagnostic_is_idempotent_and_uses_fixed_node_payload(self, send_message):
        """验证网络诊断幂等创建且节点载荷字段固定完整。"""
        from src.apps.node_manager.models import Node_BaseInfo
        from src.apps.node_manager.services.network_diagnostics import (
            NetworkDiagnosticRequest,
            NodeNetworkDiagnosticService,
        )

        node = self.create_node(name="network-diagnostic-node")
        node.protocol_version = 23
        node.save(update_fields=["protocol_version"])
        Node_BaseInfo.objects.create(node=node, online=True)
        command = NetworkDiagnosticRequest(
            node_uuid=str(node.uuid), kind="tls", target="example.com", port=443,
            timeout_seconds=5, idempotency_key="network-diagnostic-20260715-001",
        )

        with self.captureOnCommitCallbacks(execute=True):
            first = NodeNetworkDiagnosticService.create(command, actor=self.admin_user)
        replay = NodeNetworkDiagnosticService.create(command, actor=self.admin_user)

        first.refresh_from_db()
        self.assertEqual(first.run_id, replay.run_id)
        self.assertEqual(first.status, "sent")
        self.assertEqual(send_message.call_count, 1)
        kw = send_message.call_args.kwargs
        self.assertEqual({
            "request_id": kw["request_id"], "kind": kw["kind"], "target": kw["target"],
            "port": kw["port"], "timeout_seconds": kw["timeout_seconds"],
        }, {
            "request_id": str(first.request_id), "kind": "tls", "target": "example.com",
            "port": 443, "timeout_seconds": 5,
        })

    def test_network_diagnostic_rejects_agent_before_the_action_protocol_version(self):
        """验证低协议版本 Agent 发起网络诊断时被拒绝。"""
        from src.apps.node_manager.models import Node_BaseInfo
        from src.apps.node_manager.services.network_diagnostics import (
            NetworkDiagnosticError,
            NetworkDiagnosticRequest,
            NodeNetworkDiagnosticService,
        )

        node = self.create_node(name="legacy-network-diagnostic-node")
        node.protocol_version = 22
        node.save(update_fields=["protocol_version"])
        Node_BaseInfo.objects.create(node=node, online=True)
        with self.assertRaises(NetworkDiagnosticError) as raised:
            NodeNetworkDiagnosticService.create(NetworkDiagnosticRequest(
                node_uuid=str(node.uuid), kind="https", target="example.com", port=443,
                timeout_seconds=5, idempotency_key="legacy-network-diagnostic-20260716-001",
            ), actor=self.admin_user)
        self.assertEqual(raised.exception.code, "NODE_PROTOCOL_UNSUPPORTED")

    def test_network_diagnostic_result_requires_matching_sent_run_and_is_bounded(self):
        """验证网络诊断结果必须匹配已派发的运行记录，无关结果被忽略。"""
        import uuid
        from src.apps.node_manager.models import NetworkDiagnosticRun
        from src.apps.node_manager.services.network_diagnostics import handle_result

        node = self.create_node(name="network-diagnostic-result-node")
        run = NetworkDiagnosticRun.objects.create(
            node=node, requested_by=self.admin_user, request_id=uuid.uuid4(),
            idempotency_key="network-diagnostic-20260715-002", kind="dns", target="example.com",
            status=NetworkDiagnosticRun.Status.SENT,
        )
        handle_result(str(node.uuid), {
            "request_id": str(run.request_id), "ok": True,
            "result": {"kind": "dns", "target": "example.com", "addresses": ["93.184.216.34"], "duration_ms": 1},
        })
        run.refresh_from_db()
        self.assertEqual(run.status, NetworkDiagnosticRun.Status.SUCCEEDED)
        self.assertEqual(run.result["addresses"], ["93.184.216.34"])
        handle_result(str(node.uuid), {"request_id": str(run.request_id), "ok": True, "result": {"unknown": "x"}})
        run.refresh_from_db()
        self.assertEqual(run.status, NetworkDiagnosticRun.Status.SUCCEEDED)

    def test_stalled_network_diagnostic_is_recovered_after_panel_restart(self):
        """验证面板重启后停滞的网络诊断按超时恢复为失败。"""
        from src.apps.node_manager.models import NetworkDiagnosticRun
        from src.apps.node_manager.services.network_diagnostics import NodeNetworkDiagnosticService

        node = self.create_node(name="stalled-network-diagnostic-node")
        run = NetworkDiagnosticRun.objects.create(
            node=node, requested_by=self.admin_user, request_id=uuid.uuid4(),
            idempotency_key="network-stalled-20260717-001", kind="dns", target="example.com", port=0,
            timeout_seconds=5, status=NetworkDiagnosticRun.Status.SENT,
            execution_deadline_at=timezone.now() - timedelta(seconds=1),
        )

        self.assertEqual(NodeNetworkDiagnosticService.expire_stalled(), 1)
        run.refresh_from_db()
        self.assertEqual(run.status, NetworkDiagnosticRun.Status.FAILED)
        self.assertEqual(run.error_code, "AGENT_TIMEOUT")
        self.assertEqual(NodeNetworkDiagnosticService.expire_stalled(), 0)

    def test_http_network_diagnostic_requires_frozen_target_port_and_bounded_summary(self):
        """验证 HTTP 诊断结果必须与冻结的目标端口一致，不一致时标记失败。"""
        import uuid
        from src.apps.node_manager.models import NetworkDiagnosticRun
        from src.apps.node_manager.services.network_diagnostics import handle_result

        node = self.create_node(name="http-network-diagnostic-result-node")
        run = NetworkDiagnosticRun.objects.create(
            node=node, requested_by=self.admin_user, request_id=uuid.uuid4(),
            idempotency_key="http-network-diagnostic-20260716-001", kind="https", target="example.com", port=443,
            status=NetworkDiagnosticRun.Status.SENT,
        )
        handle_result(str(node.uuid), {
            "request_id": str(run.request_id), "ok": True,
            "result": {
                "kind": "https", "target": "example.com", "port": 443,
                "http_status": 200, "response_content_type": "text/html", "duration_ms": 12,
            },
        })
        run.refresh_from_db()
        self.assertEqual(run.status, NetworkDiagnosticRun.Status.SUCCEEDED)
        self.assertEqual(run.result["http_status"], 200)

        mismatched = NetworkDiagnosticRun.objects.create(
            node=node, requested_by=self.admin_user, request_id=uuid.uuid4(),
            idempotency_key="http-network-diagnostic-20260716-002", kind="http", target="example.com", port=80,
            status=NetworkDiagnosticRun.Status.SENT,
        )
        handle_result(str(node.uuid), {
            "request_id": str(mismatched.request_id), "ok": True,
            "result": {
                "kind": "http", "target": "other.example", "port": 80,
                "http_status": 200, "response_content_type": "text/plain", "duration_ms": 1,
            },
        })
        mismatched.refresh_from_db()
        self.assertEqual(mismatched.status, NetworkDiagnosticRun.Status.FAILED)
        self.assertEqual(mismatched.error_code, "INVALID_NODE_RESULT")

    def test_extended_network_diagnostic_results_are_typed_and_bounded(self):
        """验证路由、MTU、NTP 等扩展诊断结果的类型校验与边界约束。"""
        import uuid
        from src.apps.node_manager.models import NetworkDiagnosticRun
        from src.apps.node_manager.services.network_diagnostics import handle_result

        node = self.create_node(name="extended-network-diagnostic-result-node")
        cases = (
            ("route", {"route_summary": "93.184.216.34 via 10.0.0.1 dev eth0"}),
            ("mtu", {"mtu_status": "ok", "path_mtu_bytes": 1500}),
            ("ntp", {"ntp_offset_ms": -12, "ntp_stratum": 2}),
        )
        for index, (kind, extra) in enumerate(cases):
            run = NetworkDiagnosticRun.objects.create(
                node=node, requested_by=self.admin_user, request_id=uuid.uuid4(),
                idempotency_key=f"extended-network-diagnostic-20260716-{index:03d}", kind=kind, target="example.com",
                status=NetworkDiagnosticRun.Status.SENT,
            )
            handle_result(str(node.uuid), {
                "request_id": str(run.request_id), "ok": True,
                "result": {"kind": kind, "target": "example.com", "duration_ms": 1, **extra},
            })
            run.refresh_from_db()
            self.assertEqual(run.status, NetworkDiagnosticRun.Status.SUCCEEDED)

        invalid_mtu = NetworkDiagnosticRun.objects.create(
            node=node, requested_by=self.admin_user, request_id=uuid.uuid4(),
            idempotency_key="extended-network-diagnostic-20260716-invalid", kind="mtu", target="example.com",
            status=NetworkDiagnosticRun.Status.SENT,
        )
        handle_result(str(node.uuid), {
            "request_id": str(invalid_mtu.request_id), "ok": True,
            "result": {"kind": "mtu", "target": "example.com", "mtu_status": "ok", "path_mtu_bytes": "1500", "duration_ms": 1},
        })
        invalid_mtu.refresh_from_db()
        self.assertEqual(invalid_mtu.status, NetworkDiagnosticRun.Status.FAILED)
        self.assertEqual(invalid_mtu.error_code, "INVALID_NODE_RESULT")

    def test_ntp_clock_offset_reuses_the_clock_warning_event_lifecycle(self):
        """验证 NTP 时钟偏移复用时钟告警事件的创建与恢复闭环。"""
        import uuid
        from src.apps.node_manager.models import NetworkDiagnosticRun, Node_Event
        from src.apps.node_manager.services.network_diagnostics import handle_result

        node = self.create_node(name="ntp-clock-offset-node")
        run = NetworkDiagnosticRun.objects.create(
            node=node, requested_by=self.admin_user, request_id=uuid.uuid4(),
            idempotency_key="ntp-clock-offset-20260716-001", kind="ntp", target="ntp.example.com",
            status=NetworkDiagnosticRun.Status.SENT,
        )
        handle_result(str(node.uuid), {
            "request_id": str(run.request_id), "ok": True,
            "result": {"kind": "ntp", "target": "ntp.example.com", "ntp_offset_ms": 300_001, "ntp_stratum": 2, "duration_ms": 1},
        })
        event = Node_Event.objects.get(node=node, type="clock_offset", end_time__isnull=True)
        self.assertIn("NTP 目标 ntp.example.com", event.description)

        recovered = NetworkDiagnosticRun.objects.create(
            node=node, requested_by=self.admin_user, request_id=uuid.uuid4(),
            idempotency_key="ntp-clock-offset-20260716-002", kind="ntp", target="ntp.example.com",
            status=NetworkDiagnosticRun.Status.SENT,
        )
        handle_result(str(node.uuid), {
            "request_id": str(recovered.request_id), "ok": True,
            "result": {"kind": "ntp", "target": "ntp.example.com", "ntp_offset_ms": 0, "ntp_stratum": 2, "duration_ms": 1},
        })
        event.refresh_from_db()
        self.assertIsNotNone(event.end_time)

    @patch("src.apps.node_manager.services.network_diagnostics.default_diagnostics_rpc.network_diagnose", return_value={})
    def test_time_diagnostic_uses_panel_clock_and_rejects_result_shape_drift(self, send_message):
        """验证时间诊断使用面板时钟下发，并拒绝结果形状漂移。"""
        import uuid
        from src.apps.node_manager.models import NetworkDiagnosticRun, Node_BaseInfo, Node_Event
        from src.apps.node_manager.services.network_diagnostics import NetworkDiagnosticRequest, NodeNetworkDiagnosticService, handle_result

        node = self.create_node(name="time-diagnostic-node")
        node.protocol_version = 23
        node.save(update_fields=["protocol_version"])
        Node_BaseInfo.objects.create(node=node, online=True)
        with self.captureOnCommitCallbacks(execute=True):
            run = NodeNetworkDiagnosticService.create(NetworkDiagnosticRequest(
                node_uuid=str(node.uuid), kind="time", target="panel", port=0,
                timeout_seconds=5, idempotency_key="time-diagnostic-20260716-001",
            ), actor=self.admin_user)
        kw = send_message.call_args.kwargs
        self.assertEqual(kw["target"], "panel")
        self.assertIsInstance(kw["panel_time_unix_ms"], int)
        handle_result(str(node.uuid), {
            "request_id": str(run.request_id), "ok": True,
            "result": {
                "kind": "time", "target": "panel", "panel_time_unix_ms": 1_750_000_000_000,
                "node_time_unix_ms": 1_750_000_300_001, "clock_offset_ms": 300_001,
                "timezone": "UTC", "utc_offset_seconds": 0,
                "time_synchronization_state": "unknown", "duration_ms": 1,
            },
        })
        run.refresh_from_db()
        self.assertEqual(run.status, NetworkDiagnosticRun.Status.SUCCEEDED)
        self.assertEqual(run.result["clock_offset_ms"], 300_001)
        self.assertTrue(Node_Event.objects.filter(node=node, type="clock_offset", level="Warning", end_time__isnull=True).exists())

        invalid = NetworkDiagnosticRun.objects.create(
            node=node, requested_by=self.admin_user, request_id=uuid.uuid4(),
            idempotency_key="time-diagnostic-20260716-002", kind="time", target="panel",
            status=NetworkDiagnosticRun.Status.SENT,
        )
        handle_result(str(node.uuid), {
            "request_id": str(invalid.request_id), "ok": True,
            "result": {"kind": "time", "target": "panel", "clock_offset_ms": 0},
        })
        invalid.refresh_from_db()
        self.assertEqual(invalid.status, NetworkDiagnosticRun.Status.FAILED)

    def test_network_diagnostic_api_rejects_unknown_fields_before_dispatch_and_enforces_node_scope(self):
        """验证网络诊断 API 在派发前拒绝未知字段、非法目标与端口，并强制节点作用域。"""
        from src.apps.node_manager.models import NetworkDiagnosticRun, Node_BaseInfo

        node = self.create_node(name="network-diagnostic-api-node")
        Node_BaseInfo.objects.create(node=node, online=True)
        self.auth_client()
        rejected = self.client.post(
            f"/api/nodes/{node.uuid}/network-diagnostics",
            data=json.dumps({
                "kind": "dns", "target": "example.com", "idempotency_key": "network-diagnostic-20260715-003",
                "shell": "curl 169.254.169.254",
            }), content_type="application/json",
        )
        self.assertEqual(rejected.status_code, 400)
        self.assertFalse(NetworkDiagnosticRun.objects.filter(node=node).exists())

        rejected_time = self.client.post(
            f"/api/nodes/{node.uuid}/network-diagnostics",
            data=json.dumps({
                "kind": "time", "target": "169.254.169.254", "idempotency_key": "network-diagnostic-20260716-time-target",
            }), content_type="application/json",
        )
        self.assertEqual(rejected_time.status_code, 400)

        rejected_mtu = self.client.post(
            f"/api/nodes/{node.uuid}/network-diagnostics",
            data=json.dumps({
                "kind": "mtu", "target": "example.com", "port": 443,
                "idempotency_key": "network-diagnostic-20260716-mtu-port",
            }), content_type="application/json",
        )
        self.assertEqual(rejected_mtu.status_code, 400)
        self.assertFalse(NetworkDiagnosticRun.objects.filter(node=node).exists())

        self.auth_client(self.regular_token)
        denied = self.client.post(
            f"/api/nodes/{node.uuid}/network-diagnostics",
            data=json.dumps({"kind": "dns", "target": "example.com", "idempotency_key": "network-diagnostic-20260715-004"}),
            content_type="application/json",
        )
        self.assertEqual(denied.status_code, 403)

    def test_docker_preview_snapshot_normalizes_agent_df_and_is_immutable(self):
        """验证 Docker 预览快照归一化 Agent df 数据且不可变。"""
        from src.apps.node_manager.services.maintenance_preview import normalize_docker_df

        snapshot = normalize_docker_df({
            "Images": [{"Size": 10, "Reclaimable": 4}],
            "Containers": [{"Size": 8, "Reclaimable": 3}],
            "Volumes": [{"Size": 6, "Reclaimable": 2}],
            "BuildCache": [{"Size": 5, "Reclaimable": 1}],
        })

        self.assertEqual(snapshot["estimated_reclaimable_bytes"], 10)
        self.assertEqual(snapshot["categories"]["images"]["reclaimable_bytes"], 4)

    def test_docker_preview_derives_reclaimable_bytes_from_native_engine_df_payload(self):
        """验证 Docker 预览从原生引擎 df 载荷推导可回收字节数。"""
        from src.apps.node_manager.services.maintenance_preview import normalize_docker_df

        snapshot = normalize_docker_df({
            "Images": [
                {"Id": "sha256:unused", "Size": 500, "SharedSize": 100, "Containers": 0},
                {"Id": "sha256:inuse", "Size": 900, "SharedSize": 0, "Containers": 1},
            ],
            "Containers": [
                {"Id": "c-stopped", "SizeRw": 250, "State": "exited"},
                {"Id": "c-running", "SizeRw": 300, "State": "running"},
            ],
            "Volumes": [
                {"Name": "v-unused", "UsageData": {"Size": 120, "RefCount": 0}},
                {"Name": "v-inuse", "UsageData": {"Size": 80, "RefCount": 2}},
            ],
            "BuildCache": [
                {"ID": "bc-unused", "Size": 400, "InUse": False},
                {"ID": "bc-inuse", "Size": 200, "InUse": True},
            ],
        })

        items = {(item["resource_type"], item["resource_id"]): item for item in snapshot["items"]}
        self.assertEqual(items[("image", "sha256:unused")]["reclaimable_bytes"], 400)
        self.assertEqual(items[("image", "sha256:inuse")]["reclaimable_bytes"], 0)
        self.assertEqual(items[("container", "c-stopped")]["reclaimable_bytes"], 250)
        self.assertEqual(items[("container", "c-running")]["reclaimable_bytes"], 0)
        self.assertEqual(items[("volume", "v-unused")]["reclaimable_bytes"], 120)
        self.assertEqual(items[("volume", "v-inuse")]["reclaimable_bytes"], 0)
        self.assertEqual(items[("build_cache", "bc-unused")]["reclaimable_bytes"], 400)
        self.assertEqual(items[("build_cache", "bc-inuse")]["reclaimable_bytes"], 0)
        self.assertEqual(snapshot["estimated_reclaimable_bytes"], 400 + 250 + 120 + 400)

    def test_docker_preview_result_is_persisted_only_for_matching_pending_request(self):
        """验证 Docker 预览结果只持久化到匹配的待处理请求。"""
        from django.utils import timezone
        from src.apps.node_manager.models import NodeMaintenancePreview
        from src.apps.node_manager.services.maintenance_preview import MaintenancePreviewService
        import uuid

        node = self.create_node(name="maintenance-preview-result-node")
        preview = NodeMaintenancePreview.objects.create(
            node=node, requested_by=self.admin_user, request_id=uuid.uuid4(),
            expires_at=timezone.now() + timedelta(minutes=10),
        )

        MaintenancePreviewService.handle_docker_result(str(node.uuid), {
            "request_id": str(preview.request_id), "ok": True,
            "data": {"Images": [{"Size": 7, "Reclaimable": 5}]},
        })

        preview.refresh_from_db()
        self.assertEqual(preview.status, NodeMaintenancePreview.Status.READY)
        self.assertEqual(preview.snapshot["estimated_reclaimable_bytes"], 5)
        self.assertEqual(len(preview.snapshot_sha256), 64)

    def test_docker_preview_ignores_non_preview_request_ids(self):
        """验证 Docker 预览忽略非预览请求标识的回传结果。"""
        from src.apps.node_manager.services.maintenance_preview import MaintenancePreviewService

        node = self.create_node(name="maintenance-preview-unrelated-docker-result")

        MaintenancePreviewService.handle_docker_result(str(node.uuid), {
            "request_id": "registry-sync-20260719",
            "ok": True,
            "data": {},
        })

    def test_docker_preview_persists_immutable_resource_items_and_protects_volumes(self):
        """验证 Docker 预览持久化不可变资源条目并默认保护卷。"""
        from src.apps.node_manager.models import MaintenancePreviewItem, NodeMaintenancePreview
        from src.apps.node_manager.services.maintenance_preview import MaintenancePreviewService
        import uuid

        node = self.create_node(name="maintenance-preview-items-node")
        preview = NodeMaintenancePreview.objects.create(
            node=node, requested_by=self.admin_user, request_id=uuid.uuid4(),
            expires_at=timezone.now() + timedelta(minutes=10),
        )
        MaintenancePreviewService.handle_docker_result(str(node.uuid), {
            "request_id": str(preview.request_id), "ok": True,
            "data": {"Images": [{"ID": "sha256:image", "Size": 9, "Reclaimable": 7}], "Volumes": [{"Name": "data", "Size": 8, "Reclaimable": 8}]},
        })
        items = {item.resource_type: item for item in MaintenancePreviewItem.objects.filter(preview=preview)}
        self.assertEqual(items["image"].resource_id, "sha256:image")
        self.assertTrue(items["volume"].protected)
        self.assertFalse(items["volume"].selectable)

    def test_default_protected_volume_requires_explicit_selection_and_escalates_approval(self):
        """验证默认保护的卷需显式允许删除才能冻结，且审批升级携带卷删除标记。"""
        import uuid
        from src.apps.node_manager.models import MaintenancePreviewItem, NodeMaintenancePreview, Node_BaseInfo
        from src.apps.node_manager.services.maintenance_preview import MaintenancePreviewService

        node = self.create_node(name="maintenance-preview-volume-selection-node")
        node.protocol_version = 22
        node.save(update_fields=["protocol_version"])
        Node_BaseInfo.objects.create(node=node, online=True)
        preview = NodeMaintenancePreview.objects.create(
            node=node, requested_by=self.admin_user, request_id=uuid.uuid4(), status=NodeMaintenancePreview.Status.READY,
            snapshot_sha256="a" * 64, expires_at=timezone.now() + timedelta(minutes=5),
        )
        MaintenancePreviewItem.objects.create(
            preview=preview, resource_type="volume", resource_id="approved-volume", size_bytes=24, reclaimable_bytes=24,
            protected=True, protection_reason="volume_default", selectable=False,
        )
        with self.assertRaises(ValueError):
            MaintenancePreviewService.freeze_execution_selection(
                preview_id=str(preview.preview_id), snapshot_sha256="a" * 64, resource_ids=("approved-volume",),
            )
        frozen = MaintenancePreviewService.freeze_execution_selection(
            preview_id=str(preview.preview_id), snapshot_sha256="a" * 64, resource_ids=("approved-volume",), allow_volume_deletion=True,
        )
        MaintenancePreviewService.request_execution_approval(str(frozen.preview_id), actor=self.admin_user)
        from src.apps.core.guard.models import GuardConfirmation

        confirmation = GuardConfirmation.objects.filter(
            kind_id="node.maintenance.preview_apply",
            actor_user_id=self.admin_user.id,
        ).latest("created_at")
        self.assertTrue(confirmation.payload["volume_deletion"])
        frozen.refresh_from_db()
        self.assertEqual(frozen.status, NodeMaintenancePreview.Status.WAITING_APPROVAL)

    def test_docker_preview_protects_running_or_referenced_resources_and_keeps_volume_name(self):
        """验证 Docker 预览保护运行中或被引用的资源并保留卷名标识。"""
        from src.apps.node_manager.services.maintenance_preview import normalize_docker_df

        snapshot = normalize_docker_df({
            "Images": [{"ID": "sha256:in-use", "Size": 9, "Reclaimable": 7, "Containers": 1}],
            "Containers": [{"ID": "running-container", "Size": 8, "Reclaimable": 3, "State": "running"}],
            "Volumes": [{"Name": "persistent-data", "Size": 4, "Reclaimable": 4}],
            "BuildCache": [{"ID": "cache-id", "Size": 3, "Reclaimable": 3}],
        })
        items = {(item["resource_type"], item["resource_id"]): item for item in snapshot["items"]}
        self.assertEqual(items[("volume", "persistent-data")]["protection_reason"], "volume_default")
        self.assertEqual(items[("container", "running-container")]["protection_reason"], "container_running")
        self.assertEqual(items[("image", "sha256:in-use")]["protection_reason"], "image_referenced_by_container")
        self.assertEqual(items[("build_cache", "cache-id")]["protection_reason"], "build_cache_no_exact_target")
        self.assertTrue(all(item["protected"] and not item["selectable"] for item in items.values()))

    def test_expired_docker_preview_is_not_left_executable(self):
        """验证到期的 Docker 预览被标记过期，不可继续执行。"""
        import uuid
        from src.apps.node_manager.models import NodeMaintenancePreview
        from src.apps.node_manager.services.maintenance_preview import MaintenancePreviewService

        node = self.create_node(name="expired-maintenance-preview-node")
        preview = NodeMaintenancePreview.objects.create(
            node=node,
            requested_by=self.admin_user,
            request_id=uuid.uuid4(),
            status=NodeMaintenancePreview.Status.READY,
            expires_at=timezone.now() - timedelta(minutes=1),
        )
        self.assertEqual(MaintenancePreviewService.expire_due(), 1)
        preview.refresh_from_db()
        self.assertEqual(preview.status, NodeMaintenancePreview.Status.EXPIRED)

    def test_docker_execution_freeze_rejects_hash_or_outside_resource(self):
        """验证执行冻结拒绝快照哈希不符或预览外的资源标识。"""
        import uuid
        from src.apps.node_manager.models import MaintenancePreviewItem, NodeMaintenancePreview, Node_BaseInfo
        from src.apps.node_manager.services.maintenance_preview import MaintenancePreviewService

        node = self.create_node(name="docker-execution-freeze-node")
        node.protocol_version = 22
        node.save(update_fields=["protocol_version"])
        Node_BaseInfo.objects.create(node=node, online=True)
        preview = NodeMaintenancePreview.objects.create(node=node, requested_by=self.admin_user, request_id=uuid.uuid4(), status="ready", snapshot_sha256="a" * 64, expires_at=timezone.now() + timedelta(minutes=5))
        MaintenancePreviewItem.objects.create(preview=preview, resource_type="image", resource_id="sha256:good", selectable=True, protected=False)
        with self.assertRaises(ValueError):
            MaintenancePreviewService.freeze_execution_selection(preview_id=str(preview.preview_id), snapshot_sha256="b" * 64, resource_ids=("sha256:good",))
        with self.assertRaises(ValueError):
            MaintenancePreviewService.freeze_execution_selection(preview_id=str(preview.preview_id), snapshot_sha256="a" * 64, resource_ids=("outside",))
        frozen = MaintenancePreviewService.freeze_execution_selection(preview_id=str(preview.preview_id), snapshot_sha256="a" * 64, resource_ids=("sha256:good",))
        self.assertEqual(frozen.status, "waiting_approval")

    @patch("src.apps.node_manager.services.maintenance_preview.default_system_operation_rpc")
    def test_docker_execution_dispatches_only_the_frozen_preview_targets(self, op_rpc):
        """验证执行派发只携带冻结预览中选定的目标资源。"""
        import uuid
        op_rpc.preview_maintenance_execute.return_value = SimpleNamespace(
            request_id=str(uuid.uuid4()), preview_id="", snapshot_sha256="", ok=False, result=None, error_code="", error="",
        )
        from src.apps.node_manager.models import MaintenancePreviewItem, NodeMaintenancePreview, Node_BaseInfo
        from src.apps.node_manager.services.maintenance_preview import MaintenancePreviewService

        node = self.create_node(name="docker-preview-execution-node")
        node.protocol_version = 22
        node.save(update_fields=["protocol_version"])
        Node_BaseInfo.objects.create(node=node, online=True)
        preview = NodeMaintenancePreview.objects.create(
            node=node,
            requested_by=self.admin_user,
            request_id=uuid.uuid4(),
            status=NodeMaintenancePreview.Status.EXECUTING,
            snapshot_sha256="c" * 64,
            execution_request_id=uuid.uuid4(),
            selected_resource_ids=["sha256:approved"],
            expires_at=timezone.now() + timedelta(minutes=5),
        )
        MaintenancePreviewItem.objects.create(
            preview=preview,
            resource_type="image",
            resource_id="sha256:approved",
            labels={"managed-by": "tenon"},
            selectable=True,
            protected=False,
        )
        MaintenancePreviewItem.objects.create(
            preview=preview,
            resource_type="container",
            resource_id="not-approved",
            selectable=True,
            protected=False,
        )

        MaintenancePreviewService.dispatch_approved_execution(str(preview.preview_id))

        self.assertEqual(op_rpc.preview_maintenance_execute.call_count, 1)
        kw = op_rpc.preview_maintenance_execute.call_args.kwargs
        self.assertEqual(kw["snapshot_sha256"], "c" * 64)
        self.assertEqual(kw["targets"], [{
            "resource_type": "image",
            "resource_id": "sha256:approved",
            "labels": {"managed-by": "tenon"},
        }])

    def test_docker_execution_result_requires_exact_frozen_targets_and_bounds_disk_summary(self):
        """验证执行结果要求精确匹配冻结目标并约束磁盘摘要字段。"""
        import uuid
        from src.apps.node_manager.models import MaintenancePreviewItem, NodeMaintenancePreview
        from src.apps.node_manager.services.maintenance_preview import MaintenancePreviewService

        node = self.create_node(name="docker-preview-result-node")
        request_id = uuid.uuid4()
        preview = NodeMaintenancePreview.objects.create(
            node=node,
            requested_by=self.admin_user,
            request_id=uuid.uuid4(),
            status=NodeMaintenancePreview.Status.EXECUTING,
            snapshot_sha256="d" * 64,
            execution_request_id=request_id,
            selected_resource_ids=["sha256:approved"],
            expires_at=timezone.now() + timedelta(minutes=5),
        )
        MaintenancePreviewItem.objects.create(
            preview=preview,
            resource_type="image",
            resource_id="sha256:approved",
            selectable=True,
            protected=False,
        )

        MaintenancePreviewService.handle_execution_result(str(node.uuid), {
            "request_id": str(request_id),
            "preview_id": str(preview.preview_id),
            "snapshot_sha256": "d" * 64,
            "ok": True,
            "result": {
                "items": [{
                    "resource_type": "image",
                    "resource_id": "sha256:approved",
                    "status": "skipped",
                    "reason": "resource_in_use_or_changed",
                }],
                "actual_freed_bytes": 0,
                "before_disk": {"layers_size": 9, "raw_docker_payload": 1},
                "after_disk": {"layers_size": 9},
            },
        })
        preview.refresh_from_db()
        self.assertEqual(preview.status, NodeMaintenancePreview.Status.EXECUTED)
        self.assertEqual(preview.execution_result["actual_freed_bytes"], 0)
        self.assertEqual(preview.execution_result["before_disk"], {"layers_size": 9})

    @patch("src.apps.node_manager.services.maintenance_preview.default_system_operation_rpc")
    def test_package_cache_preview_is_requested_and_persists_hash_bound_sources(self, op_rpc):
        """验证包缓存预览请求派发并持久化哈希绑定的来源条目。"""
        op_rpc.preview_package_cache.return_value = SimpleNamespace(
            request_id=str(uuid.uuid4()), ok=False, result=None, error_code="", error="",
        )
        from src.apps.node_manager.models import MaintenancePreviewItem, Node_BaseInfo
        from src.apps.node_manager.services.maintenance_preview import MaintenancePreviewService

        node = self.create_node(name="package-cache-preview-node")
        node.protocol_version = 19
        node.save(update_fields=["protocol_version"])
        Node_BaseInfo.objects.create(node=node, online=True)
        with self.captureOnCommitCallbacks(execute=True):
            preview = MaintenancePreviewService.request_package_cache_preview(node_uuid=str(node.uuid), actor=self.admin_user)
        op_rpc.preview_package_cache.assert_called_once()
        MaintenancePreviewService.handle_package_cache_preview_result(str(node.uuid), {
            "request_id": str(preview.request_id), "ok": True,
            "result": {
                "platform": "linux", "estimated_reclaimable_bytes": 12,
                "sources": [{
                    "source_id": "apt-get:download", "package_manager": "apt-get", "category": "download",
                    "size_bytes": 12, "truncated": False,
                }],
            },
        })
        preview.refresh_from_db()
        self.assertEqual(preview.kind, "package_cache")
        self.assertEqual(preview.status, "ready")
        self.assertEqual(len(preview.snapshot_sha256), 64)
        item = MaintenancePreviewItem.objects.get(preview=preview)
        self.assertEqual(item.resource_type, "package_cache")
        self.assertEqual(item.reclaimable_bytes, 12)

    @patch("src.apps.node_manager.services.maintenance_preview.default_system_operation_rpc")
    def test_package_cache_preview_rejects_offline_or_legacy_agent(self, op_rpc):
        """验证包缓存预览拒绝离线节点与低协议版本 Agent。"""
        op_rpc.preview_package_cache.return_value = SimpleNamespace(
            request_id=str(uuid.uuid4()), ok=False, result=None, error_code="", error="",
        )
        from src.apps.node_manager.models import Node_BaseInfo
        from src.apps.node_manager.services.maintenance_preview import MaintenancePreviewError, MaintenancePreviewService

        node = self.create_node(name="package-cache-preview-protocol-node")
        with self.assertRaisesRegex(MaintenancePreviewError, "离线"):
            MaintenancePreviewService.request_package_cache_preview(node_uuid=str(node.uuid), actor=self.admin_user)
        Node_BaseInfo.objects.create(node=node, online=True)
        with self.assertRaisesRegex(MaintenancePreviewError, "不支持"):
            MaintenancePreviewService.request_package_cache_preview(node_uuid=str(node.uuid), actor=self.admin_user)
        node.protocol_version = 19
        node.save(update_fields=["protocol_version"])
        with self.captureOnCommitCallbacks(execute=True):
            MaintenancePreviewService.request_package_cache_preview(node_uuid=str(node.uuid), actor=self.admin_user)
        op_rpc.preview_package_cache.assert_called_once()

    @patch("src.apps.node_manager.services.maintenance_preview.default_system_operation_rpc")
    def test_execution_dispatch_fails_closed_when_agent_capability_changes(self, op_rpc):
        """验证 Agent 能力变化时执行派发失败关闭，不向节点下发指令。"""
        import uuid
        from src.apps.node_manager.models import MaintenancePreviewItem, NodeMaintenancePreview, Node_BaseInfo
        from src.apps.node_manager.services.maintenance_preview import MaintenancePreviewService

        node = self.create_node(name="maintenance-preview-dispatch-protocol-node")
        node.protocol_version = 21
        node.save(update_fields=["protocol_version"])
        Node_BaseInfo.objects.create(node=node, online=True)
        preview = NodeMaintenancePreview.objects.create(
            node=node, requested_by=self.admin_user, request_id=uuid.uuid4(),
            execution_request_id=uuid.uuid4(), status=NodeMaintenancePreview.Status.EXECUTING,
            snapshot_sha256="a" * 64, selected_resource_ids=["sha256:approved"],
            expires_at=timezone.now() + timedelta(minutes=5),
        )
        MaintenancePreviewItem.objects.create(
            preview=preview, resource_type="image", resource_id="sha256:approved",
            selectable=True, protected=False,
        )

        MaintenancePreviewService.dispatch_approved_execution(str(preview.preview_id))

        preview.refresh_from_db()
        self.assertEqual(preview.status, NodeMaintenancePreview.Status.FAILED)
        self.assertIn("不支持", preview.error_message)
        op_rpc.preview_maintenance_execute.assert_not_called()

    @patch("src.apps.node_manager.services.maintenance_preview.default_system_operation_rpc")
    def test_maintenance_preview_creation_reuses_the_same_idempotency_key(self, op_rpc):
        """验证维护预览创建复用同一幂等键时不重复派发。"""
        op_rpc.preview_package_cache.return_value = SimpleNamespace(
            request_id=str(uuid.uuid4()), ok=False, result=None, error_code="", error="",
        )
        from src.apps.node_manager.models import Node_BaseInfo
        from src.apps.node_manager.services.maintenance_preview import MaintenancePreviewService

        node = self.create_node(name="maintenance-preview-idempotency-node")
        node.protocol_version = 19
        node.save(update_fields=["protocol_version"])
        Node_BaseInfo.objects.create(node=node, online=True)
        key = "maintenance-preview-request-20260716-001"
        with self.captureOnCommitCallbacks(execute=True):
            first = MaintenancePreviewService.request_package_cache_preview(
                node_uuid=str(node.uuid), actor=self.admin_user, idempotency_key=key,
            )
        with self.captureOnCommitCallbacks(execute=True):
            second = MaintenancePreviewService.request_package_cache_preview(
                node_uuid=str(node.uuid), actor=self.admin_user, idempotency_key=key,
            )

        self.assertEqual(first.preview_id, second.preview_id)
        op_rpc.preview_package_cache.assert_called_once()

    def test_maintenance_preview_execution_reuses_frozen_approval_request(self):
        """验证预览执行冻结复用同一幂等键与审批请求，不重复创建确认。"""
        import uuid
        from src.apps.node_manager.models import MaintenancePreviewItem, NodeMaintenancePreview, Node_BaseInfo
        from src.apps.node_manager.services.maintenance_preview import MaintenancePreviewService

        node = self.create_node(name="maintenance-preview-execution-idempotency-node")
        node.protocol_version = 22
        node.save(update_fields=["protocol_version"])
        Node_BaseInfo.objects.create(node=node, online=True)
        preview = NodeMaintenancePreview.objects.create(
            node=node, requested_by=self.admin_user, request_id=uuid.uuid4(), status="ready",
            snapshot_sha256="c" * 64, expires_at=timezone.now() + timedelta(minutes=5),
        )
        MaintenancePreviewItem.objects.create(
            preview=preview, resource_type="image", resource_id="sha256:unused", selectable=True, protected=False,
        )
        key = "maintenance-preview-execution-20260716-001"
        first = MaintenancePreviewService.freeze_execution_selection(
            preview_id=str(preview.preview_id), snapshot_sha256="c" * 64,
            resource_ids=("sha256:unused",), idempotency_key=key,
        )
        second = MaintenancePreviewService.freeze_execution_selection(
            preview_id=str(preview.preview_id), snapshot_sha256="c" * 64,
            resource_ids=("sha256:unused",), idempotency_key=key,
        )
        MaintenancePreviewService.request_execution_approval(str(first.preview_id), actor=self.admin_user)
        MaintenancePreviewService.request_execution_approval(str(second.preview_id), actor=self.admin_user)

        from src.apps.core.guard.models import GuardConfirmation

        self.assertEqual(first.execution_request_id, second.execution_request_id)
        self.assertEqual(
            GuardConfirmation.objects.filter(
                kind_id="node.maintenance.preview_apply",
            ).count(),
            1,
        )

    def test_package_cache_execution_rejects_partial_manager_selection(self):
        """验证包缓存执行拒绝只选部分包管理器类别的选择。"""
        import uuid
        from src.apps.node_manager.models import MaintenancePreviewItem, NodeMaintenancePreview, Node_BaseInfo
        from src.apps.node_manager.services.maintenance_preview import MaintenancePreviewService

        node = self.create_node(name="package-cache-partial-selection-node")
        node.protocol_version = 20
        node.save(update_fields=["protocol_version"])
        Node_BaseInfo.objects.create(node=node, online=True)
        preview = NodeMaintenancePreview.objects.create(node=node, requested_by=self.admin_user, request_id=uuid.uuid4(), kind="package_cache", status="ready", snapshot_sha256="e" * 64, expires_at=timezone.now() + timedelta(minutes=5))
        for category in ("download", "metadata"):
            MaintenancePreviewItem.objects.create(preview=preview, resource_type="package_cache", resource_id=f"apt-get:{category}", labels={"package_manager": "apt-get", "category": category}, selectable=True, protected=False)
        with self.assertRaises(ValueError):
            MaintenancePreviewService.freeze_execution_selection(preview_id=str(preview.preview_id), snapshot_sha256="e" * 64, resource_ids=("apt-get:download",))

    def test_package_cache_execution_result_must_match_the_frozen_snapshot(self):
        """验证包缓存执行结果必须与冻结快照一致，否则标记失败。"""
        import uuid
        from src.apps.node_manager.models import MaintenancePreviewItem, NodeMaintenancePreview
        from src.apps.node_manager.services.maintenance_preview import MaintenancePreviewService

        node = self.create_node(name="package-cache-result-node")
        execution_request_id = uuid.uuid4()
        preview = NodeMaintenancePreview.objects.create(
            node=node,
            requested_by=self.admin_user,
            request_id=uuid.uuid4(),
            execution_request_id=execution_request_id,
            kind="package_cache",
            status=NodeMaintenancePreview.Status.EXECUTING,
            snapshot={"estimated_reclaimable_bytes": 12},
            snapshot_sha256="f" * 64,
            selected_resource_ids=["apt-get:download"],
            expires_at=timezone.now() + timedelta(minutes=5),
        )
        MaintenancePreviewItem.objects.create(
            preview=preview,
            resource_type="package_cache",
            resource_id="apt-get:download",
            labels={"package_manager": "apt-get", "category": "download"},
            selectable=True,
            protected=False,
        )

        MaintenancePreviewService.handle_package_cache_execution_result(str(node.uuid), {
            "request_id": str(execution_request_id),
            "preview_id": str(preview.preview_id),
            "snapshot_sha256": "f" * 64,
            "ok": True,
            "result": {
                "actual_freed_bytes": 4,
                "before_reclaimable_bytes": 12,
                "after_reclaimable_bytes": 8,
                "package_manager": "apt-get",
            },
        })
        preview.refresh_from_db()
        self.assertEqual(preview.status, NodeMaintenancePreview.Status.EXECUTED)
        self.assertEqual(preview.execution_result["after_reclaimable_bytes"], 8)

        invalid = NodeMaintenancePreview.objects.create(
            node=node,
            requested_by=self.admin_user,
            request_id=uuid.uuid4(),
            execution_request_id=uuid.uuid4(),
            kind="package_cache",
            status=NodeMaintenancePreview.Status.EXECUTING,
            snapshot={"estimated_reclaimable_bytes": 12},
            snapshot_sha256="1" * 64,
            selected_resource_ids=["apt-get:download"],
            expires_at=timezone.now() + timedelta(minutes=5),
        )
        MaintenancePreviewItem.objects.create(
            preview=invalid,
            resource_type="package_cache",
            resource_id="apt-get:download",
            labels={"package_manager": "apt-get", "category": "download"},
            selectable=True,
            protected=False,
        )
        MaintenancePreviewService.handle_package_cache_execution_result(str(node.uuid), {
            "request_id": str(invalid.execution_request_id),
            "preview_id": str(invalid.preview_id),
            "snapshot_sha256": "1" * 64,
            "ok": True,
            "result": {
                "actual_freed_bytes": 4,
                "before_reclaimable_bytes": 13,
                "after_reclaimable_bytes": 9,
                "package_manager": "apt-get",
            },
        })
        invalid.refresh_from_db()
        self.assertEqual(invalid.status, NodeMaintenancePreview.Status.FAILED)

    def test_docker_preview_detail_enforces_node_scope(self):
        """验证 Docker 预览详情接口强制节点作用域，普通用户被拒绝。"""
        from src.apps.node_manager.models import NodeMaintenancePreview
        import uuid

        node = self.create_node(name="maintenance-preview-detail-node")
        preview = NodeMaintenancePreview.objects.create(
            node=node, requested_by=self.admin_user, request_id=uuid.uuid4(),
            expires_at=timezone.now() + timedelta(minutes=10), status=NodeMaintenancePreview.Status.READY,
        )
        self.auth_client()
        response = self.client.get(f"/api/nodes/{node.uuid}/maintenance-previews/docker/{preview.preview_id}")
        self.assertEqual(response.status_code, 200)
        self.auth_client(self.regular_token)
        denied = self.client.get(f"/api/nodes/{node.uuid}/maintenance-previews/docker/{preview.preview_id}")
        self.assertEqual(denied.status_code, 403)

    def test_docker_preview_endpoint_does_not_expose_package_cache_previews(self):
        """验证 Docker 预览端点不暴露包缓存类型的预览。"""
        import uuid
        from src.apps.node_manager.models import NodeMaintenancePreview

        node = self.create_node(name="package-preview-wrong-endpoint-node")
        preview = NodeMaintenancePreview.objects.create(
            node=node,
            requested_by=self.admin_user,
            request_id=uuid.uuid4(),
            kind="package_cache",
            expires_at=timezone.now() + timedelta(minutes=10),
            status=NodeMaintenancePreview.Status.READY,
        )
        self.auth_client()
        response = self.client.get(f"/api/nodes/{node.uuid}/maintenance-previews/docker/{preview.preview_id}")
        self.assertEqual(response.status_code, 404)

    def test_docker_preview_api_requires_and_reuses_idempotency_key(self):
        """验证 Docker 预览 API 要求幂等键并复用同一键的重复请求。"""
        from src.apps.node_manager.models import NodeMaintenancePreview, Node_BaseInfo

        node = self.create_node(name="maintenance-preview-api-idempotency-node")
        Node_BaseInfo.objects.create(node=node, online=True)
        self.auth_client()
        url = f"/api/nodes/{node.uuid}/maintenance-previews/docker"
        missing = self.client.post(url, data=json.dumps({}), content_type="application/json")
        self.assertEqual(missing.status_code, 400)
        payload = {"idempotency_key": "maintenance-preview-api-20260716-001"}
        first = self.client.post(url, data=json.dumps(payload), content_type="application/json")
        second = self.client.post(url, data=json.dumps(payload), content_type="application/json")
        self.assertEqual(first.status_code, 202)
        self.assertEqual(second.status_code, 202)
        self.assertEqual(first.json()["data"]["preview_id"], second.json()["data"]["preview_id"])
        self.assertEqual(NodeMaintenancePreview.objects.filter(node=node, kind="docker_space").count(), 1)

    def test_maintenance_preview_can_only_cancel_before_execution_dispatch(self):
        """验证维护预览只能在执行派发前取消。"""
        import uuid
        from src.apps.node_manager.models import NodeMaintenancePreview
        from src.apps.node_manager.services.maintenance_preview import MaintenancePreviewService

        node = self.create_node(name="cancel-maintenance-preview-node")
        preview = NodeMaintenancePreview.objects.create(
            node=node,
            requested_by=self.admin_user,
            request_id=uuid.uuid4(),
            status=NodeMaintenancePreview.Status.WAITING_APPROVAL,
            expires_at=timezone.now() + timedelta(minutes=10),
        )
        cancelled = MaintenancePreviewService.cancel(preview_id=str(preview.preview_id), actor=self.admin_user)
        self.assertEqual(cancelled.status, NodeMaintenancePreview.Status.CANCELLED)
        cancelled.status = NodeMaintenancePreview.Status.EXECUTING
        cancelled.save(update_fields=["status"])
        with self.assertRaises(ValueError):
            MaintenancePreviewService.cancel(preview_id=str(cancelled.preview_id), actor=self.admin_user)

    def test_protection_rule_matches_resource_labels_without_name_heuristics(self):
        """验证保护规则按资源标签匹配，不使用名称启发式。"""
        from src.apps.node_manager.models import MaintenanceProtectionRule
        from src.apps.node_manager.services.maintenance_protection import is_protected

        node = self.create_node(name="maintenance-protection-node")
        MaintenanceProtectionRule.objects.create(
            scope="node", node=node, resource_type="container",
            selector={"labels": {"tenon.managed": "true"}}, enabled=True,
        )

        result = is_protected(str(node.uuid), "container", "any-name", {"tenon.managed": "true"})
        self.assertTrue(result.protected)
        self.assertEqual(result.reason, "policy")

    @patch("src.apps.plugin.core.registry.PluginRegistry")
    def test_docker_preview_applies_declared_plugin_protection_resources_hook(self, registry_type):
        """验证 Docker 预览应用插件声明的保护资源 Hook 并标记保护原因。"""
        from src.apps.node_manager.services.maintenance_preview import normalize_docker_df

        node = self.create_node(name="maintenance-plugin-protection-node")
        registry = registry_type.return_value
        registry.get_all_plugin_hooks.return_value = {
            "maintenance-adapter": {"node.maintenance.protection.resources": {}},
        }
        registry.trigger_plugin_hook.return_value = {
            "ok": True,
            "protected_resources": [{"resource_type": "image", "resource_id": "sha256:active-workload", "reason": "active_workload_image"}],
        }

        snapshot = normalize_docker_df(
            {"Images": [{"ID": "sha256:active-workload", "Size": 8, "Reclaimable": 8, "Labels": {"owner": "workload"}}]},
            node_uuid=str(node.uuid),
        )

        item = snapshot["items"][0]
        self.assertTrue(item["protected"])
        self.assertEqual(item["protection_reason"], "plugin:maintenance-adapter:active_workload_image")
        registry.trigger_plugin_hook.assert_called_once_with(
            "system", "maintenance-adapter", "node.maintenance.protection.resources", {
                "node_uuid": str(node.uuid),
                "resources": [{"resource_type": "image", "resource_id": "sha256:active-workload", "labels": {"owner": "workload"}}],
            },
        )
    def test_enter_is_idempotent_and_blocks_scheduling_before_approval(self):
        """验证进入维护模式幂等，审批前阻止调度且幂等键冲突被拒绝。"""
        from src.apps.core.guard.models import GuardConfirmation
        from src.apps.node_manager.models import Node_BaseInfo, NodeMaintenanceWindow
        from src.apps.node_manager.services.maintenance_mode import (
            MaintenanceModeError,
            MaintenanceModeRequest,
            NodeMaintenanceModeService,
        )

        node = self.create_node(name="maintenance-window-node")
        Node_BaseInfo.objects.create(node=node, online=True)
        command = MaintenanceModeRequest(
            node_uuid=str(node.uuid),
            reason="应用安全更新",
            idempotency_key="maintenance-window-20260715-001",
            expires_at=timezone.now() + timedelta(hours=2),
            task_strategy="drain",
        )

        first = NodeMaintenanceModeService.enter(command, actor=self.admin_user)
        replay = NodeMaintenanceModeService.enter(command, actor=self.admin_user)

        self.assertEqual(first.pk, replay.pk)
        self.assertEqual(first.status, NodeMaintenanceWindow.Status.WAITING_APPROVAL)
        self.assertFalse(NodeMaintenanceModeService.is_node_schedulable(str(node.uuid)))
        self.assertEqual(NodeMaintenanceWindow.objects.filter(node=node).count(), 1)
        self.assertTrue(
            GuardConfirmation.objects.filter(id=first.approval_request_id).exists()
        )

        conflicting = MaintenanceModeRequest(
            node_uuid=str(node.uuid),
            reason="另一项维护",
            idempotency_key=command.idempotency_key,
            expires_at=command.expires_at,
            task_strategy=command.task_strategy,
        )
        with self.assertRaises(MaintenanceModeError) as raised:
            NodeMaintenanceModeService.enter(conflicting, actor=self.admin_user)
        self.assertEqual(raised.exception.code, "IDEMPOTENCY_KEY_CONFLICT")

    def test_maintenance_mode_replay_compares_requested_duration_not_absolute_expiry(self):
        """验证维护模式重放比较请求时长而非绝对过期时间。"""
        from src.apps.core.guard.models import GuardConfirmation
        from src.apps.node_manager.models import Node_BaseInfo
        from src.apps.node_manager.services.maintenance_mode import MaintenanceModeRequest, NodeMaintenanceModeService

        node = self.create_node(name="maintenance-window-duration-idempotency-node")
        Node_BaseInfo.objects.create(node=node, online=True)
        key = "maintenance-window-duration-20260716-001"
        first = NodeMaintenanceModeService.enter(MaintenanceModeRequest(
            node_uuid=str(node.uuid), reason="内核更新", idempotency_key=key,
            expires_at=timezone.now() + timedelta(minutes=60), task_strategy="drain",
        ), actor=self.admin_user)
        replay = NodeMaintenanceModeService.enter(MaintenanceModeRequest(
            node_uuid=str(node.uuid), reason="内核更新", idempotency_key=key,
            expires_at=timezone.now() + timedelta(minutes=60), task_strategy="drain",
        ), actor=self.admin_user)

        self.assertEqual(first.window_id, replay.window_id)
        self.assertEqual(
            GuardConfirmation.objects.filter(id=first.approval_request_id).count(),
            1,
        )

    def test_approved_window_becomes_active_and_can_exit(self):
        """验证审批通过的维护窗口激活后可正常退出并恢复调度。"""
        from src.apps.node_manager.models import Node_BaseInfo, NodeMaintenanceWindow
        from src.apps.node_manager.services.maintenance_mode import (
            MaintenanceModeRequest,
            NodeMaintenanceModeService,
        )

        node = self.create_node(name="maintenance-window-approval-node")
        Node_BaseInfo.objects.create(node=node, online=True)
        window = NodeMaintenanceModeService.enter(MaintenanceModeRequest(
            node_uuid=str(node.uuid), reason="维护", idempotency_key="maintenance-window-20260715-002",
            expires_at=timezone.now() + timedelta(hours=2), task_strategy="drain",
        ), actor=self.admin_user)
        approval_id = str(window.approval_request_id)

        with self.captureOnCommitCallbacks(execute=True):
            active = NodeMaintenanceModeService.resume_approved(str(window.window_id), approval_id)
        active.refresh_from_db()
        self.assertEqual(active.status, NodeMaintenanceWindow.Status.DRAINING)
        self.assertEqual(active.drain_status, "no_adapter")
        with self.captureOnCommitCallbacks(execute=True):
            completed = NodeMaintenanceModeService.exit(str(window.window_id))

        completed.refresh_from_db()
        self.assertEqual(completed.status, NodeMaintenanceWindow.Status.COMPLETED)
        self.assertTrue(NodeMaintenanceModeService.is_node_schedulable(str(node.uuid)))

    def test_enter_auto_approves_with_standing_grant(self):
        """验证存在常设预授权时进入维护模式自动审批通过。"""
        from src.apps.core.guard.contracts import Risk, ScopeRef
        from src.apps.core.guard.services.grants import issue_grant
        from src.apps.node_manager.models import Node_BaseInfo, NodeMaintenanceWindow
        from src.apps.node_manager.services.maintenance_mode import (
            MaintenanceModeRequest,
            NodeMaintenanceModeService,
        )

        node = self.create_node(name="maintenance-window-solo-node")
        Node_BaseInfo.objects.create(node=node, online=True)
        issue_grant(
            kind_id="node.maintenance.enter",
            scope=ScopeRef(kind="node", id=str(node.uuid)),
            grantee_user_id=self.admin_user.id,
            lifetime="once",
            max_risk=Risk.HIGH,
            issued_by=self.admin_user.id,
        )
        with self.captureOnCommitCallbacks(execute=True):
            window = NodeMaintenanceModeService.enter(
                MaintenanceModeRequest(
                    node_uuid=str(node.uuid),
                    reason="预授权覆盖的维护操作",
                    idempotency_key="maintenance-window-solo-20261115-001",
                    expires_at=timezone.now() + timedelta(hours=1),
                    task_strategy="drain",
                ),
                actor=self.admin_user,
            )
        window.refresh_from_db()
        self.assertNotEqual(window.status, NodeMaintenanceWindow.Status.WAITING_APPROVAL)
        self.assertIsNone(window.approval_request_id)

    def test_entered_hook_partial_failure_remains_blocked_until_exit_compensates(self):
        """验证 entered Hook 部分失败时窗口保持阻塞，直到退出流程补偿完成。"""
        from src.apps.node_manager.models import NodeMaintenanceWindow
        from src.apps.node_manager.services.maintenance_hooks import MaintenanceHookOutcome
        from src.apps.node_manager.services.maintenance_mode import NodeMaintenanceModeService

        node = self.create_node(name="maintenance-entered-partial-failure-node")
        window = NodeMaintenanceWindow.objects.create(
            node=node, requested_by=self.admin_user, reason="升级前排空", task_strategy="drain",
            idempotency_key="maintenance-entered-partial-20260717-001",
            status=NodeMaintenanceWindow.Status.ACTIVE, drain_status="drained",
            expires_at=timezone.now() + timedelta(hours=1),
        )
        entered = (
            MaintenanceHookOutcome("scheduler", "node.maintenance.entered", True, {"drained": True}),
            MaintenanceHookOutcome("secondary", "node.maintenance.entered", False, {"error": "unavailable"}),
        )
        with patch("src.apps.node_manager.services.maintenance_mode.MaintenanceHookService.execute", side_effect=(entered, (), ())) as execute, self.captureOnCommitCallbacks(execute=True):
            NodeMaintenanceModeService._entered(str(window.window_id))
            window.refresh_from_db()
            self.assertEqual(window.status, NodeMaintenanceWindow.Status.FAILED)
            self.assertEqual(window.error_code, "ENTERED_HOOK_FAILED")
            self.assertFalse(NodeMaintenanceModeService.is_node_schedulable(str(node.uuid)))
            NodeMaintenanceModeService.exit(str(window.window_id))

        window.refresh_from_db()
        self.assertEqual(window.status, NodeMaintenanceWindow.Status.COMPLETED)
        self.assertTrue(NodeMaintenanceModeService.is_node_schedulable(str(node.uuid)))
        self.assertEqual(
            [call.kwargs["hook_name"] for call in execute.call_args_list],
            ["node.maintenance.entered", "node.maintenance.exiting", "node.maintenance.exited"],
        )

    def test_drain_hook_failures_remain_blocked_across_restart_until_exit_compensates(self):
        """验证排空 Hook 失败后窗口跨重启保持阻塞，直到退出流程补偿。"""
        from src.apps.node_manager.models import NodeMaintenanceWindow
        from src.apps.node_manager.services.maintenance_mode import NodeMaintenanceModeService

        for failure_code in ("DRAIN_REQUEST_FAILED", "DRAIN_STATUS_FAILED", "EXIT_HOOK_FAILED"):
            with self.subTest(failure_code=failure_code):
                node = self.create_node(name=f"maintenance-{failure_code.lower()}-node")
                window = NodeMaintenanceWindow.objects.create(
                    node=node, requested_by=self.admin_user, reason="排空适配器异常", task_strategy="drain",
                    idempotency_key=f"maintenance-{failure_code.lower()}-20260717", status=NodeMaintenanceWindow.Status.FAILED,
                    error_code=failure_code, expires_at=timezone.now() + timedelta(hours=1),
                )
                self.assertFalse(NodeMaintenanceModeService.is_node_schedulable(str(node.uuid)))
                window.refresh_from_db()  # 模拟 Panel/Worker 重启后的持久状态恢复。
                self.assertFalse(NodeMaintenanceModeService.is_node_schedulable(str(node.uuid)))
                with patch("src.apps.node_manager.services.maintenance_mode.MaintenanceHookService.execute", return_value=()), self.captureOnCommitCallbacks(execute=True):
                    NodeMaintenanceModeService.exit(str(window.window_id))
                window.refresh_from_db()
                self.assertEqual(window.status, NodeMaintenanceWindow.Status.COMPLETED)
                self.assertTrue(NodeMaintenanceModeService.is_node_schedulable(str(node.uuid)))

    @patch("src.apps.plugin.core.registry.PluginRegistry")
    def test_maintenance_hook_runs_are_bound_to_declared_plugin_hook(self, registry_type):
        """验证维护 Hook 运行绑定到插件声明的 Hook 并记录成功状态。"""
        from src.apps.node_manager.models import MaintenanceHookRun, NodeMaintenanceWindow
        from src.apps.node_manager.services.maintenance_hooks import MaintenanceHookService

        node = self.create_node(name="maintenance-hook-node")
        window = NodeMaintenanceWindow.objects.create(
            node=node, requested_by=self.admin_user, reason="硬件维护", task_strategy="drain",
            idempotency_key="maintenance-hook-20260715-001", status=NodeMaintenanceWindow.Status.PRECHECKING,
            expires_at=timezone.now() + timedelta(hours=1),
        )
        registry = registry_type.return_value
        registry.get_all_plugin_hooks.return_value = {"maintenance-adapter": {"node.maintenance.precheck": {}}}
        registry.trigger_plugin_hook.return_value = {"ok": True, "checked": True}

        outcomes = MaintenanceHookService.execute(window_id=str(window.window_id), hook_name="node.maintenance.precheck")

        self.assertEqual(outcomes[0].plugin_id, "maintenance-adapter")
        self.assertTrue(outcomes[0].ok)
        registry.trigger_plugin_hook.assert_called_once_with(
            "system", "maintenance-adapter", "node.maintenance.precheck", {
                "window_id": str(window.window_id), "node_uuid": str(node.uuid), "reason": "硬件维护",
                "task_strategy": "drain", "phase": "precheck",
            },
        )
        self.assertEqual(MaintenanceHookRun.objects.get(window=window).status, MaintenanceHookRun.Status.SUCCEEDED)

    def test_cluster_dispatcher_skips_node_in_maintenance_mode(self):
        """验证集群命令派发器跳过处于维护模式的节点。"""
        from src.apps.group.commandExecution.services.dispatcher import CommandDispatcher

        dispatcher = CommandDispatcher.__new__(CommandDispatcher)
        dispatcher._strategy = {"timeout_per_node": 30.0, "max_retries": 0}
        dispatcher._task_uuid = "task-1"
        dispatcher._task = SimpleNamespace(shell="echo test", base_path="")
        node = self.create_node(name="maintenance-dispatcher-node")

        with patch(
            "src.apps.node_manager.services.maintenance_mode.NodeMaintenanceModeService.is_node_schedulable",
            return_value=False,
        ):
            result = asyncio.run(dispatcher._execute_single_inner(node))

        self.assertFalse(result.success)
        self.assertIn("维护模式", result.error)

    def test_expired_maintenance_remains_unschedulable_without_running_exit_hooks(self):
        """验证到期的维护窗口保持不可调度，且不运行退出 Hook 只留档。"""
        from src.apps.node_manager.models import NodeMaintenanceWindow
        from src.apps.node_manager.services.maintenance_mode import NodeMaintenanceModeService

        node = self.create_node(name="maintenance-expired-node")
        window = NodeMaintenanceWindow.objects.create(
            node=node, requested_by=self.admin_user, reason="超时维护", task_strategy="block_only",
            idempotency_key="maintenance-expired-20260715-001", status=NodeMaintenanceWindow.Status.ACTIVE,
            expires_at=timezone.now() - timedelta(minutes=1),
        )

        with patch("src.apps.node_manager.services.maintenance_mode.MaintenanceHookService.execute", return_value=()) as execute, self.captureOnCommitCallbacks(execute=True):
            self.assertEqual(NodeMaintenanceModeService.expire_due(), 1)

        window.refresh_from_db()
        self.assertEqual(window.status, NodeMaintenanceWindow.Status.EXPIRED)
        self.assertFalse(NodeMaintenanceModeService.is_node_schedulable(str(node.uuid)))
        self.assertEqual(
            [call.kwargs["hook_name"] for call in execute.call_args_list],
            ["node.maintenance.drain.status", "node.maintenance.health.check"],
        )
        self.assertIn("关联任务、排空和健康检查结果已留档", window.error_message)

    def test_maintenance_drain_status_advances_only_when_all_adapters_report_drained(self):
        """验证排空状态仅在全部适配器报告排空完成后才推进窗口。"""
        from src.apps.node_manager.models import NodeMaintenanceWindow
        from src.apps.node_manager.services.maintenance_hooks import MaintenanceHookOutcome
        from src.apps.node_manager.services.maintenance_mode import NodeMaintenanceModeService

        node = self.create_node(name="maintenance-drain-status-node")
        window = NodeMaintenanceWindow.objects.create(
            node=node, requested_by=self.admin_user, reason="滚动维护", task_strategy="drain",
            idempotency_key="maintenance-drain-status-20260716-001", status=NodeMaintenanceWindow.Status.DRAINING,
            drain_status="draining", expires_at=timezone.now() + timedelta(hours=1),
        )
        pending = (MaintenanceHookOutcome("scheduler-adapter", "node.maintenance.drain.status", True, {"drained": False}),)
        complete = (MaintenanceHookOutcome("scheduler-adapter", "node.maintenance.drain.status", True, {"drained": True}),)
        with patch("src.apps.node_manager.services.maintenance_mode.MaintenanceHookService.execute", side_effect=(pending, complete)) as execute, patch.object(
            NodeMaintenanceModeService, "_entered"
        ) as entered, self.captureOnCommitCallbacks(execute=True):
            self.assertEqual(NodeMaintenanceModeService.advance_draining(), 0)
            self.assertEqual(NodeMaintenanceModeService.advance_draining(), 1)
        window.refresh_from_db()
        self.assertEqual(window.status, NodeMaintenanceWindow.Status.ACTIVE)
        self.assertEqual(window.drain_status, "drained")
        self.assertIsNotNone(window.started_at)
        self.assertEqual(execute.call_count, 2)
        entered.assert_called_once_with(str(window.window_id))

    @patch("src.apps.node_manager.services.maintenance_mode.NodeMaintenanceModeService.advance_draining", return_value=2)
    def test_maintenance_drain_task_delegates_to_state_machine(self, advance_draining):
        """验证排空推进周期任务委托给维护状态机。"""
        from src.apps.node_manager.tasks import tasks

        self.assertEqual(tasks().advance_maintenance_drains(), 2)
        advance_draining.assert_called_once_with()

    @patch("src.apps.node_manager.services.maintenance_mode.NodeMaintenanceModeService.expire_due", return_value=3)
    def test_maintenance_expiry_task_delegates_to_state_machine(self, expire_due):
        """验证维护过期周期任务委托给维护状态机。"""
        from src.apps.node_manager.tasks import tasks

        self.assertEqual(tasks().expire_maintenance_windows(), 3)
        expire_due.assert_called_once_with()

    @patch("src.apps.node_manager.services.network_diagnostics.NodeNetworkDiagnosticService.expire_stalled", return_value=4)
    def test_network_diagnostic_timeout_task_delegates_to_persistent_service(self, expire_stalled):
        """验证网络诊断超时周期任务委托给持久化服务。"""
        from src.apps.node_manager.tasks import tasks

        self.assertEqual(tasks().expire_stalled_network_diagnostics(), 4)
        expire_stalled.assert_called_once_with()

    def test_expired_maintenance_can_be_extended_without_implicitly_exiting(self):
        """验证到期的维护窗口可延长恢复激活，不隐式退出。"""
        from src.apps.node_manager.models import NodeMaintenanceWindow
        from src.apps.node_manager.services.maintenance_mode import NodeMaintenanceModeService

        node = self.create_node(name="maintenance-extend-node")
        window = NodeMaintenanceWindow.objects.create(
            node=node, requested_by=self.admin_user, reason="超时维护", task_strategy="block_only",
            idempotency_key="maintenance-extend-20260715-001", status=NodeMaintenanceWindow.Status.EXPIRED,
            expires_at=timezone.now() - timedelta(minutes=1), error_code="MAINTENANCE_EXPIRED",
        )

        extended = NodeMaintenanceModeService.extend(str(window.window_id), timezone.now() + timedelta(hours=1))

        self.assertEqual(extended.status, NodeMaintenanceWindow.Status.ACTIVE)
        self.assertEqual(extended.error_code, "")
        self.assertFalse(NodeMaintenanceModeService.is_node_schedulable(str(node.uuid)))

    def test_current_maintenance_api_exposes_expired_window_for_manual_recovery(self):
        """验证当前维护接口暴露到期窗口供人工恢复处理。"""
        from src.apps.node_manager.models import NodeMaintenanceWindow

        node = self.create_node(name="expired-maintenance-api-node")
        window = NodeMaintenanceWindow.objects.create(
            node=node,
            requested_by=self.admin_user,
            reason="等待人工处理的到期维护",
            task_strategy="pause",
            idempotency_key="expired-maintenance-api-20260716-001",
            status=NodeMaintenanceWindow.Status.EXPIRED,
            expires_at=timezone.now() - timedelta(minutes=1),
            error_code="MAINTENANCE_EXPIRED",
        )
        self.auth_client()

        current = self.client.get(f"/api/nodes/{node.uuid}/maintenance-mode")

        self.assertEqual(current.status_code, 200)
        self.assertEqual(current.json()["data"]["window_id"], str(window.window_id))
        self.assertEqual(current.json()["data"]["status"], NodeMaintenanceWindow.Status.EXPIRED)

    def test_enter_maintenance_mode_api_creates_approval_bound_window(self):
        """验证进入维护模式 API 创建绑定审批的维护窗口。"""
        from src.apps.node_manager.models import Node_BaseInfo, NodeMaintenanceWindow

        self.auth_client()
        node = self.create_node(name="maintenance-window-api-node")
        Node_BaseInfo.objects.create(node=node, online=True)

        response = self.client.post(
            f"/api/nodes/{node.uuid}/maintenance-mode",
            data=json.dumps({
                "reason": "安全补丁", "duration_minutes": 60, "task_strategy": "drain",
                "idempotency_key": "maintenance-window-api-20260715-001",
            }),
            content_type="application/json",
        )

        self.assertEqual(response.status_code, 202)
        self.assertEqual(response.json()["data"]["status"], NodeMaintenanceWindow.Status.WAITING_APPROVAL)
        self.assertEqual(NodeMaintenanceWindow.objects.get(node=node).task_strategy, "drain")
