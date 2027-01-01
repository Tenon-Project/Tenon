"""集群维护运行接口的权限与 IDOR 边界测试。"""

import json
from datetime import timedelta

import pytest
from django.utils import timezone

from src.apps.node_manager.models import ClusterMaintenanceRun, Node_BaseInfo
from src.tests.base import BaseTestCase
from src.tests.security.fixtures import grant_user_codes


@pytest.mark.security
class ClusterMaintenanceSecurityTests(BaseTestCase):
    """集群维护创建的节点范围校验与运行资源越权防护。"""

    def _grant(self, *permissions: str) -> None:
        """为普通用户授予指定权限码。"""
        grant_user_codes(self.regular_user, *permissions)

    @staticmethod
    def _request(node_uuid: str) -> dict[str, object]:
        """构造系统维护类型的集群维护请求体。"""
        return {
            "node_uuids": [node_uuid],
            "action_type": "system_maintenance",
            "action_snapshot": {"operation": "install_system_updates", "packages": [], "query": "", "package_kind": "formula"},
            "batch_size": 1,
            "canary": True,
            "max_unavailable": 1,
            "deadline_minutes": 30,
            "idempotency_key": "cluster-maintenance-scope-20260716-001",
        }

    def test_cluster_execute_permission_does_not_override_target_node_scope(self):
        """集群维护执行权限不能替代目标节点权限校验。"""
        node = self.create_node(name="cluster-maintenance-idOR-target")
        Node_BaseInfo.objects.create(node=node, online=True)
        self._grant("executeNodeSystemMaintenance")
        self.auth_client(self.regular_token)

        response = self.client.post(
            "/api/cluster-maintenance-runs/",
            data=json.dumps(self._request(str(node.uuid))),
            content_type="application/json",
        )

        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json()["code"], "PERMISSION_DENIED")
        self.assertFalse(ClusterMaintenanceRun.objects.exists())

    def test_cluster_run_stream_path_is_registered_for_ticket_binding_only(self):
        """事件流路径仅对合法 UUID 形态登记 WS 票据绑定。"""
        from src.apps.auth.api.auth.user_auth_drf import is_allowed_ws_ticket_path
        from src.apps.cluster_maintenance.event_stream import stream_path

        self.assertTrue(is_allowed_ws_ticket_path(stream_path("11111111-1111-4111-8111-111111111111")))
        self.assertFalse(is_allowed_ws_ticket_path("/api/cluster-maintenance-runs/not-a-uuid/stream/sse"))

    def test_cluster_run_detail_and_cancel_reject_cross_node_idor(self):
        """详情、时间线、取消与事件流均拒绝跨节点 IDOR 访问。"""
        node = self.create_node(name="cluster-maintenance-idOR-run")
        run = ClusterMaintenanceRun.objects.create(
            requested_by=self.admin_user,
            idempotency_key="cluster-maintenance-idOR-run-20260716-001",
            action_type="system_maintenance",
            action_snapshot={"operation": "clean_package_cache", "packages": [], "query": "", "package_kind": "formula"},
            target_snapshot=[{"node_uuid": str(node.uuid), "name": node.name, "group_ids": []}],
            batch_policy={"batch_size": 1, "canary": True, "max_unavailable": 1},
            deadline_at=timezone.now() + timedelta(hours=1),
        )
        self._grant("viewClusterMaintenance", "executeClusterMaintenance")
        self.auth_client(self.regular_token)

        detail = self.client.get(f"/api/cluster-maintenance-runs/{run.run_id}/")
        timeline = self.client.get(f"/api/cluster-maintenance-runs/{run.run_id}/timeline/")
        cancel = self.client.post(f"/api/cluster-maintenance-runs/{run.run_id}/cancel/", data="{}", content_type="application/json")
        from src.apps.cluster_maintenance.event_stream import CLUSTER_MAINTENANCE_RUN_STREAM_PURPOSE, stream_path
        from src.util.ticketUtils import issue_ws_ticket
        ticket = issue_ws_ticket(
            {"user_id": self.regular_user.id, "username": self.regular_user.userName, "is_node": False},
            purpose=CLUSTER_MAINTENANCE_RUN_STREAM_PURPOSE,
            path=stream_path(str(run.run_id)),
            session_id=str(run.run_id),
        )
        stream = self.client.get(f"{stream_path(str(run.run_id))}?ws_ticket={ticket}")

        self.assertEqual(detail.status_code, 403)
        self.assertEqual(timeline.status_code, 403)
        self.assertEqual(cancel.status_code, 403)
        self.assertEqual(stream.status_code, 403)
        run.refresh_from_db()
        self.assertEqual(run.status, ClusterMaintenanceRun.Status.DRAFT)


    def test_agent_maintenance_access_and_approval(self):
        from src.apps.agent.tools.base import ToolContext, RiskLevel
        from src.apps.agent.tools.maintenance import TOOLS
        from src.apps.mcp.services.catalog import list_tools

        tools = {tool.name: tool for tool in TOOLS}
        node = self.create_node(name="maintenance-agent")
        Node_BaseInfo.objects.create(node=node, online=True)
        self._grant("useAgent", "viewClusterMaintenance", "executeClusterMaintenance", "releaseClusterMaintenance")
        member = ToolContext(user=self.regular_user, user_id=self.regular_user.pk)
        admin = ToolContext(user=self.admin_user, user_id=self.admin_user.pk, is_superuser=True)
        request = self._request(str(node.uuid))
        submit = tools["maintenance_submit"]
        self.assertEqual(submit.risk_level, RiskLevel.SYSTEM)
        self.assertTrue(submit.requires_two_factor and submit.requires_approval)
        with self.assertRaises(PermissionError):
            submit.handler(request, member)
        self.assertFalse(ClusterMaintenanceRun.objects.exists())
        first = submit.handler(request, admin)
        self.assertEqual(submit.handler(request, admin)["run_id"], first["run_id"])
        self.assertEqual(ClusterMaintenanceRun.objects.count(), 1)
        run = {"run_id": first["run_id"]}
        self.assertEqual(tools["maintenance_list"].handler({}, member)["items"], [])
        self.assertEqual(tools["maintenance_detail"].handler(run, admin)["batches"], first["batches"])
        self.assertEqual(tools["maintenance_timeline"].handler(run, admin)["items"], [])
        for name in ("maintenance_detail", "maintenance_timeline", "maintenance_cancel", "maintenance_release"):
            args = dict(run)
            if name == "maintenance_release":
                args.update(batch_id=first["batches"][0]["batch_id"], reason="检查")
            with self.assertRaises(PermissionError):
                tools[name].handler(args, member)
        self.assertTrue(tools["maintenance_cancel"].requires_approval)
        self.assertTrue(tools["maintenance_release"].requires_two_factor)
        rows = list_tools(subject_user_id=admin.user_id, token_level=0, risk_max_level=3)
        self.assertEqual(set(tools).intersection(row.name for row in rows),
                         {"maintenance_detail", "maintenance_list", "maintenance_timeline"})
        self.assertEqual(tools["maintenance_cancel"].handler(run, admin)["status"], "cancelled")
