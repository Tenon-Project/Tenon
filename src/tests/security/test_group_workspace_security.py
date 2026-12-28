"""集群工作区（组/联邦）访问控制与严格输入校验测试。"""

from __future__ import annotations

from src.util.jwtUtils import generate_access_token
from src.tests.base import BaseTestCase
from src.tests.security.fixtures import expand_legacy_nodes, sync_group_access_grants

from src.apps.group.manager.models import (
    ClusterFederation,
    FederationMember,
    GroupAccessPolicy,
)


class GroupWorkspaceSecurityTests(BaseTestCase):
    """组与联邦资源的可见性、写入校验与执行边界。"""

    def _authenticate(self, user) -> None:
        """以指定用户身份认证测试客户端。"""
        self.auth_client(generate_access_token(user.id, user.userName))

    def test_cluster_reader_cannot_list_or_open_an_unscoped_group(self):
        """仅持组读取权限的用户看不到未授权组。"""
        visible = self.create_group("workspace-visible", leader=self.admin_user)
        hidden = self.create_group("workspace-hidden", leader=self.admin_user)
        role = self.create_role(
            "workspace-cluster-reader",
            permissions=[*expand_legacy_nodes(('cluster.group.read',))],
        )
        reader = self.create_user("workspace-cluster-reader", role=role)
        GroupAccessPolicy.objects.create(group=visible, user=reader)
        sync_group_access_grants()
        self._authenticate(reader)

        list_response = self.client.get("/api/groups/?page=1&pageSize=20")
        hidden_response = self.client.get(f"/api/groups/{hidden.id}")

        self.assertEqual(list_response.status_code, 200)
        self.assertEqual(
            [row["group_id"] for row in list_response.json()["data"]["list"]],
            [visible.id],
        )
        self.assertEqual(hidden_response.status_code, 403)
        self.assertEqual(hidden_response.json()["code"], "GROUP_ACCESS_DENIED")

    def test_federation_write_rejects_unknown_fields_and_cross_group_members(self):
        """联邦创建拒绝未知字段、跨组成员与空成员列表。"""
        visible = self.create_group("federation-visible", leader=self.admin_user)
        hidden = self.create_group("federation-hidden", leader=self.admin_user)
        role = self.create_role(
            "workspace-federation-writer",
            permissions=[*expand_legacy_nodes(('cluster.group.read', 'federation.read', 'federation.write'))],
        )
        writer = self.create_user("workspace-federation-writer", role=role)
        GroupAccessPolicy.objects.create(group=visible, user=writer)
        sync_group_access_grants()
        self._authenticate(writer)

        unknown_response = self.client.post("/api/groups/federations", {
            "name": "unknown-field-federation",
            "members": [{"group_id": visible.id, "role": "production", "order": 0}],
            "unexpected": "ignored-by-legacy-code",
        }, format="json")
        hidden_response = self.client.post("/api/groups/federations", {
            "name": "cross-group-federation",
            "members": [{"group_id": hidden.id, "role": "production", "order": 0}],
        }, format="json")
        empty_response = self.client.post("/api/groups/federations", {
            "name": "empty-federation",
            "members": [],
        }, format="json")

        self.assertEqual(unknown_response.status_code, 400)
        self.assertEqual(hidden_response.status_code, 403)
        self.assertEqual(empty_response.status_code, 400)
        self.assertFalse(
            ClusterFederation.objects.filter(
                name__in=["unknown-field-federation", "cross-group-federation", "empty-federation"]
            ).exists()
        )

    def test_federation_read_hides_a_federation_with_an_unscoped_member(self):
        """含未授权成员的联邦对读取者整体隐藏。"""
        visible = self.create_group("federation-read-visible", leader=self.admin_user)
        hidden = self.create_group("federation-read-hidden", leader=self.admin_user)
        visible_federation = ClusterFederation.objects.create(
            name="read-visible-federation",
            creator=self.admin_user,
        )
        hidden_federation = ClusterFederation.objects.create(
            name="read-hidden-federation",
            creator=self.admin_user,
        )
        FederationMember.objects.create(federation=visible_federation, group=visible, order=0)
        FederationMember.objects.create(federation=hidden_federation, group=hidden, order=0)
        role = self.create_role(
            "workspace-federation-reader",
            permissions=[*expand_legacy_nodes(('cluster.group.read', 'federation.read'))],
        )
        reader = self.create_user("workspace-federation-reader", role=role)
        GroupAccessPolicy.objects.create(group=visible, user=reader)
        sync_group_access_grants()
        self._authenticate(reader)

        response = self.client.get("/api/groups/federations")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            [item["name"] for item in response.json()["data"]["federations"]],
            ["read-visible-federation"],
        )

    def test_rule_preview_requires_edit_scope_and_rejects_unknown_fields(self):
        """规则预览要求编辑权限并拒绝未知字段。"""
        group = self.create_group("rule-preview-scope", leader=self.admin_user)
        role = self.create_role(
            "workspace-rule-reader",
            permissions=[*expand_legacy_nodes(('cluster.group.read',))],
        )
        reader = self.create_user("workspace-rule-reader", role=role)
        GroupAccessPolicy.objects.create(group=group, user=reader)
        sync_group_access_grants()
        self._authenticate(reader)

        denied_response = self.client.post(
            f"/api/groups/{group.id}/rule/preview",
            {"expression": {"all": []}},
            format="json",
        )

        self.auth_client()
        unknown_response = self.client.post(
            f"/api/groups/{group.id}/rule/preview",
            {"expression": {"all": []}, "unexpected": "must-not-be-ignored"},
            format="json",
        )

        self.assertEqual(denied_response.status_code, 403)
        self.assertEqual(unknown_response.status_code, 400)

    def test_malformed_federation_uuid_is_a_controlled_not_found(self):
        """畸形联邦 UUID 返回受控 404 而非 500。"""
        self.auth_client()

        response = self.client.get("/api/groups/federations/not-a-uuid")

        self.assertEqual(response.status_code, 404)
        self.assertEqual(response.json()["code"], 404)

    def test_group_mutation_rejects_nested_unknown_duplicate_and_invalid_enum_inputs(self):
        """组变更拒绝嵌套未知字段、重复节点与非法枚举。"""
        node = self.create_node("strict-group-node")
        self.auth_client()
        common = {
            "group_leader": self.admin_user.id,
            "rules": [],
        }

        nested_unknown = self.client.post("/api/groups/", {
            **common,
            "group_name": "strict-nested-unknown",
            "group_nodes": [{"uuid": str(node.uuid), "name": "forged"}],
        }, format="json")
        duplicate_nodes = self.client.post("/api/groups/", {
            **common,
            "group_name": "strict-duplicate-node",
            "group_nodes": [str(node.uuid), str(node.uuid)],
        }, format="json")
        invalid_week = self.client.post("/api/groups/", {
            **common,
            "group_name": "strict-invalid-week",
            "group_nodes": [],
            "rules": [{
                "week": ["funday"],
                "start_time": "09:00",
                "end_time": "18:00",
                "users": [self.admin_user.id],
            }],
        }, format="json")

        self.assertEqual(nested_unknown.status_code, 400)
        self.assertEqual(duplicate_nodes.status_code, 400)
        self.assertEqual(invalid_week.status_code, 400)
        from src.apps.group.manager.models import Node_Group
        self.assertFalse(Node_Group.objects.filter(name__startswith="strict-").exists())

    def test_federation_execution_requires_idempotency_and_execute_permission(self):
        """联邦执行要求幂等键与执行权限，只读用户被拒。"""
        import uuid
        from unittest.mock import patch

        group = self.create_group("federation-execution-scope", leader=self.admin_user)
        federation = ClusterFederation.objects.create(
            name="federation-execution-scope",
            creator=self.admin_user,
        )
        FederationMember.objects.create(federation=federation, group=group, order=0)
        role = self.create_role(
            "federation-status-reader",
            permissions=[*expand_legacy_nodes(('cluster.group.read', 'federation.read'))],
        )
        reader = self.create_user("federation-status-reader", role=role)
        GroupAccessPolicy.objects.create(group=group, user=reader)
        sync_group_access_grants()
        self._authenticate(reader)

        with patch("src.apps.workers.task_queue.TaskQueue.enqueue") as enqueue:
            missing_key = self.client.post(
                f"/api/groups/federations/{federation.uuid}/execute",
                {"shell": "uptime"},
                format="json",
            )
        with patch("src.apps.workers.task_queue.TaskQueue.get_result") as get_result:
            denied_status = self.client.get(
                f"/api/groups/federations/{federation.uuid}/executions/{uuid.uuid4()}"
            )

        self.assertEqual(missing_key.status_code, 400)
        self.assertEqual(denied_status.status_code, 403)
        enqueue.assert_not_called()
        get_result.assert_not_called()

    def test_federation_execution_result_is_bound_to_federation_and_submitter(self):
        """执行结果绑定联邦与提交者，跨用户与未知任务均 404。"""
        import uuid
        from unittest.mock import patch

        group = self.create_group("federation-result-owner-scope", leader=self.admin_user)
        federation = ClusterFederation.objects.create(
            name="federation-result-owner-scope",
            creator=self.admin_user,
        )
        FederationMember.objects.create(federation=federation, group=group, order=0)
        role = self.create_role(
            "federation-result-executor",
            permissions=[*expand_legacy_nodes(('cluster.group.read', 'federation.read', 'federation.execute'))],
        )
        owner = self.create_user("federation-result-owner", role=role)
        other = self.create_user("federation-result-other", role=role)
        GroupAccessPolicy.objects.create(group=group, user=owner)
        GroupAccessPolicy.objects.create(group=group, user=other)
        sync_group_access_grants()
        task_id = uuid.uuid4()
        result = {
            "status": "running",
            "scope": {
                "kind": "cluster_federation",
                "federation_uuid": str(federation.uuid),
                "actor_id": owner.id,
            },
        }

        self._authenticate(other)
        with patch("src.apps.workers.task_queue.TaskQueue.get_result", return_value=result):
            cross_user = self.client.get(
                f"/api/groups/federations/{federation.uuid}/executions/{task_id}"
            )
        self._authenticate(owner)
        with patch("src.apps.workers.task_queue.TaskQueue.get_result", return_value=None):
            unknown = self.client.get(
                f"/api/groups/federations/{federation.uuid}/executions/{uuid.uuid4()}"
            )
        with patch("src.apps.workers.task_queue.TaskQueue.get_result", return_value=result):
            owned = self.client.get(
                f"/api/groups/federations/{federation.uuid}/executions/{task_id}"
            )

        self.assertEqual(cross_user.status_code, 404)
        self.assertEqual(unknown.status_code, 404)
        self.assertEqual(owned.status_code, 200)
        self.assertEqual(owned.json()["data"]["status"], "running")

    def test_command_stream_and_retry_require_command_capabilities(self):
        """命令流与重试接口要求命令执行能力。"""
        from src.apps.group.commandExecution.models import ClusterExecute

        group = self.create_group("command-stream-capability-scope", leader=self.admin_user)
        task = ClusterExecute.objects.create(
            group=group,
            user=self.admin_user,
            shell="echo protected",
        )
        role = self.create_role(
            "command-stream-limited-user",
            permissions=[*expand_legacy_nodes(('clusterTask', 'cluster.group.read'))],
        )
        limited = self.create_user("command-stream-limited-user", role=role)
        GroupAccessPolicy.objects.create(group=group, user=limited)
        sync_group_access_grants()
        self._authenticate(limited)

        stream = self.client.get(f"/api/execute/{task.uuid}/stream")
        retry = self.client.post(f"/api/execute/{task.uuid}/retry-failed", {}, format="json")

        self.assertEqual(stream.status_code, 403)
        self.assertEqual(retry.status_code, 403)
