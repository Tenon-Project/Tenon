"""集群任务对象级权限（IDOR）与提交时序的安全测试。"""

import uuid
from unittest.mock import patch

import pytest

from src.apps.group.group_task.models import (
    Group_Task_Audit,
    GroupTask,
    GroupTaskDependency,
    GroupTaskRunBatch,
)
from src.apps.group.manager.models import GroupAccessPolicy
from src.tests.base import BaseTestCase
from src.tests.security.fixtures import expand_legacy_nodes, sync_group_access_grants
from src.util.jwtUtils import generate_access_token


@pytest.mark.security
class GroupTaskObjectScopeSecurityTests(BaseTestCase):
    """集群任务接口按组可见性过滤，越权访问统一 404。"""

    def setUp(self):
        """准备操作者、可见组/策略组/外部组及对应任务。"""
        super().setUp()
        role = self.create_permission_group(
            "group-task-object-operator",
            permissions=[*expand_legacy_nodes(("clusterTask",)), "cluster.group.read"],
        )
        self.operator = self.create_user(
            "group-task-object-operator-user",
            role=role,
        )
        self.operator_token = generate_access_token(
            self.operator.id,
            self.operator.userName,
        )
        self.visible_group = self.create_group(
            "group-task-visible-group",
            leader=self.operator,
        )
        self.policy_group = self.create_group("group-task-policy-group")
        GroupAccessPolicy.objects.create(
            group=self.policy_group,
            user=self.operator,
        )
        sync_group_access_grants()
        self.foreign_group = self.create_group("group-task-foreign-group")
        self.visible_task = self._task(
            "group-task-visible-task",
            self.visible_group,
        )
        self.policy_task = self._task(
            "group-task-policy-task",
            self.policy_group,
        )
        self.foreign_task = self._task(
            "group-task-foreign-task",
            self.foreign_group,
        )

    @staticmethod
    def _task(name, group, **kwargs):
        """在指定组下创建一个间隔执行的测试任务。"""
        return GroupTask.objects.create(
            name=name,
            node_group=group,
            exec_type="interval",
            command="echo scoped",
            interval=60,
            enable=kwargs.get("enable", True),
            exec_count=kwargs.get("exec_count"),
        )

    def _auth_operator(self):
        """以操作者身份认证测试客户端。"""
        self.auth_client(self.operator_token)

    @staticmethod
    def _task_ids(response):
        """从列表响应中提取任务 UUID 集合。"""
        return {str(item["uuid"]) for item in response.json()["data"]["list"]}

    def test_list_and_names_only_expose_tasks_from_visible_groups(self):
        """列表与名称接口只暴露可见组内的任务。"""
        self._auth_operator()

        list_response = self.client.get("/api/group-tasks/")
        names_response = self.client.get("/api/group-tasks/names")

        self.assertEqual(list_response.status_code, 200)
        self.assertEqual(
            self._task_ids(list_response),
            {str(self.visible_task.uuid), str(self.policy_task.uuid)},
        )
        self.assertEqual(list_response.json()["data"]["total"], 2)
        self.assertEqual(names_response.status_code, 200)
        self.assertEqual(
            {str(item["id"]) for item in names_response.json()["data"]},
            {str(self.visible_task.uuid), str(self.policy_task.uuid)},
        )

    def test_foreign_and_unknown_task_details_are_indistinguishable(self):
        """外部任务与不存在任务的详情响应不可区分（防存在性探测）。"""
        self._auth_operator()

        foreign_response = self.client.get(
            f"/api/group-tasks/{self.foreign_task.uuid}"
        )
        unknown_response = self.client.get(f"/api/group-tasks/{uuid.uuid4()}")

        self.assertEqual(foreign_response.status_code, 404)
        self.assertEqual(unknown_response.status_code, 404)
        self.assertEqual(foreign_response.json()["code"], "TASK_NOT_FOUND")
        self.assertEqual(unknown_response.json()["code"], "TASK_NOT_FOUND")
        self.assertNotIn("data", foreign_response.json())

    def test_foreign_result_list_does_not_reveal_task_or_audits(self):
        """结果列表不泄漏外部任务及其审计记录。"""
        node = self.create_node(name="group-task-foreign-result-node")
        Group_Task_Audit.objects.create(
            group_task=self.foreign_task,
            node=node,
            status="finished",
            end_time="2099-01-01T00:00:00Z",
        )
        self._auth_operator()

        response = self.client.get(
            "/api/group-tasks/results",
            {
                "uuid": str(node.uuid),
                "task_uuid": str(self.foreign_task.uuid),
            },
        )

        self.assertEqual(response.status_code, 404)
        self.assertEqual(response.json()["code"], "TASK_NOT_FOUND")
        self.assertNotIn("data", response.json())

    @patch("src.apps.core.audit.publisher.default_audit_publisher.write_audit")
    @patch("src.apps.group.group_task.api.group_task.group_task_util.handle_change_task")
    def test_enable_uses_route_uuid_and_rejects_foreign_task_without_side_effects(
        self,
        mock_handle_change_task,
        mock_write_audit,
    ):
        """启用接口以路由 UUID 为准，UUID 不匹配或越权时无副作用。"""
        self._auth_operator()

        mismatch_response = self.client.post(
            f"/api/group-tasks/{self.visible_task.uuid}/enable",
            {"uuid": str(self.foreign_task.uuid)},
            format="json",
        )
        foreign_response = self.client.post(
            f"/api/group-tasks/{self.foreign_task.uuid}/enable",
            {"uuid": str(self.foreign_task.uuid)},
            format="json",
        )

        self.assertEqual(mismatch_response.status_code, 400)
        self.assertEqual(mismatch_response.json()["code"], "TASK_UUID_MISMATCH")
        self.assertEqual(foreign_response.status_code, 404)
        self.assertEqual(foreign_response.json()["code"], "TASK_NOT_FOUND")
        self.visible_task.refresh_from_db()
        self.foreign_task.refresh_from_db()
        self.assertTrue(self.visible_task.enable)
        self.assertTrue(self.foreign_task.enable)
        mock_handle_change_task.assert_not_called()
        mock_write_audit.assert_not_called()

    @patch("src.apps.core.audit.publisher.default_audit_publisher.write_audit")
    @patch("src.apps.group.group_task.api.group_task.group_task_util.handle_change_task")
    def test_exhausted_task_is_not_enabled_or_scheduled(
        self,
        mock_handle_change_task,
        mock_write_audit,
    ):
        """执行次数耗尽的任务不可被重新启用或调度。"""
        exhausted = self._task(
            "group-task-exhausted",
            self.visible_group,
            enable=False,
            exec_count=0,
        )
        self._auth_operator()

        with self.captureOnCommitCallbacks(execute=True):
            response = self.client.post(
                f"/api/group-tasks/{exhausted.uuid}/enable",
                {},
                format="json",
            )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["status"], 0)
        exhausted.refresh_from_db()
        self.assertFalse(exhausted.enable)
        mock_handle_change_task.assert_not_called()
        mock_write_audit.assert_not_called()

    @patch("src.apps.core.audit.publisher.default_audit_publisher.write_audit")
    @patch("src.apps.group.group_task.api.group_task.group_task_util.handle_change_task")
    def test_successful_enable_dispatches_and_audits_only_after_commit(
        self,
        mock_handle_change_task,
        mock_write_audit,
    ):
        """启用成功后的派发与审计只在事务提交后触发。"""
        disabled = self._task(
            "group-task-disabled",
            self.policy_group,
            enable=False,
            exec_count=2,
        )
        self._auth_operator()

        with self.captureOnCommitCallbacks(execute=False) as callbacks:
            response = self.client.post(
                f"/api/group-tasks/{disabled.uuid}/enable",
                {},
                format="json",
            )
            self.assertEqual(response.status_code, 200)
            disabled.refresh_from_db()
            self.assertTrue(disabled.enable)
            mock_handle_change_task.assert_not_called()
            mock_write_audit.assert_not_called()

        self.assertEqual(len(callbacks), 1)
        callbacks[0]()
        mock_handle_change_task.assert_called_once()
        mock_write_audit.assert_called_once()

    @patch("src.apps.core.audit.publisher.default_audit_publisher.write_audit")
    @patch("src.apps.group.group_task.api.group_task.group_task_util.handle_change_task")
    def test_delete_rejects_foreign_task_and_schedules_owned_cleanup_after_commit(
        self,
        mock_handle_change_task,
        mock_write_audit,
    ):
        """删除拒绝外部任务；本组任务的清理在提交后调度。"""
        owned_uuid = self.visible_task.uuid
        self._auth_operator()

        foreign_response = self.client.delete(
            f"/api/group-tasks/{self.foreign_task.uuid}"
        )
        self.assertEqual(foreign_response.status_code, 404)
        self.assertTrue(GroupTask.objects.filter(uuid=self.foreign_task.uuid).exists())
        mock_handle_change_task.assert_not_called()

        with self.captureOnCommitCallbacks(execute=False) as callbacks:
            owned_response = self.client.delete(f"/api/group-tasks/{owned_uuid}")
            self.assertEqual(owned_response.status_code, 200)
            self.assertFalse(GroupTask.objects.filter(uuid=owned_uuid).exists())
            mock_handle_change_task.assert_not_called()
            mock_write_audit.assert_not_called()

        self.assertEqual(len(callbacks), 1)
        callbacks[0]()
        mock_handle_change_task.assert_called_once()
        mock_write_audit.assert_called_once()

    def test_trend_and_batch_diff_hide_foreign_resources(self):
        """趋势与批次对比接口隐藏外部任务资源。"""
        batch = GroupTaskRunBatch.objects.create(group_task=self.foreign_task)
        self._auth_operator()

        trend_response = self.client.get(
            f"/api/group-tasks/{self.foreign_task.uuid}/trend"
        )
        batch_response = self.client.get(
            f"/api/group-tasks/batches/{batch.uuid}/diff"
        )

        self.assertEqual(trend_response.status_code, 404)
        self.assertEqual(trend_response.json()["code"], "TASK_NOT_FOUND")
        self.assertEqual(batch_response.status_code, 404)
        self.assertEqual(batch_response.json()["code"], "BATCH_NOT_FOUND")

    def test_dependency_reads_and_dag_filter_foreign_edges(self):
        """依赖读取与 DAG 过滤跨组边，只保留可见拓扑。"""
        foreign_downstream = self._task(
            "group-task-foreign-downstream",
            self.foreign_group,
        )
        GroupTaskDependency.objects.create(
            downstream=self.visible_task,
            upstream=self.foreign_task,
        )
        GroupTaskDependency.objects.create(
            downstream=foreign_downstream,
            upstream=self.visible_task,
        )
        self._auth_operator()

        dependencies_response = self.client.get(
            f"/api/group-tasks/{self.visible_task.uuid}/dependencies"
        )
        dag_response = self.client.get(
            f"/api/group-tasks/{self.visible_task.uuid}/dag"
        )

        self.assertEqual(dependencies_response.status_code, 200)
        self.assertEqual(
            dependencies_response.json()["data"],
            {"upstream": [], "downstream": []},
        )
        self.assertEqual(dag_response.status_code, 200)
        self.assertEqual(
            {node["uuid"] for node in dag_response.json()["data"]["nodes"]},
            {str(self.visible_task.uuid)},
        )
        self.assertEqual(dag_response.json()["data"]["edges"], [])

    def test_dag_preserves_real_edges_instead_of_fabricating_ancestor_links(self):
        """DAG 保留真实依赖边，不为不可见祖先捏造链路。"""
        middle = self._task(
            "group-task-visible-middle",
            self.visible_group,
        )
        leaf = self._task(
            "group-task-visible-leaf",
            self.policy_group,
        )
        GroupTaskDependency.objects.create(
            downstream=middle,
            upstream=self.visible_task,
            condition="on_success",
        )
        GroupTaskDependency.objects.create(
            downstream=leaf,
            upstream=middle,
            condition="always",
        )
        self._auth_operator()

        response = self.client.get(f"/api/group-tasks/{leaf.uuid}/dag")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            {
                (edge["from_uuid"], edge["to_uuid"], edge["condition"])
                for edge in response.json()["data"]["edges"]
            },
            {
                (
                    str(self.visible_task.uuid),
                    str(middle.uuid),
                    "on_success",
                ),
                (str(middle.uuid), str(leaf.uuid), "always"),
            },
        )
        node_by_uuid = {
            node["uuid"]: node
            for node in response.json()["data"]["nodes"]
        }
        self.assertTrue(node_by_uuid[str(self.visible_task.uuid)]["is_root"])
        self.assertFalse(node_by_uuid[str(middle.uuid)]["is_root"])
        self.assertFalse(node_by_uuid[str(middle.uuid)]["is_leaf"])
        self.assertTrue(node_by_uuid[str(leaf.uuid)]["is_leaf"])

    def test_dependency_writes_reject_foreign_target_and_upstream_atomically(self):
        """依赖写入原子拒绝外部目标与外部上游，不留部分写入。"""
        original = GroupTaskDependency.objects.create(
            downstream=self.visible_task,
            upstream=self.policy_task,
        )
        self._auth_operator()

        foreign_target_response = self.client.put(
            f"/api/group-tasks/{self.foreign_task.uuid}/dependencies",
            {"upstream_uuids": []},
            format="json",
        )
        foreign_upstream_response = self.client.put(
            f"/api/group-tasks/{self.visible_task.uuid}/dependencies",
            {"upstream_uuids": [str(self.foreign_task.uuid)]},
            format="json",
        )

        self.assertEqual(foreign_target_response.status_code, 404)
        self.assertEqual(foreign_target_response.json()["code"], "TASK_NOT_FOUND")
        self.assertEqual(foreign_upstream_response.status_code, 404)
        self.assertEqual(foreign_upstream_response.json()["code"], "TASK_NOT_FOUND")
        self.assertEqual(
            list(
                GroupTaskDependency.objects.filter(
                    downstream=self.visible_task
                ).values_list("id", flat=True)
            ),
            [original.id],
        )

        foreign_delete_response = self.client.delete(
            f"/api/group-tasks/{self.foreign_task.uuid}/dependencies"
        )
        self.assertEqual(foreign_delete_response.status_code, 404)
        self.assertTrue(
            GroupTaskDependency.objects.filter(id=original.id).exists()
        )

    def test_dependency_and_dag_require_cluster_task_permission_before_lookup(self):
        """依赖与 DAG 接口先校验集群任务权限再查库。"""
        denied_role = self.create_permission_group(
            "group-task-object-denied",
            permissions=[],
        )
        denied_user = self.create_user(
            "group-task-object-denied-user",
            role=denied_role,
        )
        denied_group = self.create_group(
            "group-task-object-denied-group",
            leader=denied_user,
        )
        denied_task = self._task(
            "group-task-object-denied-task",
            denied_group,
        )
        token = generate_access_token(denied_user.id, denied_user.userName)
        self.auth_client(token)

        dependency_response = self.client.get(
            f"/api/group-tasks/{denied_task.uuid}/dependencies"
        )
        dag_response = self.client.get(
            f"/api/group-tasks/{denied_task.uuid}/dag"
        )

        self.assertEqual(dependency_response.status_code, 403)
        self.assertEqual(dependency_response.json()["code"], "PERMISSION_DENIED")
        self.assertEqual(dag_response.status_code, 403)
        self.assertEqual(dag_response.json()["code"], "PERMISSION_DENIED")

    def test_admin_can_access_foreign_task(self):
        """管理员可跨组访问任务详情。"""
        self.auth_client(self.admin_token)

        response = self.client.get(f"/api/group-tasks/{self.foreign_task.uuid}")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["data"]["taskName"], self.foreign_task.name)
