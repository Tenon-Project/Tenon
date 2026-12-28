"""第 13 轮权限回归测试：分组隔离、伪权限码与节点访问边界。"""

import os
import uuid
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from django.apps import apps

from src.tests.base import BaseTestCase
from src.tests.security.fixtures import expand_legacy_nodes, sync_group_access_grants
from src.util.jwtUtils import generate_access_token


class Round13PermissionRegressionTests(BaseTestCase):
    """按角色粒度验证跨组资源隔离与权限判定不被放大。"""

    def _role_user(self, username, permissions):
        """创建绑定指定权限角色的用户并返回其账户与访问令牌。"""
        role = self.create_role(
            f"{username}-role",
            permissions=list(expand_legacy_nodes(tuple(permissions))),
        )
        user = self.create_user(username, role=role)
        token = generate_access_token(user.id, user.userName)
        return user, token

    def _command_task(self, group, shell="echo secret"):
        """为指定分组创建一条集群命令执行任务。"""
        from src.apps.group.commandExecution.models import ClusterExecute

        return ClusterExecute.objects.create(group=group, user=self.admin_user, shell=shell)

    def _result_for_task(self, task, content="secret output"):
        """为任务落一份带磁盘输出文件的节点执行结果。"""
        from src.apps.group.commandExecution.models import ClusterExecuteResult
        from src.apps.group.manager.repositories.node_membership_repository import node_membership_repo

        node = self.create_node(name=f"node-{uuid.uuid4().hex[:8]}")
        node_membership_repo.add_node_to_group(node, task.group, primary=True)
        result_uuid = uuid.uuid4()
        save_dir = apps.get_app_config("node_manager").group_command_result_save_dir
        path = os.path.join(save_dir, str(result_uuid))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(content)
        ClusterExecuteResult.objects.create(
            result_uuid=result_uuid,
            node=node,
            task=task,
            status_code=0,
        )
        return result_uuid

    def test_command_reader_cannot_list_or_read_other_group_results(self):
        """命令只读角色看不到也读不到其他分组任务与结果。"""
        reader, token = self._role_user(
            "command-reader",
            ["command.read", "clusterTask", "cluster.group.read"],
        )
        own_group = self.create_group("reader-own-group", leader=reader)
        other_group = self.create_group("reader-other-group", leader=self.admin_user)
        own_task = self._command_task(own_group, shell="echo own")
        other_task = self._command_task(other_group, shell="cat /etc/shadow")
        other_result_uuid = self._result_for_task(other_task)

        self.auth_client(token)
        list_resp = self.client.get("/api/execute/")
        list_data = list_resp.json()

        self.assertEqual(list_resp.status_code, 200)
        self.assertEqual(list_data["status"], 1)
        listed = {item["uuid"] for item in list_data["data"]["list"]}
        self.assertIn(str(own_task.uuid), listed)
        self.assertNotIn(str(other_task.uuid), listed)

        for url in [
            f"/api/execute/{other_task.uuid}",
            f"/api/execute/{other_task.uuid}/progress",
            f"/api/execute/{other_result_uuid}/result",
            f"/api/execute/{other_result_uuid}/download",
        ]:
            resp = self.client.get(url)
            self.assertEqual(resp.status_code, 403, url)

    @patch("src.apps.group.commandExecution.api.execute.verify_two_factor_for_request", return_value=True)
    def test_command_executor_cannot_delete_or_abort_other_group_task(self, _mock_2fa):
        """命令执行角色不能删除或中止其他分组任务。"""
        _, token = self._role_user("command-executor", ["command.execute", "clusterTask"])
        other_group = self.create_group("executor-other-group", leader=self.admin_user)
        task = self._command_task(other_group)

        self.auth_client(token)

        delete_resp = self.client.delete(f"/api/execute/{task.uuid}", {"code": "123456"})
        abort_resp = self.client.post(f"/api/execute/{task.uuid}/abort", {"reason": "stop"}, format="json")

        self.assertEqual(delete_resp.status_code, 403)
        self.assertEqual(abort_resp.status_code, 403)

    def test_group_access_policy_null_time_fields_mean_unbounded(self):
        """访问策略的时间字段为空表示不受时间限制。"""
        from src.apps.group.manager.models import GroupAccessPolicy
        from src.apps.group.manager.repositories.group_access_repository import GroupAccessRepository

        group = self.create_group("null-time-policy-group", leader=self.admin_user)
        user = self.create_user("null-time-user")
        GroupAccessPolicy.objects.create(group=group, user=user, start_time=None, end_time=None)
        sync_group_access_grants()

        self.assertTrue(GroupAccessRepository.can_access_group(user, group))

    def test_permission_list_is_authenticated_metadata(self):
        """权限目录接口需登录后访问，返回结构化元数据。"""
        self.client.credentials()
        unauthenticated_resp = self.client.get("/api/permissions/catalog")

        self.assertIn(unauthenticated_resp.status_code, (401, 403))

        self.auth_client(self.regular_token)
        resp = self.client.get("/api/permissions/catalog")
        data = resp.json()

        self.assertEqual(resp.status_code, 200)
        self.assertEqual(data["status"], 1)
        self.assertIsInstance(data["data"], dict)

    def test_all_permission_code_does_not_grant_superuser_identity(self):
        """伪权限码 all 不会被识别为超管身份。"""
        from src.apps.auth.service import is_super_admin_user
        from src.apps.core.authz.service import default_authorization_service as authz

        role = self.create_role("fake-all-role", permissions=["all"])
        user = self.create_user("fake-all-user", role=role)

        self.assertFalse(is_super_admin_user(user.id))
        self.assertFalse(authz.is_superuser(user))
        self.assertFalse(authz.check_user_permission(user, "permission.that.was.never.granted"))

    def test_view_all_node_does_not_grant_node_control_access(self):
        """仅有 viewAllNode 不足以获得节点访问权。"""
        from src.apps.node_manager.utils.nodeUtil import is_node_available_for_user

        role = self.create_role("viewer-only-role", permissions=["viewAllNode"])
        user = self.create_user("viewer-only-user", role=role)
        node = self.create_node(name="viewer-only-target", creator=self.admin_user)

        self.assertFalse(is_node_available_for_user(user, node))

    def test_terminal_actions_require_terminal_permission(self):
        """只有节点查看权限不能申请终端票据。"""
        role = self.create_role("node-access-no-terminal", permissions=["node.view", "node.view_all"])
        user = self.create_user("node-no-terminal-user", role=role)
        node = self.create_node(name="terminal-node", creator=self.admin_user)

        self.auth_client(generate_access_token(user.id, user.userName))
        resp = self.client.post(
            f"/api/nodes/{node.uuid}/ws-ticket",
            {"kind": "terminal", "os_user": "root"},
            format="json",
        )
        self.assertEqual(resp.status_code, 403)

    def test_remote_desktop_target_allows_loopback_and_private_and_rejects_bad_format(self):
        """远程桌面目标允许回环与内网地址，非法主机名被拒绝。"""
        from src.apps.node_manager.api import remote_desktop

        host, port, err = remote_desktop._validate_target_info("rdp", {"host": "127.0.0.1", "port": 3389})
        self.assertEqual((host, port, err), ("127.0.0.1", 3389, None))

        host, port, err = remote_desktop._validate_target_info("vnc", {"host": "192.168.10.5", "port": 5900})
        self.assertEqual((host, port, err), ("192.168.10.5", 5900, None))

        host, port, err = remote_desktop._validate_target_info("rdp", {"host": "bad/host", "port": 3389})
        self.assertIsNone(host)
        self.assertIsNotNone(err)

    def test_group_creation_rejects_unowned_leader_and_inaccessible_nodes(self):
        """创建分组时拒绝把他人设为组长或纳入无权节点。"""
        role = self.create_role(
            "group-editor-role",
            permissions=[*expand_legacy_nodes(("editNodeGroup",)), "cluster.group.create"],
        )
        actor = self.create_user("group-editor", role=role)
        token = generate_access_token(actor.id, actor.userName)
        inaccessible_node = self.create_node(name="group-create-inaccessible", creator=self.admin_user)

        self.auth_client(token)
        leader_resp = self.client.post("/api/groups/", {
            "group_name": "bad-leader-group",
            "group_desc": "",
            "group_leader": self.admin_user.id,
            "group_nodes": [],
            "rules": [],
        }, format="json")
        node_resp = self.client.post("/api/groups/", {
            "group_name": "bad-node-group",
            "group_desc": "",
            "group_leader": actor.id,
            "group_nodes": [str(inaccessible_node.uuid)],
            "rules": [],
        }, format="json")

        self.assertEqual(leader_resp.status_code, 403)
        self.assertEqual(node_resp.status_code, 403)

    def test_file_distribution_rejects_inaccessible_group(self):
        """文件分发不得向无权分组下发任务。"""
        role = self.create_role("file-send-role", permissions=[*expand_legacy_nodes(("clusterFileSend",))])
        actor = self.create_user("file-send-user", role=role)
        token = generate_access_token(actor.id, actor.userName)
        group = self.create_group("file-send-inaccessible", leader=self.admin_user)

        self.auth_client(token)
        list_resp = self.client.get("/api/files/tasks")
        create_resp = self.client.post("/api/files/tasks", {
            "group_id": group.id,
            "files": [{"file_name": "x.txt", "hash": "0" * 64}],
            "receive_directory": "/tmp",
        }, format="json")

        self.assertEqual(list_resp.status_code, 200)
        self.assertEqual(create_resp.status_code, 403)
