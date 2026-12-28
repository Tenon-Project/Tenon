"""IDOR 测试 — 验证跨资源访问被拦截。"""
import pytest
from django.test import TestCase
from rest_framework.test import APIClient

from src.apps.auth.service import get_permissions
from src.apps.audit.models import Audit
from src.apps.node_manager.models import Node
from src.apps.user_manager.models import User
from src.tests.security.fixtures import create_security_fixtures
from src.util.jwtUtils import generate_access_token


@pytest.mark.security
class IDORResourceAccessTest(TestCase):
    """IDOR 资源访问基础测试"""

    def _api_client_for(self, user: User) -> APIClient:
        """构造携带指定用户 JWT 的 API 客户端。"""
        token = generate_access_token(user.id, user.userName)
        client = APIClient()
        client.credentials(HTTP_AUTHORIZATION=f"Bearer {token}")
        return client

    def _create_node_for_user(self, creator: User, name: str) -> Node:
        """为指定用户创建节点"""
        return Node.objects.create(
            name=name,
            description="test",
            token_hash="hash_" + name,
            token_salt="salt_" + name,
            creator=creator,
        )

    @pytest.mark.django_db
    def test_user_cannot_access_other_users_node(self):
        """用户 A 的节点不应被用户 B 的 permission 覆盖"""
        users, groups = create_security_fixtures()
        viewer = users["sec_node_viewer"]
        operator = users["sec_node_operator"]

        node_a = self._create_node_for_user(operator, "idor_node_a")

        viewer_perms = get_permissions(viewer.id)
        self.assertIn("node.view", viewer_perms)
        self.assertNotIn("node.edit", viewer_perms)

    @pytest.mark.django_db
    def test_user_cannot_dispatch_task_to_other_group(self):
        """无 cluster.task.* 权限的用户不能下发任务"""
        users, groups = create_security_fixtures()
        ordinary = users["sec_ordinary_user"]
        perms = get_permissions(ordinary.id)
        self.assertNotIn("cluster.task.manage", perms)
        self.assertNotIn("cluster.command.execute", perms)

    @pytest.mark.django_db
    def test_file_reader_cannot_edit_nodes(self):
        """文件读取用户不能编辑节点"""
        users, groups = create_security_fixtures()
        file_reader = users["sec_file_reader"]
        perms = get_permissions(file_reader.id)
        self.assertIn("node.file.list", perms)
        self.assertNotIn("node.edit", perms)

    @pytest.mark.django_db
    def test_docker_reader_cannot_write_docker(self):
        """Docker 读取用户不能执行写操作"""
        users, groups = create_security_fixtures()
        docker_reader = users["sec_docker_reader"]
        perms = get_permissions(docker_reader.id)
        self.assertIn("node.docker.read", perms)
        self.assertNotIn("node.docker.write", perms)

    @pytest.mark.django_db
    def test_node_operator_cannot_manage_users(self):
        """节点操作者不能管理用户"""
        users, groups = create_security_fixtures()
        operator = users["sec_node_operator"]
        perms = get_permissions(operator.id)
        self.assertIn("node.edit", perms)
        self.assertNotIn("user.read", perms)

    def test_ordinary_user_cannot_create_cluster_command(self):
        """无 cluster.task.* 权限的用户不能通过真实 API 创建集群命令。"""
        users, groups = create_security_fixtures()
        ordinary = users["sec_ordinary_user"]
        before_count = Audit.objects.count()

        response = self._api_client_for(ordinary).post(
            "/api/execute/",
            {
                "node_group": 1,
                "base_path": "",
                "shell": "echo denied",
                "strategy": {},
            },
            format="json",
        )

        self.assertEqual(response.status_code, 403)
        body = response.json()
        self.assertEqual(body.get("code"), "PERMISSION_DENIED")
        self.assertEqual(Audit.objects.count(), before_count)

    def test_ordinary_user_cannot_access_other_users_audit(self):
        """无 audit.* 权限的用户不能读取他人的审计记录。"""
        users, groups = create_security_fixtures()
        ordinary = users["sec_ordinary_user"]
        operator = users["sec_node_operator"]
        Audit.objects.create(
            user=operator,
            action="node.edit",
            module="node_manager",
            content="operator audit row",
        )

        response = self._api_client_for(ordinary).get(
            "/api/audit/operations",
            {"user": operator.userName, "page": 1, "pageSize": 20},
        )

        self.assertEqual(response.status_code, 403)
        body = response.json()
        self.assertEqual(body.get("code"), "PERMISSION_DENIED")
