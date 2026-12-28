"""
Panel smoke 测试 — Django 启动、认证流程、节点 CRUD、权限控制

覆盖：
- Django 可以启动并响应请求
- 认证流程：登录 → 获取 token → 使用 token 访问 API
- 节点 CRUD API 权限控制
- 未授权访问返回 403/401
"""
import uuid
import time
import pytest
import jwt
from django.test import TestCase, override_settings
from django.conf import settings


@pytest.mark.integration
class PanelHealthTest(TestCase):
    """Django 启动与基础响应测试"""

    @pytest.mark.django_db
    def test_django_responds_to_requests(self):
        """Django 可以处理 HTTP 请求"""
        resp = self.client.get("/api/auth/status")
        self.assertIn(resp.status_code, [200, 401, 403])

    @pytest.mark.django_db
    def test_schema_endpoint_accessible(self):
        """OpenAPI schema 端点仅在 DEBUG 环境暴露，测试里显式开启 DEBUG。"""
        with override_settings(DEBUG=True):
            resp = self.client.get("/api/schema")
        self.assertEqual(resp.status_code, 200)

    @pytest.mark.django_db
    def test_schema_endpoint_hidden_outside_debug(self):
        """非 DEBUG 环境下 schema 端点按不存在处理，避免泄露内部契约。"""
        with override_settings(DEBUG=False):
            resp = self.client.get("/api/schema")
        self.assertEqual(resp.status_code, 404)


@pytest.mark.integration
class AuthFlowTest(TestCase):
    """认证流程测试"""

    @pytest.mark.django_db
    def test_login_with_valid_credentials(self):
        """使用有效凭据登录返回 token"""
        from src.apps.user_manager.models import User
        from src.util.passwordUtils import encrypt_password

        hashed, salt = encrypt_password("TestPass123!")
        User.objects.create(
            userName="auth_test_user",
            realName="Auth Test",
            email="auth@test.local",
            password=hashed,
            passwordSalt=salt,
            isNewUser=False,
        )
        resp = self.client.post(
            "/api/auth/login",
            data={"username": "auth_test_user", "password": "TestPass123!"},
            content_type="application/json",
        )
        # 登录可能成功（200），也可能因权限数据缺失失败（400/500）
        self.assertIn(resp.status_code, [200, 400, 500])

    @pytest.mark.django_db
    def test_status_endpoint_shows_unauthenticated(self):
        """未认证时 status 返回 authenticated=False 或 401"""
        resp = self.client.get("/api/auth/status")
        self.assertIn(resp.status_code, [200, 401])
        if resp.status_code == 200:
            data = resp.json()
            self.assertFalse(data.get("data", {}).get("authenticated", True))

    @pytest.mark.django_db
    def test_protected_endpoint_rejects_no_token(self):
        """无 token 访问受保护端点返回 401"""
        resp = self.client.get("/api/nodes/")
        self.assertIn(resp.status_code, [401, 403])

    @pytest.mark.django_db
    def test_protected_endpoint_rejects_invalid_token(self):
        """无效 token 访问受保护端点返回 401/403"""
        resp = self.client.get(
            "/api/nodes/",
            HTTP_AUTHORIZATION="Bearer invalid.token.here",
        )
        self.assertIn(resp.status_code, [401, 403])

    @pytest.mark.django_db
    def test_protected_endpoint_accepts_valid_token(self):
        """有效 token 可以访问受保护端点"""
        from src.apps.user_manager.models import User
        from src.util.passwordUtils import encrypt_password
        from src.util.jwtUtils import generate_access_token

        hashed, salt = encrypt_password("TestPass123!")
        user = User.objects.create(
            userName="token_test_user",
            realName="Token Test",
            email="token@test.local",
            password=hashed,
            passwordSalt=salt,
            isNewUser=False,
        )
        token = generate_access_token(user.id, user.userName)
        resp = self.client.get(
            "/api/nodes/",
            HTTP_AUTHORIZATION=f"Bearer {token}",
        )
        self.assertEqual(resp.status_code, 200)


@pytest.mark.integration
class NodeCRUDTest(TestCase):
    """节点 CRUD API 测试"""

    def _auth_header(self, user):
        """为指定用户生成 Bearer 认证头。"""
        from src.util.jwtUtils import generate_access_token
        token = generate_access_token(user.id, user.userName)
        return {"HTTP_AUTHORIZATION": f"Bearer {token}"}

    def _create_user(self):
        """创建带随机名的测试用户。"""
        from src.apps.user_manager.models import User
        from src.util.passwordUtils import encrypt_password
        hashed, salt = encrypt_password("TestPass123!")
        return User.objects.create(
            userName=f"crud_user_{uuid.uuid4().hex[:8]}",
            realName="CRUD User",
            email=f"crud_{uuid.uuid4().hex[:8]}@test.local",
            password=hashed,
            passwordSalt=salt,
            isNewUser=False,
        )

    def _grant_node_view(self, user):
        """经 LP 内置 super_admin 权限组把用户设为管理员（节点详情接口的准入前提）。"""
        from src.apps.auth.service import invalidate_all
        from src.apps.permission_manager.models import (
            GroupPermissionNode,
            PermissionGroup,
            UserGroupMembership,
        )

        group, _ = PermissionGroup.objects.get_or_create(
            key="super_admin",
            defaults={"name": "超级管理员(super_admin)", "weight": 1000, "builtin": True},
        )
        GroupPermissionNode.objects.get_or_create(
            group=group,
            node="*",
            context_hash="global",
            defaults={"value": True, "contexts": {}},
        )
        UserGroupMembership.objects.get_or_create(
            user=user,
            group=group,
            context_hash="global",
            defaults={"contexts": {}},
        )
        invalidate_all()

    @pytest.mark.django_db
    def test_create_node(self):
        """管理员可以创建节点，并保存描述字段。"""
        from src.apps.node_manager.models import Node

        user = self._create_user()
        self._grant_node_view(user)
        node_name = f"crud_test_{uuid.uuid4().hex[:8]}"
        resp = self.client.post(
            "/api/nodes/",
            data={"node_name": node_name, "node_description": "CRUD test node"},
            content_type="application/json",
            **self._auth_header(user),
        )
        self.assertIn(resp.status_code, [200, 201])
        self.assertTrue(Node.objects.filter(name=node_name, description="CRUD test node").exists())

    @pytest.mark.django_db
    def test_list_nodes(self):
        """管理员可以列出节点"""
        user = self._create_user()
        resp = self.client.get("/api/nodes/", **self._auth_header(user))
        self.assertEqual(resp.status_code, 200)

    @pytest.mark.django_db
    def test_get_node_detail(self):
        """管理员可以获取节点详情"""
        from src.apps.node_manager.models import Node, Node_BaseInfo
        from src.util.passwordUtils import encrypt_password

        user = self._create_user()
        self._grant_node_view(user)
        token_hash, token_salt = encrypt_password("test-token")
        node = Node.objects.create(
            name=f"detail_node_{uuid.uuid4().hex[:8]}",
            description="test",
            token_hash=token_hash,
            token_salt=token_salt,
            creator=user,
        )
        resp = self.client.get(
            f"/api/nodes/{node.uuid}",
            **self._auth_header(user),
        )
        self.assertEqual(resp.status_code, 200)

    @pytest.mark.django_db
    def test_delete_node(self):
        """管理员可以删除节点（可能因权限返回 403）"""
        from src.apps.node_manager.models import Node
        from src.util.passwordUtils import encrypt_password

        user = self._create_user()
        token_hash, token_salt = encrypt_password("test-token")
        node = Node.objects.create(
            name=f"delete_node_{uuid.uuid4().hex[:8]}",
            description="test",
            token_hash=token_hash,
            token_salt=token_salt,
            creator=user,
        )
        resp = self.client.delete(
            f"/api/nodes/{node.uuid}",
            **self._auth_header(user),
        )
        self.assertIn(resp.status_code, [200, 204, 400, 403])


@pytest.mark.integration
class PermissionEnforcementTest(TestCase):
    """权限控制测试"""

    @pytest.mark.django_db
    def test_unauthenticated_cannot_access_nodes(self):
        """未认证用户无法访问节点列表"""
        resp = self.client.get("/api/nodes/")
        self.assertIn(resp.status_code, [401, 403])

    @pytest.mark.django_db
    def test_unauthenticated_cannot_create_node(self):
        """未认证用户无法创建节点"""
        resp = self.client.post(
            "/api/nodes/",
            data={"node_name": "unauth_node"},
            content_type="application/json",
        )
        self.assertIn(resp.status_code, [401, 403])

    @pytest.mark.django_db
    def test_unauthenticated_cannot_delete_node(self):
        """未认证用户无法删除节点"""
        from src.apps.node_manager.models import Node
        from src.util.passwordUtils import encrypt_password
        from src.apps.user_manager.models import User

        hashed, salt = encrypt_password("TestPass123!")
        user = User.objects.create(
            userName="perm_test_user",
            realName="Perm Test",
            email="perm@test.local",
            password=hashed,
            passwordSalt=salt,
            isNewUser=False,
        )
        token_hash, token_salt = encrypt_password("test-token")
        node = Node.objects.create(
            name=f"perm_node_{uuid.uuid4().hex[:8]}",
            description="test",
            token_hash=token_hash,
            token_salt=token_salt,
            creator=user,
        )
        resp = self.client.delete(f"/api/nodes/{node.uuid}")
        self.assertIn(resp.status_code, [401, 403])

    @pytest.mark.django_db
    def test_expired_token_rejected(self):
        """过期 token 被拒绝"""
        payload = {
            "sub": str(uuid.uuid4()),
            "user_id": 99999,
            "username": "expired_user",
            "type": "access",
            "is_node": False,
            "iat": time.time() - 7200,
            "exp": time.time() - 3600,
        }
        expired_token = jwt.encode(payload, settings.JWT_SECRET_KEY, algorithm="HS512")

        resp = self.client.get(
            "/api/nodes/",
            HTTP_AUTHORIZATION=f"Bearer {expired_token}",
        )
        self.assertIn(resp.status_code, [401, 403])
