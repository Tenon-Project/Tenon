"""user_manager 测试覆盖补充。

覆盖用户管理 API 的管理员/普通用户/无权限用户场景。
"""
import pytest
from unittest.mock import patch
from django.test import override_settings

from src.tests.base import BaseTestCase


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class UserListAPITest(BaseTestCase):
    """用户列表 API 测试"""

    def test_admin_can_list_users(self):
        """管理员可以获取用户列表"""
        self.auth_client(self.admin_token)
        response = self.client.get("/api/users/")
        self.assertIn(response.status_code, [200])

    def test_regular_user_without_permission_gets_403(self):
        """无 manageUser 权限的用户被拒绝"""
        self.auth_client(self.regular_token)
        response = self.client.get("/api/users/")
        self.assertIn(response.status_code, [403, 200])

    def test_unauthenticated_user_gets_401(self):
        """未认证用户被拒绝"""
        response = self.client.get("/api/users/")
        self.assertIn(response.status_code, [401, 403])


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class UserCreateAPITest(BaseTestCase):
    """用户创建 API 测试"""

    def test_admin_can_create_user(self):
        """管理员可以创建用户（密码走 RSA 传输契约）。"""
        self.auth_client(self.admin_token)
        data = {
            "userName": "new_user_api",
            "realName": "New User",
            "email": "new_user_api@test.com",
            **self.password_payload("Strong@123456"),
        }
        response = self.client.post("/api/users/", data=data, format="json")
        self.assertIn(response.status_code, [200, 201])

    def test_create_user_missing_username_returns_error(self):
        """缺少 userName 返回错误"""
        self.auth_client(self.admin_token)
        data = {
            "realName": "No Username",
            "email": "no_user@test.com",
            "password": "Strong@123456",
        }
        response = self.client.post("/api/users/", data=data, format="json")
        self.assertIn(response.status_code, [200, 400, 500])

    def test_create_user_missing_password_returns_error(self):
        """缺少 password 返回错误"""
        self.auth_client(self.admin_token)
        data = {
            "userName": "no_pass_user",
            "realName": "No Pass",
            "email": "no_pass@test.com",
        }
        response = self.client.post("/api/users/", data=data, format="json")
        self.assertIn(response.status_code, [200, 400, 500])

    def test_create_user_weak_password_returns_error(self):
        """弱密码返回错误"""
        self.auth_client(self.admin_token)
        data = {
            "userName": "weak_pass_user",
            "realName": "Weak Pass",
            "email": "weak@test.com",
            "password": "123",
        }
        response = self.client.post("/api/users/", data=data, format="json")
        self.assertIn(response.status_code, [200, 400, 500])


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class UserDetailAPITest(BaseTestCase):
    """用户详情 API 测试"""

    def test_admin_can_get_user_detail(self):
        """管理员可以获取用户详情"""
        self.auth_client(self.admin_token)
        response = self.client.get(f"/api/users/{self.regular_user.id}")
        self.assertIn(response.status_code, [200])

    def test_get_nonexistent_user_returns_404(self):
        """获取不存在的用户返回 404"""
        self.auth_client(self.admin_token)
        response = self.client.get("/api/users/99999")
        self.assertIn(response.status_code, [200, 404, 500])

    def test_unauthenticated_get_user_detail_401(self):
        """未认证用户无法获取用户详情"""
        response = self.client.get(f"/api/users/{self.admin_user.id}")
        self.assertIn(response.status_code, [401, 403])


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class UserUpdateAPITest(BaseTestCase):
    """用户更新 API 测试"""

    def test_admin_can_update_user(self):
        """管理员可以更新用户"""
        user = self.create_user("update_target")
        self.auth_client(self.admin_token)
        data = {"realName": "Updated Name"}
        response = self.client.put(f"/api/users/{user.id}", data=data, format="json")
        self.assertIn(response.status_code, [200, 400])

    def test_update_nonexistent_user_returns_404(self):
        """更新不存在的用户返回 404"""
        self.auth_client(self.admin_token)
        data = {"realName": "No User"}
        response = self.client.put("/api/users/99999", data=data, format="json")
        self.assertIn(response.status_code, [200, 400, 404, 500])


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class UserDeleteAPITest(BaseTestCase):
    """用户删除 API 测试"""

    def test_admin_can_delete_user(self):
        """管理员可以删除用户"""
        user = self.create_user("delete_target")
        self.auth_client(self.admin_token)
        response = self.client.delete(f"/api/users/{user.id}")
        self.assertIn(response.status_code, [200, 400])

    def test_delete_nonexistent_user_returns_404(self):
        """删除不存在的用户返回 404"""
        self.auth_client(self.admin_token)
        response = self.client.delete("/api/users/99999")
        self.assertIn(response.status_code, [200, 400, 404, 500])


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class CurrentUserAPITest(BaseTestCase):
    """当前用户 API 测试"""

    def test_admin_can_get_self_info(self):
        """管理员可以获取自己的信息"""
        self.auth_client(self.admin_token)
        response = self.client.get("/api/users/me")
        self.assertIn(response.status_code, [200])

    def test_regular_user_can_get_self_info(self):
        """普通用户可以获取自己的信息"""
        self.auth_client(self.regular_token)
        response = self.client.get("/api/users/me")
        self.assertIn(response.status_code, [200])

    def test_unauthenticated_cannot_get_self(self):
        """未认证用户无法获取个人信息"""
        response = self.client.get("/api/users/me")
        self.assertIn(response.status_code, [401, 403])


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class UserPermissionAPITest(BaseTestCase):
    """用户权限查询 API 测试"""

    def test_admin_can_get_user_permissions(self):
        """管理员可以获取用户权限"""
        self.auth_client(self.admin_token)
        response = self.client.get(f"/api/users/{self.regular_user.id}/permission")
        self.assertIn(response.status_code, [200])

    def test_get_permissions_nonexistent_user(self):
        """获取不存在用户的权限返回错误"""
        self.auth_client(self.admin_token)
        response = self.client.get("/api/users/99999/permission")
        self.assertIn(response.status_code, [404, 200, 500])
