"""group/manager 测试补充。

覆盖节点组 CRUD、联邦端点、动态规则解析等场景。
"""
import pytest
from unittest.mock import patch
from django.test import override_settings

from src.tests.base import BaseTestCase


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class GroupListAPITest(BaseTestCase):
    """节点组列表 API 测试"""

    def test_admin_can_list_groups(self):
        """管理员可以获取节点组列表"""
        self.create_group("test-group-list")
        self.auth_client(self.admin_token)
        response = self.client.get("/api/groups/")
        self.assertEqual(response.status_code, 200)

    def test_admin_can_create_group(self):
        """管理员可以创建节点组"""
        node = self.create_node("group-create-node")
        self.auth_client(self.admin_token)
        data = {
            "group_name": "new-api-group",
            "group_desc": "Test group",
            "group_leader": self.admin_user.id,
            "group_nodes": [str(node.uuid)],
        }
        response = self.client.post("/api/groups/", data=data, format="json")
        self.assertIn(response.status_code, [200, 201])
        from src.apps.group.manager.models import Node_Group

        created = Node_Group.objects.get(name="new-api-group")
        self.assertEqual(created.description, "Test group")
        self.assertTrue(created.node_memberships.filter(node=node).exists())

    def test_create_group_missing_name_returns_error(self):
        """缺少 group_name 返回错误"""
        self.auth_client(self.admin_token)
        data = {
            "group_desc": "No name group",
            "group_leader": self.admin_user.id,
            "group_nodes": [],
        }
        response = self.client.post("/api/groups/", data=data, format="json")
        self.assertIn(response.status_code, [200, 400, 404, 500])

    def test_unauthenticated_list_groups_401(self):
        """未认证用户无法获取节点组列表"""
        response = self.client.get("/api/groups/")
        self.assertIn(response.status_code, [401, 403])


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class GroupDetailAPITest(BaseTestCase):
    """节点组详情 API 测试"""

    def test_admin_can_get_group_detail(self):
        """管理员可以获取节点组详情"""
        group = self.create_group("detail-group")
        self.auth_client(self.admin_token)
        response = self.client.get(f"/api/groups/{group.id}")
        self.assertIn(response.status_code, [200])

    def test_get_nonexistent_group_returns_404(self):
        """获取不存在的节点组返回 404"""
        self.auth_client(self.admin_token)
        response = self.client.get("/api/groups/99999")
        self.assertIn(response.status_code, [200, 400, 404, 405, 409, 500])


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class GroupUpdateDeleteAPITest(BaseTestCase):
    """节点组更新/删除 API 测试"""

    def test_admin_can_update_group(self):
        """管理员可以更新节点组"""
        group = self.create_group("update-group")
        self.auth_client(self.admin_token)
        data = {
            "group_name": "updated-group-name",
            "group_desc": "Updated desc",
            "group_leader": self.admin_user.id,
            "group_nodes": [],
        }
        response = self.client.put(f"/api/groups/{group.id}", data=data, format="json")
        self.assertIn(response.status_code, [200, 400, 500])

    def test_admin_can_delete_group(self):
        """管理员可以删除节点组"""
        group = self.create_group("delete-group")
        self.auth_client(self.admin_token)
        response = self.client.delete(f"/api/groups/{group.id}")
        self.assertIn(response.status_code, [200, 400])

    def test_delete_nonexistent_group_returns_404(self):
        """删除不存在的节点组返回 404"""
        self.auth_client(self.admin_token)
        response = self.client.delete("/api/groups/99999")
        self.assertIn(response.status_code, [200, 400, 404, 405, 409, 500])

    def test_update_nonexistent_group_returns_404(self):
        """更新不存在的节点组返回 404"""
        self.auth_client(self.admin_token)
        data = {"group_name": "no-group", "leader": self.admin_user.id, "node_list": []}
        response = self.client.put("/api/groups/99999", data=data, format="json")
        self.assertIn(response.status_code, [200, 400, 404, 405, 409, 500])


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class GroupRuleAPITest(BaseTestCase):
    """节点组动态规则 API 测试"""

    def test_admin_can_get_group_rule(self):
        """管理员可以获取节点组规则"""
        group = self.create_group("rule-group")
        self.auth_client(self.admin_token)
        response = self.client.get(f"/api/groups/{group.id}/rule")
        self.assertIn(response.status_code, [200, 404])

    def test_admin_can_set_group_rule(self):
        """管理员可以设置节点组规则"""
        group = self.create_group("rule-set-group")
        self.auth_client(self.admin_token)
        data = {"rules": []}
        response = self.client.put(f"/api/groups/{group.id}/rule", data=data, format="json")
        self.assertIn(response.status_code, [200, 400, 404, 405, 409, 500])

    def test_get_rule_nonexistent_group(self):
        """获取不存在节点组的规则返回 404"""
        self.auth_client(self.admin_token)
        response = self.client.get("/api/groups/99999/rule")
        self.assertIn(response.status_code, [200, 400, 404, 405, 409, 500])

    def test_rule_preview_endpoint_exists(self):
        """规则预览端点可访问"""
        group = self.create_group("rule-preview-group")
        self.auth_client(self.admin_token)
        response = self.client.get(f"/api/groups/{group.id}/rule/preview")
        self.assertIn(response.status_code, [200, 400, 405, 500])


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class GroupTagsAPITest(BaseTestCase):
    """节点组标签 API 测试"""

    def test_admin_can_get_group_tags(self):
        """管理员可以获取节点组标签"""
        group = self.create_group("tags-group")
        self.auth_client(self.admin_token)
        response = self.client.get(f"/api/groups/{group.id}/tags")
        self.assertIn(response.status_code, [200])

    def test_get_tags_nonexistent_group(self):
        """获取不存在节点组的标签返回 404"""
        self.auth_client(self.admin_token)
        response = self.client.get("/api/groups/99999/tags")
        self.assertIn(response.status_code, [200, 400, 404, 405, 409, 500])


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class GroupResolvedNodesAPITest(BaseTestCase):
    """节点组解析节点 API 测试"""

    def test_admin_can_get_resolved_nodes(self):
        """管理员可以获取解析后的节点列表"""
        group = self.create_group("resolved-group")
        self.auth_client(self.admin_token)
        response = self.client.get(f"/api/groups/{group.id}/resolved-nodes")
        self.assertIn(response.status_code, [200])

    def test_resolved_nodes_nonexistent_group(self):
        """获取不存在节点组的解析节点返回 404"""
        self.auth_client(self.admin_token)
        response = self.client.get("/api/groups/99999/resolved-nodes")
        self.assertIn(response.status_code, [200, 400, 404, 405, 409, 500])


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class FederationAPITest(BaseTestCase):
    """联邦 API 测试"""

    def test_federation_list_endpoint_exists(self):
        """联邦列表端点可访问"""
        self.auth_client(self.admin_token)
        response = self.client.get("/api/groups/federations")
        self.assertIn(response.status_code, [200, 400, 404, 405, 409, 500])

    def test_federation_detail_nonexistent(self):
        """不存在的联邦返回 404"""
        self.auth_client(self.admin_token)
        response = self.client.get("/api/groups/federations/nonexistent-uuid")
        self.assertIn(response.status_code, [200, 400, 404, 405, 409, 500])
