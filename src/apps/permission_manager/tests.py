"""LP 权限管理模块测试（权限组 CRUD、目录/预设、节点解析与种子覆盖）。"""
from __future__ import annotations

from datetime import timedelta
from unittest.mock import patch

from django.db import IntegrityError, transaction
from django.test import override_settings
from django.utils import timezone

from src.apps.auth.service import invalidate_all
from src.apps.permission_manager.default_roles import DEFAULT_GROUPS
from src.apps.permission_manager.engine import compile_group_snapshot, resolve_permission
from src.apps.permission_manager.models import (
    GroupPermissionNode,
    PermissionCode,
    PermissionGroup,
    UserGroupMembership,
)
from src.tests.base import BaseTestCase
from src.util.jwtUtils import generate_access_token


TEST_SETTINGS = override_settings(
    CACHES={
        "default": {
            "BACKEND": "django.core.cache.backends.locmem.LocMemCache",
        }
    },
    CHANNEL_LAYERS={
        "default": {
            "BACKEND": "channels.layers.InMemoryChannelLayer",
        }
    },
)


class _PermissionTestMixin(BaseTestCase):
    """权限 API 测试公共辅助：令牌、请求封装与操作者账户构造。"""

    def generate_token_for_user(self, user):
        """为指定用户生成访问令牌。

        Args:
            user: 目标用户实例。

        Returns:
            JWT 访问令牌字符串。
        """
        return generate_access_token(user.id, user.userName)

    def _create_group_via_api(self, name="Test Group", *, key="", weight=100, disable=False, nodes=None, token=None):
        """通过 API 创建权限组并返回响应。

        Args:
            name: 权限组名称。
            key: 可选显式组键。
            weight: 权重值。
            disable: 是否禁用。
            nodes: 初始节点列表，为 None 时默认授予 ``node.view``。
            token: 可选认证令牌，缺省使用管理员令牌。

        Returns:
            DRF 测试客户端响应对象。
        """
        payload = {
            "name": name,
            "weight": weight,
            "disable": disable,
            "nodes": [{"node": "node.view", "value": True}] if nodes is None else nodes,
        }
        if key:
            payload["key"] = key
        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {token or self.admin_token}")
        return self.client.post("/api/permissions/groups", payload, format="json")

    def _update_group_via_api(self, group_id, data, token=None):
        """通过 API 更新权限组并返回响应。

        Args:
            group_id: 目标权限组 ID。
            data: 更新请求体字典。
            token: 可选认证令牌，缺省使用管理员令牌。

        Returns:
            DRF 测试客户端响应对象。
        """
        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {token or self.admin_token}")
        return self.client.put(f"/api/permissions/groups/{group_id}", data, format="json")

    def _delete_group_via_api(self, group_id, code=None, *, expected_updated_at=None, token=None):
        """通过 API 删除权限组并返回响应。

        Args:
            group_id: 目标权限组 ID。
            code: 可选 OTP 令牌。
            expected_updated_at: 可选乐观锁时间戳。
            token: 可选认证令牌，缺省使用管理员令牌。

        Returns:
            DRF 测试客户端响应对象。
        """
        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {token or self.admin_token}")
        payload = {}
        if code is not None:
            payload["code"] = code
        if expected_updated_at is not None:
            payload["expectedUpdatedAt"] = expected_updated_at
        return self.client.delete(f"/api/permissions/groups/{group_id}", payload, format="json")

    def _create_manage_user(self):
        """构造仅持有权限管理权限的非超管操作者（组权重 500）。

        Returns:
            新建的非超管操作者用户实例。
        """
        manage_group = PermissionGroup.objects.create(
            key="manage_group",
            name="Manage Group",
            weight=500,
            builtin=False,
        )
        for node in ("permission.manage", "permission.read"):
            GroupPermissionNode.objects.update_or_create(
                group=manage_group,
                node=node,
                context_hash="global",
                defaults={"value": True, "contexts": {}},
            )
        user = self.create_user("manager", permission_group=manage_group)
        invalidate_all()
        return user


@TEST_SETTINGS
class PermissionGroupModelTests(_PermissionTestMixin):
    """权限组与权限码模型的数据库约束测试。"""

    def test_group_creator_is_set_null_when_user_deleted(self):
        """验证删除创建者用户后权限组 ``creator_id`` 置空。"""
        creator = self.create_user("group-creator")
        group = PermissionGroup.objects.create(
            key="creator-null-group",
            name="Creator Null Group",
            creator=creator,
        )

        creator.delete()
        group.refresh_from_db()

        self.assertIsNone(group.creator_id)

    def test_permission_code_is_case_insensitive_unique(self):
        """验证权限编码大小写不敏感唯一约束。"""
        PermissionCode.objects.create(
            code="CaseSensitivePerm",
            module_id="test",
            category_id="test",
            label_key="test.case_sensitive",
        )

        with self.assertRaises(IntegrityError), transaction.atomic():
            PermissionCode.objects.create(
                code="casesensitiveperm",
                module_id="test",
                category_id="test",
                label_key="test.case_sensitive_duplicate",
            )

    def test_group_name_is_case_insensitive_unique(self):
        """验证权限组名称大小写不敏感唯一约束。"""
        PermissionGroup.objects.create(key="case-group", name="Case Group")

        with self.assertRaises(IntegrityError), transaction.atomic():
            PermissionGroup.objects.create(key="case-group-duplicate", name="case group")

    def test_group_key_is_case_insensitive_unique(self):
        """验证权限组键大小写不敏感唯一约束。"""
        PermissionGroup.objects.create(key="case-group-key", name="Case Group Key")

        with self.assertRaises(IntegrityError), transaction.atomic():
            PermissionGroup.objects.create(key="CASE-GROUP-KEY", name="Case Group Key Duplicate")


@TEST_SETTINGS
class PermissionGroupTests(_PermissionTestMixin):
    """权限组 CRUD、乐观锁、OTP 与防提权接口测试。"""

    def setUp(self):
        """初始化基类数据并为测试客户端配置认证凭据。"""
        super().setUp()
        self.auth_client()

    def test_list_groups(self):
        """验证列出权限组接口返回已创建的组。"""
        self.create_permission_group("Alpha Group", permissions=["node.view"])
        self.create_permission_group("Beta Group", permissions=["node.edit"])

        resp = self.client.get("/api/permissions/groups?page=1&pageSize=20")
        data = resp.json()

        self.assertEqual(resp.status_code, 200)
        self.assertEqual(data["status"], 1)
        names = [item["name"] for item in data["data"]["list"]]
        self.assertIn("Alpha Group", names)
        self.assertIn("Beta Group", names)

    def test_list_groups_search(self):
        """验证权限组列表按关键字过滤结果。"""
        self.create_permission_group("NetworkAdmin", permissions=["node.view"])
        self.create_permission_group("NodeViewer", permissions=["node.edit"])

        resp = self.client.get("/api/permissions/groups?page=1&pageSize=20&search=Network")
        data = resp.json()

        self.assertEqual(data["status"], 1)
        names = [item["name"] for item in data["data"]["list"]]
        self.assertIn("NetworkAdmin", names)
        self.assertNotIn("NodeViewer", names)

    def test_list_groups_pagination(self):
        """验证权限组列表分页参数与总数统计。"""
        for index in range(25):
            self.create_permission_group(f"Paginated-{index}", permissions=["node.view"])

        resp = self.client.get("/api/permissions/groups?page=1&pageSize=20")
        data = resp.json()

        self.assertEqual(data["status"], 1)
        self.assertEqual(len(data["data"]["list"]), 20)
        self.assertGreaterEqual(data["data"]["maxPage"], 2)
        self.assertEqual(data["data"]["currentPage"], 1)
        self.assertEqual(data["data"]["total"], PermissionGroup.objects.count())

    def test_list_groups_rejects_invalid_pagination(self):
        """验证非法分页参数被接口拒绝并返回 400。"""
        resp = self.client.get("/api/permissions/groups?page=abc&pageSize=20")
        data = resp.json()

        self.assertEqual(resp.status_code, 400)
        self.assertEqual(data["status"], -1)

    def test_create_group(self):
        """验证正常创建权限组并落库节点与元数据。"""
        resp = self._create_group_via_api(
            name="New Group",
            disable=False,
            nodes=[{"node": "node.view", "value": True}, {"node": "node.edit", "value": True}],
        )
        data = resp.json()

        self.assertEqual(resp.status_code, 200)
        self.assertEqual(data["status"], 1)
        self.assertEqual(self._get_message_text(data), "创建成功")
        group = PermissionGroup.objects.get(name="New Group")
        self.assertEqual(group.key, "new_group")
        self.assertEqual(group.creator_id, self.admin_user.id)
        self.assertEqual(group.weight, 100)
        self.assertEqual(
            set(GroupPermissionNode.objects.filter(group=group).values_list("node", flat=True)),
            {"node.view", "node.edit"},
        )

    def test_create_group_duplicate_name(self):
        """验证重复组名创建请求返回 ``GROUP_EXISTS``。"""
        self.create_permission_group("Existing Group", permissions=["node.view"])

        resp = self._create_group_via_api(name="Existing Group", disable=False)
        data = resp.json()

        self.assertEqual(data["status"], 0)
        self.assertEqual(data["code"], "GROUP_EXISTS")
        self.assertIn("组已存在", self._get_message_text(data))

    def test_create_group_missing_params(self):
        """验证缺少必填参数时创建请求返回 400。"""
        resp = self.client.post("/api/permissions/groups", {}, format="json")
        data = resp.json()

        self.assertEqual(resp.status_code, 400)
        self.assertEqual(data["status"], -1)
        self.assertIn("参数不完整", self._get_message_text(data))

    def test_create_group_rejects_unknown_field(self):
        """验证创建请求包含未知字段时被拒绝并返回 400。"""
        resp = self.client.post(
            "/api/permissions/groups",
            {"name": "Unknown Field Group", "permissions": {"all": True}},
            format="json",
        )

        self.assertEqual(resp.status_code, 400)
        self.assertFalse(PermissionGroup.objects.filter(name="Unknown Field Group").exists())

    def test_create_group_with_all_permission_as_superuser(self):
        """验证超管可创建持有 ``*`` 全局权限的权限组。"""
        resp = self._create_group_via_api(
            name="All Perms Group",
            nodes=[{"node": "*", "value": True}, {"node": "node.view", "value": True}],
        )
        data = resp.json()

        self.assertEqual(data["status"], 1)
        group = PermissionGroup.objects.get(name="All Perms Group")
        self.assertTrue(GroupPermissionNode.objects.filter(group=group, node="*", value=True).exists())
        self.assertTrue(data["data"]["effectivePermissions"]["node.terminal.pivot"]["allowed"])

    def test_create_group_with_all_permission_as_non_superuser(self):
        """验证非超管不能创建持有 ``*`` 全局权限的权限组。"""
        manager_user = self._create_manage_user()
        token = self.generate_token_for_user(manager_user)

        resp = self._create_group_via_api(
            name="All Perms",
            weight=50,
            nodes=[{"node": "*", "value": True}],
            token=token,
        )
        data = resp.json()

        self.assertEqual(resp.status_code, 403)
        self.assertEqual(data["status"], 0)
        self.assertEqual(data["code"], "PERMISSION_ESCALATION_DENIED")
        self.assertIn("超出操作者权限范围", self._get_message_text(data))
        self.assertFalse(PermissionGroup.objects.filter(name="All Perms").exists())

    def test_create_group_with_weight_at_operator_level_is_denied(self):
        """验证非超管不能创建权重不低于自身的权限组。"""
        manager_user = self._create_manage_user()
        token = self.generate_token_for_user(manager_user)

        resp = self._create_group_via_api(name="Peered Group", weight=500, nodes=[], token=token)
        data = resp.json()

        self.assertEqual(resp.status_code, 403)
        self.assertEqual(data["code"], "PERMISSION_ESCALATION_DENIED")
        self.assertIn("高于或等于自身", self._get_message_text(data))
        self.assertFalse(PermissionGroup.objects.filter(name="Peered Group").exists())

    def test_get_group_info(self):
        """验证查询权限组详情返回节点及生效权限。"""
        group = self.create_permission_group("Info Group", permissions=["node.view"])

        resp = self.client.get(f"/api/permissions/groups/{group.id}")
        data = resp.json()

        self.assertEqual(resp.status_code, 200)
        self.assertEqual(data["status"], 1)
        self.assertEqual(data["data"]["name"], "Info Group")
        self.assertEqual(data["data"]["id"], group.id)
        self.assertEqual([item["node"] for item in data["data"]["nodes"]], ["node.view"])
        self.assertTrue(data["data"]["nodes"][0]["value"])
        self.assertTrue(data["data"]["effectivePermissions"]["node.view"]["allowed"])

    def test_get_group_info_not_found(self):
        """验证查询不存在的权限组返回 404。"""
        resp = self.client.get("/api/permissions/groups/99999")
        data = resp.json()

        self.assertEqual(resp.status_code, 404)
        self.assertEqual(data["status"], 0)
        self.assertEqual(data["code"], "NOT_FOUND")
        self.assertIn("组不存在", self._get_message_text(data))

    def test_update_group_name(self):
        """验证更新权限组名称生效。"""
        group = self.create_permission_group("Old Name", permissions=["node.view"])

        resp = self._update_group_via_api(group.id, {"name": "New Name"})
        data = resp.json()

        self.assertEqual(data["status"], 1)
        group.refresh_from_db()
        self.assertEqual(group.name, "New Name")
        self.assertEqual(data["data"]["name"], "New Name")

    def test_update_group_disable(self):
        """验证更新权限组禁用状态生效。"""
        group = self.create_permission_group("Disable Test", permissions=["node.view"])

        resp = self._update_group_via_api(group.id, {"disable": True})
        data = resp.json()

        self.assertEqual(data["status"], 1)
        group.refresh_from_db()
        self.assertTrue(group.disable)

    def test_update_group_nodes(self):
        """验证全量替换权限组节点集合生效。"""
        group = self.create_permission_group("Perms Update", permissions=["node.view"])

        resp = self._update_group_via_api(
            group.id,
            {"nodes": [{"node": "node.edit", "value": True}]},
        )
        data = resp.json()

        self.assertEqual(data["status"], 1)
        self.assertEqual(
            set(GroupPermissionNode.objects.filter(group=group).values_list("node", flat=True)),
            {"node.edit"},
        )

    def test_update_group_rejects_stale_version(self):
        """验证过期乐观锁时间戳触发 409 版本冲突。"""
        group = self.create_permission_group("Versioned Group", permissions=["node.view"])
        stale = (timezone.now() - timedelta(minutes=5)).isoformat()

        resp = self._update_group_via_api(
            group.id,
            {"name": "Versioned Group Renamed", "expectedUpdatedAt": stale},
        )
        data = resp.json()

        self.assertEqual(resp.status_code, 409)
        self.assertEqual(data["code"], "VERSION_CONFLICT")
        group.refresh_from_db()
        self.assertEqual(group.name, "Versioned Group")

    def test_update_group_add_all_permission_as_non_superuser(self):
        """验证非超管不能为权限组添加 ``*`` 全局权限。"""
        manager_user = self._create_manage_user()
        token = self.generate_token_for_user(manager_user)
        target = self._create_group_via_api(
            name="Target",
            weight=50,
            nodes=[{"node": "permission.read", "value": True}],
        ).json()["data"]
        invalidate_all()

        resp = self._update_group_via_api(
            target["id"],
            {"nodes": [{"node": "*", "value": True}]},
            token=token,
        )
        data = resp.json()

        self.assertEqual(resp.status_code, 403)
        self.assertEqual(data["status"], 0)
        self.assertEqual(data["code"], "PERMISSION_ESCALATION_DENIED")
        self.assertIn("超出操作者权限范围", self._get_message_text(data))
        self.assertEqual(
            set(GroupPermissionNode.objects.filter(group_id=target["id"]).values_list("node", flat=True)),
            {"permission.read"},
        )

    def test_update_group_builtin_as_non_superuser_is_denied(self):
        """验证非超管不能修改内置权限组。"""
        manager_user = self._create_manage_user()
        token = self.generate_token_for_user(manager_user)
        builtin_group = PermissionGroup.objects.get(key="admin")

        resp = self._update_group_via_api(builtin_group.id, {"description": "hijack"}, token=token)
        data = resp.json()

        self.assertEqual(resp.status_code, 403)
        self.assertEqual(data["code"], "BUILTIN_IMMUTABLE")

    def test_update_group_of_own_membership_is_denied(self):
        """验证非超管不能修改自身所属的权限组。"""
        manager_user = self._create_manage_user()
        token = self.generate_token_for_user(manager_user)
        own_group = PermissionGroup.objects.create(key="own_secondary", name="Own Secondary", weight=200)
        GroupPermissionNode.objects.update_or_create(
            group=own_group,
            node="node.view",
            context_hash="global",
            defaults={"value": True, "contexts": {}},
        )
        UserGroupMembership.objects.get_or_create(user=manager_user, group=own_group)
        invalidate_all()

        resp = self._update_group_via_api(own_group.id, {"disable": True}, token=token)
        data = resp.json()

        self.assertEqual(resp.status_code, 403)
        self.assertEqual(data["code"], "PERMISSION_ESCALATION_DENIED")
        self.assertIn("自身所属或继承链", self._get_message_text(data))
        own_group.refresh_from_db()
        self.assertFalse(own_group.disable)

    def test_update_group_disable_own_group(self):
        """验证操作者不能禁用自身所在的权限组。"""
        own_group = self.create_permission_group("Own Group", permissions=["node.view"])
        UserGroupMembership.objects.get_or_create(user=self.admin_user, group=own_group)
        invalidate_all()

        resp = self._update_group_via_api(own_group.id, {"disable": True})
        data = resp.json()

        self.assertEqual(data["status"], 0)
        self.assertIn("无法禁用自身所在的权限组", self._get_message_text(data))
        own_group.refresh_from_db()
        self.assertFalse(own_group.disable)

    def test_update_super_admin_group_is_immutable(self):
        """验证内置 ``super_admin`` 权限组不可修改。"""
        super_admin_group = PermissionGroup.objects.get(key="super_admin")

        resp = self._update_group_via_api(super_admin_group.id, {"name": "Renamed Super Admin"})
        data = resp.json()

        self.assertEqual(resp.status_code, 403)
        self.assertEqual(data["code"], "BUILTIN_IMMUTABLE")
        super_admin_group.refresh_from_db()
        self.assertEqual(super_admin_group.name, "超级管理员(super_admin)")

    @patch("src.apps.permission_manager.api.permission.verify_otp_for_request", return_value=True)
    def test_delete_group_missing_otp_code(self, mock_verify):
        """验证删除权限组缺少 OTP 令牌时被拒绝。

        Args:
            mock_verify: 模拟的 OTP 校验函数。
        """
        group = self.create_permission_group("Delete Me", permissions=["node.view"])

        resp = self._delete_group_via_api(group.id)
        data = resp.json()

        self.assertEqual(data["status"], 0)
        self.assertIn("缺少二次验证令牌", self._get_message_text(data))
        mock_verify.assert_not_called()
        self.assertTrue(PermissionGroup.objects.filter(id=group.id).exists())

    @patch("src.apps.permission_manager.api.permission.verify_otp_for_request", return_value=True)
    def test_delete_group_requires_otp(self, mock_verify):
        """验证携带有效 OTP 令牌时成功删除权限组。

        Args:
            mock_verify: 模拟的 OTP 校验函数。
        """
        group = self.create_permission_group("Otp Delete", permissions=["node.view"])

        resp = self._delete_group_via_api(group.id, code="123456")
        data = resp.json()

        self.assertEqual(data["status"], 1)
        self.assertFalse(PermissionGroup.objects.filter(id=group.id).exists())
        mock_verify.assert_called_once()

    @patch("src.apps.permission_manager.api.permission.verify_otp_for_request", return_value=False)
    def test_delete_group_rejects_invalid_otp(self, mock_verify):
        """验证携带无效 OTP 令牌时删除权限组被拒绝。

        Args:
            mock_verify: 模拟的 OTP 校验函数。
        """
        group = self.create_permission_group("Otp Rejected", permissions=["node.view"])

        resp = self._delete_group_via_api(group.id, code="000000")
        data = resp.json()

        self.assertEqual(data["status"], 0)
        self.assertIn("操作验证失败", self._get_message_text(data))
        mock_verify.assert_called_once()
        self.assertTrue(PermissionGroup.objects.filter(id=group.id).exists())

    @patch("src.apps.permission_manager.api.permission.verify_otp_for_request", return_value=True)
    def test_delete_group_in_use(self, mock_verify):
        """验证仍有成员使用的权限组禁止删除。

        Args:
            mock_verify: 模拟的 OTP 校验函数。
        """
        group = self.create_permission_group("In Use Group", permissions=["node.view"])
        self.create_user("groupmember", permission_group=group)

        resp = self._delete_group_via_api(group.id, code="123456")
        data = resp.json()

        self.assertEqual(data["status"], 0)
        self.assertEqual(data["code"], "GROUP_IN_USE")
        self.assertIn("仍有成员使用", self._get_message_text(data))
        self.assertTrue(PermissionGroup.objects.filter(id=group.id).exists())
        mock_verify.assert_called_once()

    @patch("src.apps.permission_manager.api.permission.verify_otp_for_request", return_value=True)
    def test_delete_group_inherited_by_other_group(self, mock_verify):
        """验证被其他组继承的权限组禁止删除。

        Args:
            mock_verify: 模拟的 OTP 校验函数。
        """
        parent = self.create_permission_group("Parent Group", permissions=["node.view"])
        child = self.create_permission_group("Child Group", permissions=["node.edit"])
        resp = self.client.put(
            f"/api/permissions/groups/{child.id}",
            {"parents": [{"parentId": parent.id}]},
            format="json",
        )
        self.assertEqual(resp.json()["status"], 1)

        resp = self._delete_group_via_api(parent.id, code="123456")
        data = resp.json()

        self.assertEqual(data["status"], 0)
        self.assertEqual(data["code"], "GROUP_IN_USE")
        self.assertIn("被其他组继承", self._get_message_text(data))
        self.assertTrue(PermissionGroup.objects.filter(id=parent.id).exists())

    @patch("src.apps.permission_manager.api.permission.verify_otp_for_request", return_value=True)
    def test_delete_builtin_group_protected(self, mock_verify):
        """验证内置权限组受到删除保护。

        Args:
            mock_verify: 模拟的 OTP 校验函数。
        """
        group = PermissionGroup.objects.get(key="super_admin")

        resp = self._delete_group_via_api(group.id, code="123456")
        data = resp.json()

        self.assertEqual(data["status"], 0)
        self.assertEqual(data["code"], "BUILTIN_IMMUTABLE")
        self.assertIn("不允许删除内置权限组", self._get_message_text(data))
        self.assertTrue(PermissionGroup.objects.filter(id=group.id).exists())
        mock_verify.assert_called_once()

    @patch("src.apps.permission_manager.api.permission.verify_otp_for_request", return_value=True)
    def test_delete_group_exceeding_operator_ceiling(self, mock_verify):
        """验证非超管不能删除超出自身天花板的高权重权限组。

        Args:
            mock_verify: 模拟的 OTP 校验函数。
        """
        manager_user = self._create_manage_user()
        token = self.generate_token_for_user(manager_user)
        high_group = self._create_group_via_api(name="High Group", weight=900, nodes=[]).json()["data"]
        invalidate_all()

        resp = self._delete_group_via_api(high_group["id"], code="123456", token=token)
        data = resp.json()

        self.assertEqual(resp.status_code, 403)
        self.assertEqual(data["status"], 0)
        self.assertEqual(data["code"], "PERMISSION_ESCALATION_DENIED")
        self.assertIn("无权删除", self._get_message_text(data))
        self.assertTrue(PermissionGroup.objects.filter(id=high_group["id"]).exists())

    @patch("src.apps.permission_manager.api.permission.verify_otp_for_request", return_value=True)
    def test_delete_group_success(self, mock_verify):
        """验证满足条件时成功删除自定义权限组。

        Args:
            mock_verify: 模拟的 OTP 校验函数。
        """
        group = self.create_permission_group("Delete Success", permissions=["node.view"])

        resp = self._delete_group_via_api(group.id, code="123456")
        data = resp.json()

        self.assertEqual(data["status"], 1)
        self.assertFalse(PermissionGroup.objects.filter(id=group.id).exists())
        mock_verify.assert_called_once()


@TEST_SETTINGS
class PermissionListTests(_PermissionTestMixin):
    """权限目录、上下文与预设列表接口测试。"""

    def setUp(self):
        """初始化基类数据并为测试客户端配置认证凭据。"""
        super().setUp()
        self.auth_client()

    def test_get_all_permissions_no_auth(self):
        """验证未认证请求无法访问权限目录接口。"""
        self.client.credentials()
        resp = self.client.get("/api/permissions/catalog")

        self.assertIn(resp.status_code, [401, 403])

    def test_get_all_permissions(self):
        """验证权限目录接口返回启用中的权限码及其元数据。"""
        code = PermissionCode.objects.update_or_create(
            code="test.permission.list",
            defaults={
                "module_id": "test_module",
                "category_id": "test",
                "label_key": "test.permission.list",
                "description_key": "test.permission.list.desc",
                "risk_level": "read",
                "active": True,
            },
        )[0]
        invalidate_all()

        resp = self.client.get("/api/permissions/catalog")
        data = resp.json()

        self.assertEqual(resp.status_code, 200)
        self.assertEqual(data["status"], 1)
        items = {item["code"]: item for item in data["data"]["items"]}
        self.assertIn(code.code, items)
        self.assertEqual(items[code.code]["labelKey"], code.label_key)
        self.assertEqual(items[code.code]["riskLevel"], "read")

    def test_get_permission_contexts(self):
        """验证上下文接口返回已注册的权限上下文列表。"""
        resp = self.client.get("/api/permissions/contexts")
        data = resp.json()

        self.assertEqual(resp.status_code, 200)
        self.assertEqual(data["status"], 1)
        self.assertTrue(data["data"]["items"])

    def test_get_permission_presets_no_auth(self):
        """验证未登录用户不能读取权限组预设。"""
        self.client.credentials()
        resp = self.client.get("/api/permissions/presets")

        self.assertIn(resp.status_code, [401, 403])

    def test_get_permission_presets_requires_manage_role_permission(self):
        """验证没有权限管理权限的用户不能读取权限组预设。"""
        user = self.create_user("preset-denied", permission_group=self.create_permission_group("Preset Denied"))

        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {self.generate_token_for_user(user)}")
        resp = self.client.get("/api/permissions/presets")

        self.assertIn(resp.status_code, [401, 403])

    def test_get_permission_presets_includes_registered_plugin_presets(self):
        """验证权限预设接口聚合核心模块与插件清单注册项，并按目录展开权限码。"""
        from src.apps.plugin.models import Plugin

        for code, module_id, risk_level in (
            ("plugin.develop", "plugin", "admin"),
            ("plugin.sample-extension.project.read", "sample-extension", "read"),
        ):
            PermissionCode.objects.update_or_create(
                code=code,
                defaults={
                    "module_id": module_id,
                    "category_id": "plugins",
                    "label_key": code,
                    "risk_level": risk_level,
                    "active": True,
                },
            )
        Plugin.objects.update_or_create(
            name="sample-extension",
            defaults={
                "version": "0.1.0",
                "author": "Tenon",
                "description": "Sample extension",
                "manifest": {
                    "permission_presets": [
                        {
                            "key": "viewer",
                            "title": {"zh-CN": "示例观察者", "en": "Sample Observer"},
                            "permissions": ["project.read"],
                            "order": 30,
                        }
                    ]
                },
                "status": "enabled",
                "validation_status": "valid",
                "directory_name": "sample-extension",
            },
        )
        invalidate_all()

        resp = self.client.get("/api/permissions/presets")
        data = resp.json()

        self.assertEqual(resp.status_code, 200)
        self.assertEqual(data["status"], 1)
        presets = {item["key"]: item for item in data["data"]}
        self.assertIn("system.read_only", presets)
        self.assertIn("plugin.developer", presets)
        self.assertIn("plugin.sample-extension.viewer", presets)
        self.assertIn("node.view", presets["system.read_only"]["codes"])
        self.assertNotIn("node.terminal.connect", presets["system.read_only"]["codes"])
        self.assertEqual(presets["plugin.developer"]["codes"], ["plugin.develop"])
        self.assertEqual(
            presets["plugin.sample-extension.viewer"]["codes"],
            ["plugin.sample-extension.project.read"],
        )


@TEST_SETTINGS
class PermissionNodeResolutionTests(BaseTestCase):
    """校验权限组节点的解析结果（精确、通配、否定、继承、上下文与过期）。"""

    def setUp(self):
        """初始化基类数据并清空权限缓存。"""
        super().setUp()
        invalidate_all()

    def _group(self, key, *, name=None, nodes=(), weight=100):
        """创建带指定节点的测试权限组并刷新缓存。

        Args:
            key: 权限组唯一键。
            name: 可选显示名称，缺省由 ``key`` 首字母大写生成。
            nodes: ``(node, value)`` 二元组序列。
            weight: 权重值。

        Returns:
            新建的 ``PermissionGroup`` 实例。
        """
        group = PermissionGroup.objects.create(key=key, name=name or key.title(), weight=weight)
        for node, value in nodes:
            GroupPermissionNode.objects.update_or_create(
                group=group,
                node=node,
                context_hash="global",
                defaults={"value": value, "contexts": {}},
            )
        invalidate_all()
        return group

    def test_check_group_permission_single_node(self):
        """验证单个精确权限节点的命中与未命中判定。"""
        group = self._group("perm-test-1", nodes=(("node.view", True),))
        snapshot = compile_group_snapshot(group.id)

        self.assertTrue(resolve_permission(snapshot, "node.view").allowed)
        self.assertFalse(resolve_permission(snapshot, "node.remote_desktop").allowed)

    def test_wildcard_node_covers_subtree(self):
        """验证子树通配符节点覆盖下级全部权限码。"""
        group = self._group("perm-test-wildcard", nodes=(("node.*", True),))
        snapshot = compile_group_snapshot(group.id)

        self.assertTrue(resolve_permission(snapshot, "node.view").allowed)
        self.assertTrue(resolve_permission(snapshot, "node.terminal.connect").allowed)

    def test_negative_node_overrides_wildcard(self):
        """验证显式否定节点优先于通配符允许规则。"""
        group = self._group(
            "perm-test-negative",
            nodes=(("node.*", True), ("node.terminal.pivot", False)),
        )
        snapshot = compile_group_snapshot(group.id)

        self.assertTrue(resolve_permission(snapshot, "node.terminal.connect").allowed)
        decision = resolve_permission(snapshot, "node.terminal.pivot")
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.matched_rule.node, "node.terminal.pivot")

    def test_inherited_parent_nodes_are_effective(self):
        """验证子组继承的父组节点在快照中生效。"""
        parent = self._group("perm-test-parent", nodes=(("node.view", True),))
        child = self._group("perm-test-child", nodes=(("node.edit", True),))
        child.parent_links.create(parent=parent, contexts={})
        invalidate_all()

        snapshot = compile_group_snapshot(child.id)

        self.assertTrue(resolve_permission(snapshot, "node.view").allowed)
        self.assertTrue(resolve_permission(snapshot, "node.edit").allowed)
        self.assertEqual(PermissionGroup.objects.get(key="perm-test-child").parent_links.count(), 1)

    def test_context_scoped_node_requires_matching_context(self):
        """验证带上下文限定的节点仅在匹配上下文中生效。"""
        group = self._group("perm-test-context")
        target_context = {"node_group": "42"}
        GroupPermissionNode.objects.create(
            group=group,
            node="node.docker.read",
            value=True,
            contexts=target_context,
        )
        invalidate_all()

        snapshot = compile_group_snapshot(group.id)

        self.assertTrue(resolve_permission(snapshot, "node.docker.read", target_context).allowed)
        self.assertFalse(resolve_permission(snapshot, "node.docker.read", {"node_group": "43"}).allowed)
        self.assertFalse(resolve_permission(snapshot, "node.docker.read").allowed)

    def test_expired_node_is_ignored(self):
        """验证已过期的权限组节点被忽略。"""
        group = self._group("perm-test-expired")
        GroupPermissionNode.objects.create(
            group=group,
            node="node.view",
            value=True,
            expires_at=timezone.now() - timedelta(minutes=5),
        )
        invalidate_all()

        snapshot = compile_group_snapshot(group.id)

        self.assertFalse(resolve_permission(snapshot, "node.view").allowed)


@TEST_SETTINGS
class PermissionSeedCoverageTests(BaseTestCase):
    """校验运行时判权使用的权限码都在 manifest 中声明、能被种子同步写入并默认授予。

    这些码此前只出现在 ``util/permissions.py`` 常量与 ``@api_permission`` 装饰器中，
    没有任何 ``PermissionSpec`` 声明，导致新部署时 ``PermissionCode`` 表中不存在对应行，
    非超级管理员永远无法被授予终端与集群命令权限。
    """

    RUNTIME_GUARDED_CODES = (
        "node.terminal.connect",
        "node.terminal.pivot",
        "cluster.command.read",
        "cluster.command.execute",
    )

    def test_runtime_guarded_codes_are_declared_in_manifests(self):
        """验证运行时鉴权码均已在对应模块 manifest 中声明。"""
        from src.apps.core.modules.registry import ModuleManifestRegistry

        declared = ModuleManifestRegistry().permission_codes()
        for code in self.RUNTIME_GUARDED_CODES:
            with self.subTest(code=code):
                self.assertIn(code, declared, f"权限码 {code} 未在任一 manifest 中声明")

    def test_seed_writes_runtime_guarded_codes(self):
        """验证播种服务可将运行时鉴权码写入 ``PermissionCode`` 表。"""
        from src.apps.permission_manager.services import PermissionSeedService

        PermissionCode.objects.filter(code__in=self.RUNTIME_GUARDED_CODES).delete()
        PermissionSeedService().sync_tables(apply_default_groups=True)

        seeded = set(
            PermissionCode.objects.filter(code__in=self.RUNTIME_GUARDED_CODES).values_list("code", flat=True)
        )
        self.assertEqual(seeded, set(self.RUNTIME_GUARDED_CODES))

        metadata = {
            row.code: (row.module_id, row.category_id, row.risk_level)
            for row in PermissionCode.objects.filter(code__in=self.RUNTIME_GUARDED_CODES)
        }
        self.assertEqual(metadata["node.terminal.connect"], ("node_manager", "nodes.control", "danger"))
        self.assertEqual(metadata["node.terminal.pivot"], ("node_manager", "nodes.control", "danger"))
        self.assertEqual(metadata["cluster.command.read"], ("command_execution", "cluster_action", "read"))
        self.assertEqual(metadata["cluster.command.execute"], ("command_execution", "cluster_action", "danger"))

    def test_seed_assigns_default_groups_for_runtime_guarded_codes(self):
        """验证播种服务按默认蓝图向各内置组分配运行时鉴权码。"""
        from src.apps.permission_manager.services import PermissionSeedService

        PermissionCode.objects.filter(code__in=self.RUNTIME_GUARDED_CODES).delete()
        PermissionSeedService().sync_tables(apply_default_groups=True)
        invalidate_all()

        def held(group_key: str) -> dict[str, bool]:
            """读取指定权限组持有的直接节点值映射。

            Args:
                group_key: 权限组唯一键。

            Returns:
                节点表达式到允许布尔值的映射字典。
            """
            group = PermissionGroup.objects.get(key=group_key)
            return dict(GroupPermissionNode.objects.filter(group=group).values_list("node", "value"))

        self.assertEqual(held("super_admin"), {"*": True})
        self.assertEqual(
            set(PermissionGroup.objects.filter(builtin=True).values_list("key", flat=True)),
            {blueprint.key for blueprint in DEFAULT_GROUPS},
        )

        admin_nodes = held("admin")
        self.assertTrue(admin_nodes["node.*"])
        # 跳板与维护保护只授超级管理员
        self.assertFalse(admin_nodes["node.terminal.pivot"])
        self.assertTrue(admin_nodes["cluster.*"])

        operator_nodes = held("operator")
        self.assertTrue(operator_nodes["cluster.command.read"])
        self.assertNotIn("cluster.command.execute", operator_nodes)

        user_nodes = held("user")
        self.assertNotIn("cluster.command.read", user_nodes)
        self.assertNotIn("node.terminal.connect", user_nodes)

        admin_snapshot = compile_group_snapshot(PermissionGroup.objects.get(key="admin").id)
        self.assertTrue(resolve_permission(admin_snapshot, "node.terminal.connect").allowed)
        self.assertFalse(resolve_permission(admin_snapshot, "node.terminal.pivot").allowed)
        self.assertTrue(resolve_permission(admin_snapshot, "cluster.command.execute").allowed)

        operator_snapshot = compile_group_snapshot(PermissionGroup.objects.get(key="operator").id)
        self.assertTrue(resolve_permission(operator_snapshot, "cluster.command.read").allowed)
        self.assertFalse(resolve_permission(operator_snapshot, "cluster.command.execute").allowed)

        user_snapshot = compile_group_snapshot(PermissionGroup.objects.get(key="user").id)
        self.assertTrue(resolve_permission(user_snapshot, "node.view").allowed)
        self.assertFalse(resolve_permission(user_snapshot, "node.terminal.connect").allowed)

    def test_startup_sync_restores_new_codes_on_existing_install(self):
        """已安装环境执行启动同步时，应补齐 manifest 新增的权限码。

        历史上初始化逻辑只在 PermissionCode 表为空时才同步权限，
        导致升级后新增的权限码永远无法授予。
        """
        from src.apps.install.services.system_sync import sync_system_state
        from src.apps.permission_manager.services import PermissionSeedService
        from src.apps.setting.models import Settings

        PermissionSeedService().sync_tables(apply_default_groups=False)
        PermissionCode.objects.filter(code__in=self.RUNTIME_GUARDED_CODES).delete()
        self.assertEqual(PermissionCode.objects.filter(code__in=self.RUNTIME_GUARDED_CODES).count(), 0)
        website_url_before = Settings.objects.filter(key="base.website_url").first()

        with patch(
            "src.apps.plugin.core.manager.plugin_manager.sync_plugin_manifests",
            return_value=[],
        ):
            sync_system_state()

        self.assertEqual(
            PermissionCode.objects.filter(code__in=self.RUNTIME_GUARDED_CODES).count(),
            len(self.RUNTIME_GUARDED_CODES),
        )
        website_url_after = Settings.objects.filter(key="base.website_url").first()
        if website_url_before and website_url_after:
            self.assertEqual(website_url_before.value, website_url_after.value)

    def test_sync_deactivates_legacy_flat_permission_rows(self):
        """旧版扁平权限目录行在启动同步后失活，不再出现在权限树。

        这些目录行由 0009 迁移从旧 ``Permission_Item`` 复制而来，授权已由
        legacy_mapping 映射为点分节点；继续 active 只会给角色编辑器制造无法生效的伪权限。
        """
        from src.apps.permission_manager.services import PermissionSeedService

        PermissionCode.objects.update_or_create(
            code="killNodeProcess",
            defaults={
                "module_id": "legacy",
                "category_id": "legacy",
                "label_key": "killNodeProcess",
                "description_key": "",
                "risk_level": "read",
                "active": True,
            },
        )
        PermissionCode.objects.update_or_create(
            code="node.process.kill",
            defaults={
                "module_id": "node_manager",
                "category_id": "nodes.control",
                "label_key": "permission.node.process.kill",
                "description_key": "permission.node.process.kill.desc",
                "risk_level": "danger",
                "active": True,
            },
        )

        PermissionSeedService().sync_tables(apply_default_groups=False)

        self.assertFalse(PermissionCode.objects.get(code="killNodeProcess").active)
        self.assertTrue(PermissionCode.objects.get(code="node.process.kill").active)
