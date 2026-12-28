"""用户管理与角色管理增强接口的契约与安全边界测试。"""
from __future__ import annotations

import uuid
from unittest.mock import patch

from src.apps.auth.models import UserLoginDevice
from src.apps.permission_manager.models import PermissionGroup, UserGroupMembership, compute_context_hash
from src.tests.base import BaseTestCase
from src.util.jwtUtils import generate_access_token


class UserListFiltersAndMetadataTests(BaseTestCase):
    """验证用户列表筛选、排序、总数及二次验证元信息字段。"""

    def test_list_users_supports_status_group_sort_and_total(self) -> None:
        """验证用户列表支持状态与权限组筛选、排序及元信息返回。"""
        self.auth_client()
        custom_group = self.create_permission_group("ops_filter_role", permissions=["node.view"])
        active_u = self.create_user("alpha_ops", email="alpha_ops@example.com", permission_group=custom_group)
        disabled_u = self.create_user("zeta_disabled", email="zeta_disabled@example.com", permission_group=custom_group)
        disabled_u.disable = True
        disabled_u.save(update_fields=["disable"])

        resp_enabled = self.client.get(
            f"/api/users/?status=enabled&groupId={custom_group.id}&sortBy=userName&sortOrder=asc"
        )
        self.assertEqual(resp_enabled.status_code, 200)
        payload = resp_enabled.json()["data"]
        self.assertEqual(payload["total"], 1)
        self.assertEqual([u["userName"] for u in payload["list"]], [active_u.userName])
        self.assertIn("enable2FA", payload["list"][0])
        self.assertIn("twoFactorMethodNames", payload["list"][0])
        self.assertIn("isNewUser", payload["list"][0])

        resp_disabled = self.client.get(f"/api/users/?status=disabled&groupId={custom_group.id}")
        self.assertEqual(resp_disabled.status_code, 200)
        disabled_payload = resp_disabled.json()["data"]
        self.assertEqual(disabled_payload["total"], 1)
        self.assertEqual([u["userName"] for u in disabled_payload["list"]], [disabled_u.userName])

    def test_list_users_exposes_two_factor_methods(self) -> None:
        """验证用户列表与详情接口正确返回已绑定的二次验证方式名称。"""
        self.auth_client()
        target = self.create_user("twofa_listed", email="twofa_listed@example.com")

        def fake_batch(users):
            """为批量用户返回模拟的二次验证方式元信息。

            Args:
                users: 待映射的用户实例可迭代对象。

            Returns:
                用户 ID 到模拟方式列表的映射字典。
            """
            return {u.id: ([{"id": "totp", "name": "TOTP"}] if u.id == target.id else []) for u in users}

        def fake_methods(u):
            """为单个用户返回模拟的二次验证方式元信息。

            Args:
                u: 待查询的用户实例。

            Returns:
                目标用户返回模拟方式字典列表，其余返回空列表。
            """
            if u.id == target.id:
                return [{"id": "totp", "name": "TOTP"}]
            return []

        with patch("src.apps.user_manager.api.user_manager.users_two_factor_methods_batch", side_effect=fake_batch), \
                patch("src.apps.user_manager.api.user_manager.user_two_factor_methods", side_effect=fake_methods):
            resp = self.client.get(f"/api/users/?search={target.userName}")
            self.assertEqual(resp.status_code, 200)
            row = resp.json()["data"]["list"][0]
            self.assertTrue(row["enable2FA"])
            self.assertEqual(row["twoFactorMethodNames"], ["TOTP"])

            detail_resp = self.client.get(f"/api/users/{target.id}")
            self.assertEqual(detail_resp.status_code, 200)
            detail = detail_resp.json()["data"]
            self.assertTrue(detail["enable2FA"])
            self.assertEqual(detail["twoFactorMethodNames"], ["TOTP"])

    def test_list_users_last_login_desc_places_nulls_last_and_rejects_unknown_params(self) -> None:
        """验证按最近登录时间降序排列时将空值置后并拒绝非法参数。"""
        from datetime import timedelta
        from django.utils import timezone
        from src.apps.user_manager.models import User

        self.auth_client()
        now = timezone.now()
        never_user = self.create_user("sort_never_u", email="sort_never@example.com")
        User.objects.filter(id=never_user.id).update(lastLoginTime=None)

        recent_user = self.create_user("sort_recent_u", email="sort_recent@example.com")
        User.objects.filter(id=recent_user.id).update(lastLoginTime=now)

        older_user = self.create_user("sort_older_u", email="sort_older@example.com")
        User.objects.filter(id=older_user.id).update(lastLoginTime=now - timedelta(days=2))

        resp = self.client.get("/api/users/?search=sort_&sortBy=lastLoginTime&sortOrder=desc")
        self.assertEqual(resp.status_code, 200)
        names = [item["userName"] for item in resp.json()["data"]["list"]]
        self.assertEqual(names, ["sort_recent_u", "sort_older_u", "sort_never_u"])

        bad_resp = self.client.get("/api/users/?unexpectedParam=1")
        self.assertEqual(bad_resp.status_code, 400)

        bad_size = self.client.get("/api/users/?pageSize=999999")
        self.assertEqual(bad_size.status_code, 400)

    def test_list_users_group_filter_excludes_disabled_group_and_expired_membership(self) -> None:
        """验证按权限组筛选时排除禁用组与已过期成员关系。"""
        from datetime import timedelta
        from django.utils import timezone

        self.auth_client()
        disabled_group = self.create_permission_group("disabled_filter_role", permissions=["node.view"])
        disabled_group.disable = True
        disabled_group.save(update_fields=["disable"])
        u1 = self.create_user("disabled_grp_u", email="disabled_grp_u@example.com", permission_group=disabled_group)

        resp_disabled_grp = self.client.get(f"/api/users/?groupId={disabled_group.id}")
        self.assertEqual(resp_disabled_grp.status_code, 200)
        self.assertEqual(resp_disabled_grp.json()["data"]["total"], 0)
        self.assertNotIn(u1.id, [row["id"] for row in resp_disabled_grp.json()["data"]["list"]])

        active_group = self.create_permission_group("active_exp_role", permissions=["node.view"])
        u2 = self.create_user("expired_member_u", email="expired_member_u@example.com")
        UserGroupMembership.objects.create(
            user=u2,
            group=active_group,
            context_hash="global",
            contexts={},
            expires_at=timezone.now() - timedelta(hours=1),
        )
        resp_exp = self.client.get(f"/api/users/?groupId={active_group.id}")
        self.assertEqual(resp_exp.status_code, 200)
        self.assertEqual(resp_exp.json()["data"]["total"], 0)

    def test_disable_user_rejects_self_as_drift_profile_recipient(self) -> None:
        """验证禁用用户时拒绝将自身指定为漂移配置接收人并拦截未知字段。"""
        from src.apps.group.drift.models import DriftProfile
        from src.apps.group.manager.models import Node_Group

        self.auth_client()
        target = self.create_user("self_recipient_u", email="self_recipient_u@example.com")
        node_group = Node_Group.objects.create(name="self-recipient-group")
        DriftProfile.objects.create(
            name="self-recipient-profile",
            group=node_group,
            created_by=target,
            enabled=True,
        )
        resp = self.client.put(
            f"/api/users/{target.id}",
            {"data": {"disable": True, "driftProfileRecipientId": target.id}},
            format="json",
        )
        self.assertEqual(resp.json()["status"], 0)
        self.assertIn("本人", resp.json().get("message") or resp.json().get("msg") or "")
        target.refresh_from_db()
        self.assertFalse(target.disable)

        bad_update = self.client.put(
            f"/api/users/{target.id}",
            {"data": {"unknownField": "nope"}},
            format="json",
        )
        self.assertEqual(bad_update.status_code, 400)


class UserCascadePreviewSecurityTests(BaseTestCase):
    """用户级联预览接口的权限边界与计数测试。"""

    def test_cascade_preview_requires_user_read_or_manage_permission(self) -> None:
        """验证无用户读取或管理权限的普通用户收到 HTTP 403。"""
        self.auth_client(self.regular_token)
        resp = self.client.get(f"/api/users/{self.admin_user.id}/cascade-preview")
        self.assertEqual(resp.status_code, 403)

    def test_cascade_preview_returns_active_sessions_and_scheduled_tasks_for_admin(self) -> None:
        """验证管理员能获取准确的活跃会话、定时任务与设备数量。"""
        from src.apps.group.group_task.models import GroupTask
        from src.apps.group.manager.models import Node_Group

        self.auth_client()
        target = self.create_user("cascade_target_u", email="cascade_target_u@example.com")
        node_group = Node_Group.objects.create(name="cascade-task-group")
        GroupTask.objects.create(
            name="nightly-check",
            node_group=node_group,
            exec_type="interval",
            interval=60,
            command="echo ok",
            owner=target,
        )
        UserLoginDevice.objects.create(
            user=target,
            session_id=uuid.uuid4(),
            device_name="Browser",
            access_jti=f"acc-{uuid.uuid4()}",
            refresh_jti=f"ref-{uuid.uuid4()}",
        )
        resp = self.client.get(f"/api/users/{target.id}/cascade-preview")
        self.assertEqual(resp.status_code, 200)
        data = resp.json()["data"]
        self.assertEqual(data["sessions"], 1)
        self.assertEqual(data["scheduled_tasks"], 1)
        self.assertIn("drift_profiles", data)
        self.assertIn("cascade", data)
        self.assertEqual(data["cascade"]["login_devices"], 1)


class PermissionGroupFilterDetailAndDeleteOtpTests(BaseTestCase):
    """角色列表筛选、详情成员预览及删除角色 OTP 规则测试。"""

    def test_group_list_filters_and_detail_members_preview(self) -> None:
        """验证权限组列表筛选生效且详情包含成员预览。"""
        self.auth_client()
        custom = self.create_permission_group("custom_preview_role", permissions=["node.view"])
        member = self.create_user("role_member_u", email="role_member_u@example.com", permission_group=custom)

        resp_custom = self.client.get("/api/permissions/groups?builtin=custom&status=enabled")
        self.assertEqual(resp_custom.status_code, 200)
        keys = [item["key"] for item in resp_custom.json()["data"]["list"]]
        self.assertIn(custom.key, keys)
        self.assertNotIn("super_admin", keys)

        detail_resp = self.client.get(f"/api/permissions/groups/{custom.id}")
        self.assertEqual(detail_resp.status_code, 200)
        detail = detail_resp.json()["data"]
        self.assertEqual(detail["memberCount"], 1)
        self.assertEqual([m["userName"] for m in detail["members"]], [member.userName])

    def test_delete_group_allows_empty_code_when_operator_unbound_and_rejects_when_bound(self) -> None:
        """验证空 OTP 验证码仅在操作者未绑定二次验证时放行。"""
        self.auth_client()
        g1 = self.create_permission_group("delete_unbound_role", permissions=["node.view"])
        g2 = self.create_permission_group("delete_bound_role", permissions=["node.view"])

        with patch("src.apps.auth.services.two_factor.get_two_factor_state", return_value={"enabled": False, "bound": False, "methods": []}), \
                patch("src.apps.auth.services.two_factor._force_required", return_value=False):
            resp_ok = self.client.delete(f"/api/permissions/groups/{g1.id}", {"code": ""}, format="json")
            self.assertEqual(resp_ok.status_code, 200)
            self.assertEqual(resp_ok.json()["status"], 1)
            self.assertFalse(PermissionGroup.objects.filter(id=g1.id).exists())

        with patch("src.apps.auth.services.two_factor.get_two_factor_state", return_value={"enabled": True, "bound": True, "methods": [{"id": "totp"}]}):
            resp_fail = self.client.delete(f"/api/permissions/groups/{g2.id}", {"code": ""}, format="json")
            self.assertEqual(resp_fail.json()["status"], 0)
            self.assertTrue(PermissionGroup.objects.filter(id=g2.id).exists())

    def test_permission_only_operator_receives_redacted_user_directory_without_email_oracle(self) -> None:
        """验证仅具查看权限的操作者获取脱敏用户目录且不可通过邮箱探测。"""
        inspect_group = self.create_permission_group("inspector_only_role", permissions=["permission.inspect"])
        inspector = self.create_user("perm_inspector_u", email="inspector@example.com", permission_group=inspect_group)
        target = self.create_user(
            "secret_target_u",
            real_name="秘密目标",
            email="topsecret.pii@example.com",
        )
        target.phone = "+8613800138999"
        target.lastLoginIP = "10.20.30.40"
        target.save(update_fields=["phone", "lastLoginIP"])

        # 无任何用户或权限管理权限的普通用户仍被 403 拒绝。
        self.auth_client(self.regular_token)
        self.assertEqual(self.client.get("/api/users/").status_code, 403)
        self.assertEqual(self.client.get(f"/api/users/{target.id}").status_code, 403)

        # 仅持 permission.inspect 的操作者可选择用户，但敏感字段脱敏且禁止邮箱探测。
        self.auth_client(generate_access_token(inspector.id, inspector.userName))
        list_resp = self.client.get(f"/api/users/?search={target.userName}")
        self.assertEqual(list_resp.status_code, 200)
        rows = list_resp.json()["data"]["list"]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["userName"], target.userName)
        self.assertIsNone(rows[0]["email"])
        self.assertIsNone(rows[0]["phone"])
        self.assertIsNone(rows[0]["lastLoginIP"])
        self.assertFalse(rows[0]["enable2FA"])

        oracle_resp = self.client.get("/api/users/?search=topsecret.pii")
        self.assertEqual(oracle_resp.status_code, 200)
        self.assertEqual(oracle_resp.json()["data"]["total"], 0)

        detail_resp = self.client.get(f"/api/users/{target.id}")
        self.assertEqual(detail_resp.status_code, 200)
        detail = detail_resp.json()["data"]
        self.assertEqual(detail["userName"], target.userName)
        self.assertIsNone(detail["email"])
        self.assertIsNone(detail["phone"])
        self.assertIsNone(detail["lastLoginIP"])

    def test_group_detail_returns_unique_membership_ids_and_create_group_preserves_scoped_parents(self) -> None:
        """验证权限组详情返回唯一成员关系 ID 并保留带作用域父组链接。"""
        from datetime import timedelta
        from django.utils import timezone

        self.auth_client()
        parent_role = self.create_permission_group("scoped_parent_src", permissions=["node.view"])
        member = self.create_user("multi_scope_member", email="multi_scope@example.com")
        m1 = UserGroupMembership.objects.create(
            user=member,
            group=parent_role,
            context_hash="global",
            contexts={},
        )
        m2 = UserGroupMembership.objects.create(
            user=member,
            group=parent_role,
            context_hash=compute_context_hash({"node_group": "10"}),
            contexts={"node_group": "10"},
        )
        # 另加一条已过期成员关系，验证 getUserInfo 同样排除过期项。
        expired_role = self.create_permission_group("expired_detail_role", permissions=["audit.read"])
        UserGroupMembership.objects.create(
            user=member,
            group=expired_role,
            context_hash="global",
            contexts={},
            expires_at=timezone.now() - timedelta(hours=1),
        )

        user_detail = self.client.get(f"/api/users/{member.id}").json()["data"]
        self.assertNotIn(expired_role.id, user_detail["groupIds"])

        group_detail = self.client.get(f"/api/permissions/groups/{parent_role.id}").json()["data"]
        membership_ids = [item["membershipId"] for item in group_detail["members"]]
        self.assertIn(m1.id, membership_ids)
        self.assertIn(m2.id, membership_ids)
        self.assertEqual(len(set(membership_ids)), len(membership_ids))

        future_iso = (timezone.now() + timedelta(days=7)).isoformat()
        create_resp = self.client.post(
            "/api/permissions/groups",
            {
                "name": "cloned_scoped_parent_role",
                "weight": 50,
                "parents": [
                    {"parentId": parent_role.id, "contexts": {"node_group": "10"}, "expiresAt": future_iso},
                ],
                "nodes": [],
            },
            format="json",
        )
        self.assertEqual(create_resp.status_code, 200)
        created_id = create_resp.json()["data"]["id"]
        created_detail = self.client.get(f"/api/permissions/groups/{created_id}").json()["data"]
        self.assertEqual(len(created_detail["parentLinks"]), 1)
        self.assertEqual(created_detail["parentLinks"][0]["contexts"], {"node_group": "10"})
        self.assertIsNotNone(created_detail["parentLinks"][0]["expiresAt"])

    def test_group_detail_redacts_member_email_without_user_read_and_scoped_non_super_create(self) -> None:
        """验证无 user.read 时脱敏成员邮箱且非超管可在作用域内创建子角色。"""
        from src.apps.permission_manager.models import GroupPermissionNode

        perm_only_role = self.create_permission_group("perm_mgr_no_user_read", permissions=["permission.read", "permission.manage"])
        perm_only_role.weight = 400
        perm_only_role.save(update_fields=["weight"])
        GroupPermissionNode.objects.create(
            group=perm_only_role,
            node="node.view",
            value=True,
            context_hash=compute_context_hash({"node_group": "42"}),
            contexts={"node_group": "42"},
        )
        perm_mgr = self.create_user("perm_mgr_scoped_u", email="perm_mgr_scoped@example.com", permission_group=perm_only_role)

        parent_role = self.create_permission_group("node_view_parent_role", permissions=["node.view"])
        parent_role.weight = 150
        parent_role.save(update_fields=["weight"])
        member_u = self.create_user("member_email_target", email="private.member@example.com", permission_group=parent_role)

        # 仅持 permission.read/manage 的操作者不得看到成员明文邮箱。
        self.auth_client(generate_access_token(perm_mgr.id, perm_mgr.userName))
        redacted_detail = self.client.get(f"/api/permissions/groups/{parent_role.id}").json()["data"]
        member_entry = next(m for m in redacted_detail["members"] if m["id"] == member_u.id)
        self.assertIsNone(member_entry["email"])

        # 非超管仅在 node_group=42 拥有 node.view 时，可创建在同作用域继承 parent_role 的角色。
        scoped_create = self.client.post(
            "/api/permissions/groups",
            {
                "name": "scoped_child_by_non_super",
                "weight": 120,
                "parents": [
                    {"parentId": parent_role.id, "contexts": {"node_group": "42"}, "expiresAt": None},
                ],
                "nodes": [],
            },
            format="json",
        )
        self.assertEqual(scoped_create.status_code, 200)
        self.assertEqual(scoped_create.json()["status"], 1)

        # 超管或持有 user.read 的操作者可见成员邮箱，且 setUserInfo 返回 phone。
        self.auth_client()
        full_detail = self.client.get(f"/api/permissions/groups/{parent_role.id}").json()["data"]
        full_member_entry = next(m for m in full_detail["members"] if m["id"] == member_u.id)
        self.assertEqual(full_member_entry["email"], "private.member@example.com")

        upd_resp = self.client.put(
            f"/api/users/{member_u.id}",
            {"data": {"phone": "+8613900139000"}},
            format="json",
        )
        self.assertEqual(upd_resp.status_code, 200)
        self.assertEqual(upd_resp.json()["data"]["phone"], "+8613900139000")
