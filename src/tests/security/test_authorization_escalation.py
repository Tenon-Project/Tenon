"""权限提升测试 — 验证普通用户不能越权操作。"""
import pytest
from django.test import TestCase

from src.apps.core.contracts.auth import AuthPrincipal
from src.apps.auth.service import check_permission, get_permissions
from src.tests.security.fixtures import create_security_fixtures


@pytest.mark.security
class AuthorizationEscalationTest(TestCase):
    """权限提升基础测试"""

    @pytest.mark.django_db
    def test_normal_user_cannot_call_admin_api(self):
        """普通用户没有全局通配权限"""
        users, groups = create_security_fixtures()
        user = users["sec_ordinary_user"]
        perms = get_permissions(user.id)
        self.assertNotIn("*", perms)

    @pytest.mark.django_db
    def test_ordinary_user_cannot_manage_users(self):
        """普通用户没有 user.* 权限"""
        users, groups = create_security_fixtures()
        user = users["sec_ordinary_user"]
        perms = get_permissions(user.id)
        self.assertNotIn("user.read", perms)
        self.assertNotIn("user.edit", perms)

    @pytest.mark.django_db
    def test_node_viewer_has_only_view_permission(self):
        """节点观察者只有查看权限"""
        users, groups = create_security_fixtures()
        user = users["sec_node_viewer"]
        perms = get_permissions(user.id)
        self.assertIn("node.view", perms)
        self.assertNotIn("node.edit", perms)
        self.assertNotIn("user.read", perms)

    @pytest.mark.django_db
    def test_user_cannot_grant_all_permission(self):
        """非超管 check_permission 不包含全局通配"""
        users, groups = create_security_fixtures()
        user = users["sec_admin_limited"]
        perms = get_permissions(user.id)
        principal = AuthPrincipal.from_user(
            user_id=user.id,
            username=user.userName,
            permissions=perms,
            is_superuser="*" in perms,
        )
        self.assertFalse(principal.is_superuser)
        self.assertFalse(check_permission(principal, "permission.manage"))
        self.assertFalse(check_permission(principal, "plugin.manage"))

    @pytest.mark.django_db
    def test_super_admin_has_all_permission(self):
        """超管 check_permission 放行任意权限"""
        users, groups = create_security_fixtures()
        user = users["sec_super_admin"]
        perms = get_permissions(user.id)
        principal = AuthPrincipal.from_user(
            user_id=user.id,
            username=user.userName,
            permissions=perms,
            is_superuser="*" in perms,
        )
        self.assertTrue(principal.is_superuser)
        self.assertTrue(check_permission(principal, "permission.manage"))
        self.assertTrue(check_permission(principal, "node.power.reboot"))

    @pytest.mark.django_db
    def test_jwt_simple_user_uses_persisted_identity_state(self):
        """JWT 轻量用户必须与 ORM 用户一致，且不能绕过禁用状态。"""
        from src.apps.core.authz.service import default_authorization_service as authz
        from src.util.jwtUtils import SimpleUser

        users, _ = create_security_fixtures()
        active = users["sec_ordinary_user"]
        disabled = users["sec_disabled_user"]

        active_principal = authz._principal_from_user(SimpleUser(active.id, active.userName))
        disabled_principal = authz._principal_from_user(SimpleUser(disabled.id, disabled.userName))
        missing_principal = authz._principal_from_user(SimpleUser(999999, "missing"))

        self.assertEqual(active_principal.username, active.userName)
        self.assertFalse(active_principal.is_disabled)
        self.assertTrue(disabled_principal.is_disabled)
        self.assertTrue(missing_principal.is_disabled)

    @pytest.mark.django_db
    def test_low_admin_cannot_grant_super_permission(self):
        """低权限管理员不能授予超管权限"""
        users, groups = create_security_fixtures()
        user = users["sec_admin_limited"]
        perms = get_permissions(user.id)
        self.assertIn("user.read", perms)
        self.assertNotIn("*", perms)
        self.assertNotIn("permission.manage", perms)
