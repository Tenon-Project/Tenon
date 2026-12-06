"""权限系统集成测试"""
from django.test import TestCase


class PermissionSystemTest(TestCase):
    """权限系统集成测试"""

    def test_authorization_service_import(self):
        """AuthorizationService 可以导入并使用"""
        from src.apps.core.authz.service import default_authorization_service, AuthorizationService
        assert isinstance(default_authorization_service, AuthorizationService)

    def test_auth_principal_contracts(self):
        """AuthPrincipal 数据类正确工作"""
        from src.apps.core.contracts.auth import AuthPrincipal
        p = AuthPrincipal.from_user(
            user_id=1, username="test",
            permissions=("viewAllNode", "editNode"),
            is_superuser=False,
        )
        assert p.user_id == 1
        assert p.has_permission("viewAllNode")
        assert not p.has_permission("managePlugins")
        assert not p.is_superuser
        assert p.has_any("viewAllNode", "managePlugins")

    def test_auth_principal_superuser(self):
        """superuser 拥有所有权限"""
        from src.apps.core.contracts.auth import AuthPrincipal
        p = AuthPrincipal.from_user(
            user_id=1, username="admin",
            permissions=("all",), is_superuser=True
        )
        assert p.has_permission("anything")
        assert p.has_any("a", "b")
        assert p.has_all("a", "b", "c")

    def test_auth_principal_anonymous(self):
        """匿名用户无权限"""
        from src.apps.core.contracts.auth import AuthPrincipal
        p = AuthPrincipal.anonymous()
        assert p.is_anonymous
        assert not p.has_permission("anything")

    def test_permission_models_exist(self):
        """LP 权限模型存在"""
        from src.apps.permission_manager.models import (
            PermissionCode,
            PermissionGroup,
            GroupPermissionNode,
            UserPermissionNode,
            UserGroupMembership,
        )
        assert PermissionCode is not None
        assert PermissionGroup is not None
        assert GroupPermissionNode is not None
        assert UserPermissionNode is not None
        assert UserGroupMembership is not None

    def test_default_roles_defined(self):
        """默认预置权限组已定义"""
        from src.apps.permission_manager.default_roles import DEFAULT_GROUPS
        keys = [r.key for r in DEFAULT_GROUPS]
        assert "super_admin" in keys
        assert "admin" in keys
        assert "user" in keys

    def test_authz_decision_types(self):
        """AuthorizationDecision 正确工作"""
        from src.apps.core.authz.service import AuthorizationDecision
        d_allowed = AuthorizationDecision(allowed=True)
        assert d_allowed.allowed
        assert d_allowed.reason == ""

        d_denied = AuthorizationDecision(allowed=False, reason="no_perm")
        assert not d_denied.allowed
        assert d_denied.reason == "no_perm"

    def test_authz_check_public(self):
        """public 需求允许任何人"""
        from src.apps.core.authz.service import default_authorization_service
        from src.apps.core.contracts.auth import AuthPrincipal
        from src.apps.core.contracts.modules import PermissionRequirement
        from src.apps.core.contracts.context import RequestContext

        ctx = RequestContext(
            request_id="test-1",
            principal=AuthPrincipal.anonymous(),
            ip="127.0.0.1",
        )
        decision = default_authorization_service.check(ctx, PermissionRequirement.public())
        assert decision.allowed

    def test_authz_check_internal_denies_user(self):
        """internal 需求拒绝普通用户"""
        from src.apps.core.authz.service import default_authorization_service
        from src.apps.core.contracts.auth import AuthPrincipal
        from src.apps.core.contracts.modules import PermissionRequirement
        from src.apps.core.contracts.context import RequestContext

        ctx = RequestContext(
            request_id="test-2",
            principal=AuthPrincipal.from_user(
                user_id=1, username="test", permissions=("viewAllNode",)
            ),
            ip="127.0.0.1",
        )
        decision = default_authorization_service.check(ctx, PermissionRequirement.internal())
        assert not decision.allowed

    def test_authz_check_specific_permission(self):
        """specific 权限检查正确工作"""
        from src.apps.core.authz.service import default_authorization_service
        from src.apps.core.contracts.auth import AuthPrincipal
        from src.apps.core.contracts.modules import PermissionRequirement
        from src.apps.core.contracts.context import RequestContext

        ctx = RequestContext(
            request_id="test-3",
            principal=AuthPrincipal.from_user(
                user_id=1, username="test", permissions=("viewAllNode", "editNode")
            ),
            ip="127.0.0.1",
        )
        assert default_authorization_service.check(
            ctx, PermissionRequirement.all("viewAllNode")
        ).allowed
        assert not default_authorization_service.check(
            ctx, PermissionRequirement.all("viewAllNode", "managePlugins")
        ).allowed
        assert default_authorization_service.check(
            ctx, PermissionRequirement.any("viewAllNode", "managePlugins")
        ).allowed

    def test_auth_principal_from_node(self):
        """AuthPrincipal.from_node 正确构建 node principal"""
        from src.apps.core.contracts.auth import AuthPrincipal
        p = AuthPrincipal.from_node(node_uuid="node-uuid-123")
        assert p.is_node
        assert p.node_uuid == "node-uuid-123"
        assert not p.is_anonymous
        assert not p.has_permission("anything")

    def test_auth_principal_from_download_ticket(self):
        """AuthPrincipal.from_download_ticket 正确构建"""
        from src.apps.core.contracts.auth import AuthPrincipal
        p = AuthPrincipal.from_download_ticket(user_id=5, username="downloader")
        assert p.principal_type == "download_ticket"
        assert p.user_id == 5
        assert p.username == "downloader"
