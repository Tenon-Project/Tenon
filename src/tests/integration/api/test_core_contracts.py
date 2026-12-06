"""Core contracts 集成测试"""
import pytest
from django.test import TestCase


class CoreContractsTest(TestCase):
    """Core contracts 集成测试"""

    def test_request_context(self):
        """RequestContext 正确构建"""
        from src.apps.core.contracts.context import RequestContext
        from src.apps.core.contracts.auth import AuthPrincipal
        ctx = RequestContext(
            request_id="test-req-1",
            principal=AuthPrincipal.anonymous(),
            ip="127.0.0.1",
            user_agent="test-agent",
            locale="zh-CN",
        )
        assert ctx.request_id == "test-req-1"
        assert ctx.principal.is_anonymous

    def test_domain_event_contract(self):
        """DomainEvent 正确构建"""
        from src.apps.core.contracts.events import DomainEvent
        from src.apps.core.contracts.auth import AuthPrincipal
        from datetime import datetime
        event = DomainEvent(
            event_id="evt-1",
            event_type="node.online",
            occurred_at=datetime.now(),
            actor=AuthPrincipal.anonymous(),
            payload={"node_uuid": "test"},
        )
        assert event.event_type == "node.online"

    def test_module_manifest_contract(self):
        """ModuleManifest 正确构建"""
        from src.apps.core.contracts.modules import ModuleManifest, PermissionSpec
        manifest = ModuleManifest(
            module_id="test_module",
            label="Test Module",
            url_prefix="api/test/",
            urls_module="src.apps.test.urls",
            permissions=(
                PermissionSpec(
                    code="testPerm",
                    module_id="test_module",
                    label_key="perm.test",
                    description_key="perm.test.desc",
                    category_id="test",
                    risk_level="read",
                    default_roles=("admin",),
                ),
            ),
        )
        assert manifest.module_id == "test_module"
        assert len(manifest.permissions) == 1

    def test_principal_factory(self):
        """principal_factory 可以导入"""
        from src.apps.core.authn.principal_factory import principal_from_user, principal_from_jwt_payload
        assert callable(principal_from_user)
        assert callable(principal_from_jwt_payload)

    def test_request_context_frozen(self):
        """RequestContext 不可修改"""
        from src.apps.core.contracts.context import RequestContext
        from src.apps.core.contracts.auth import AuthPrincipal
        ctx = RequestContext(
            request_id="test-req-1",
            principal=AuthPrincipal.anonymous(),
        )
        with pytest.raises(AttributeError):
            ctx.request_id = "changed"

    def test_domain_event_frozen(self):
        """DomainEvent 不可修改"""
        from src.apps.core.contracts.events import DomainEvent
        from src.apps.core.contracts.auth import AuthPrincipal
        from datetime import datetime
        event = DomainEvent(
            event_id="evt-1",
            event_type="test",
            occurred_at=datetime.now(),
            actor=None,
            payload={},
        )
        with pytest.raises(AttributeError):
            event.event_type = "changed"

    def test_node_command_result_contract(self):
        """NodeCommandResult 正确构建"""
        from src.apps.core.contracts.node_commands import NodeCommandResult
        result = NodeCommandResult(request_id="req-1", status="queued")
        assert result.request_id == "req-1"
        assert result.status == "queued"

    def test_node_channel_message_contract(self):
        """NodeChannelMessage 正确构建"""
        from src.apps.core.contracts.node_commands import NodeChannelMessage
        msg = NodeChannelMessage(
            node_uuid="node-1",
            event_type="terminal:output",
            payload={"data": "hello"},
        )
        assert msg.node_uuid == "node-1"
        assert msg.event_type == "terminal:output"

    def test_permission_requirement_factories(self):
        """PermissionRequirement 工厂方法正确工作"""
        from src.apps.core.contracts.modules import PermissionRequirement
        pub = PermissionRequirement.public()
        assert pub.mode == "public"

        internal = PermissionRequirement.internal()
        assert internal.mode == "internal"

        any_req = PermissionRequirement.any("a", "b")
        assert any_req.mode == "any"
        assert any_req.codes == ("a", "b")

        all_req = PermissionRequirement.all("x", "y", "z")
        assert all_req.mode == "all"
        assert all_req.codes == ("x", "y", "z")

    def test_module_manifest_frozen(self):
        """ModuleManifest 不可修改"""
        from src.apps.core.contracts.modules import ModuleManifest
        manifest = ModuleManifest(module_id="test", label="Test")
        with pytest.raises(AttributeError):
            manifest.module_id = "changed"

    def test_permission_spec_frozen(self):
        """PermissionSpec 不可修改"""
        from src.apps.core.contracts.modules import PermissionSpec
        spec = PermissionSpec(code="test", module_id="mod", label_key="perm.test")
        with pytest.raises(AttributeError):
            spec.code = "changed"

    def test_authz_denied_exception(self):
        """AuthorizationDenied 是 PermissionError 子类"""
        from src.apps.core.authz.service import AuthorizationDenied
        assert issubclass(AuthorizationDenied, PermissionError)
        exc = AuthorizationDenied("test reason")
        assert str(exc) == "test reason"
