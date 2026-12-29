"""插件系统服务调用上下文与审批委托身份的安全边界测试。"""

import pytest
from contextlib import contextmanager
from types import SimpleNamespace
from unittest.mock import patch

from src.apps.core.plugin_services.contracts import (
    PluginInvocationIdentity,
    SystemOperationGrant,
    SystemServiceAuditRecord,
    SystemOperationSpec,
    SystemServiceSpec,
)
from src.apps.core.modules import registry as module_registry
from src.apps.core.plugin_services.registry import SystemServiceRegistry
from src.apps.core.plugin_services.dispatcher import SystemServiceDispatcher
from src.apps.plugin.core import plugin_data
from src.apps.plugin.core.invocation import (
    ApprovedExecutionBinding,
    InvocationContextManager,
    create_invocation_context,
    reset_current_approved_execution,
    set_current_approved_execution,
    trusted_plugin_invocation_identity,
)
from src.apps.plugin.core.registry import _approved_hook_delegation_id
from src.apps.plugin.core.registry import PluginRegistry
from src.apps.plugin.core.sdk_adapter import PluginCapabilityGateway
from src.plugin_sdk.context import PluginContext
from src.plugin_sdk.data import DataQuery
from src.plugin_sdk.system.users import (
    CurrentUserProfile,
    UserSummariesRequest,
    UserSummariesResponse,
)
from src.plugin_sdk.system.approval_execution import canonical_hook_payload
import hashlib


class Gateway:
    """记录调用轨迹的网关替身。"""

    is_api_v2 = True

    def __init__(self):
        """初始化调用记录列表与插件目录占位属性。"""
        self.calls = []
        # 与真实网关契约一致：SdkPluginContext 直接读取该属性。
        self.plugin_dir = ""

    def call_system(self, service, operation, request):
        """记录系统服务调用并返回空用户摘要。"""
        self.calls.append((service, operation, request))
        return UserSummariesResponse(users=())

    def call_data(self, repository, operation, request):
        """记录数据仓储调用。"""
        self.calls.append((repository, operation, request))
        return None

    def call_cache(self, namespace, operation, request):
        """记录缓存命名空间调用。"""
        self.calls.append((namespace, operation, request))
        return None


def test_context_binds_fixed_clients_without_public_gateway():
    """插件上下文绑定固定客户端且不暴露底层网关。"""
    gateway = Gateway()
    ctx = PluginContext("sample-plugin", gateway)

    assert ctx.users.get_summaries(user_ids=(1,)).users == ()
    assert ctx.data.repository("PatrolRecord") is not None
    assert ctx.cache.namespace("challenge") is not None
    with pytest.raises(AttributeError):
        _ = ctx.system
    with pytest.raises(AttributeError):
        _ = ctx._gateway


def test_context_fixed_client_never_accepts_identity_override_fields():
    """固定客户端拒绝 final_user_id 等身份覆盖字段。"""
    ctx = PluginContext("sample-plugin", Gateway())

    with pytest.raises(TypeError):
        ctx.users.get_summaries(user_ids=(1,), final_user_id=999)


def test_current_user_profile_exposes_only_the_final_users_role_reference():
    """角色引用只能随宿主固定的当前用户资料返回，不能作为选择器传入。"""
    assert "role_id" in CurrentUserProfile.__dataclass_fields__
    assert "is_superuser" in CurrentUserProfile.__dataclass_fields__


@pytest.mark.django_db
def test_live_permission_discloses_superuser_only_for_authorized_self():
    """实时权限检查仅向已授权的本人披露超管状态，他人查询不泄漏。"""
    from src.apps.permission_manager.models import PermissionGroup, UserGroupMembership
    from src.apps.user_manager.models import User
    from src.apps.user_manager.plugin_services import USERS_PLUGIN_SERVICE
    from src.plugin_sdk.system.users import UserPermissionCheckRequest, UserPermissionCheckResponse
    from src.plugin_sdk.errors import PluginPermissionError

    group, _ = PermissionGroup.objects.get_or_create(key="super_admin", defaults={"name": "super_admin"})
    actor, other = [
        User.objects.create(userName=name, passwordSalt=name, password="unused")
        for name in ("live-actor", "live-other")
    ]
    for user in (actor, other):
        UserGroupMembership.objects.create(user=user, group=group)
    audits = []
    dispatcher = SystemServiceDispatcher(SystemServiceRegistry((USERS_PLUGIN_SERVICE,)), audit_sink=audits.append)
    identity = PluginInvocationIdentity("sample-plugin", actor.id, (), "test-live", "http")
    grants = (SystemOperationGrant("users", "permissions.check", "live"),)

    def check(uid, codes=("user.manage",)):
        """对指定用户与权限码发起系统服务权限检查派发。"""
        return dispatcher.dispatch(identity, grants, "users", "permissions.check", UserPermissionCheckRequest(uid, codes))

    assert check(actor.id) == UserPermissionCheckResponse(True, True)
    assert not audits
    assert check(other.id) == UserPermissionCheckResponse(True, False)
    assert len(audits) == 1 and audits[0].level == "sensitive_read"
    for codes in ((), ("",), (None,)):
        assert check(actor.id, codes) == UserPermissionCheckResponse(False)
    UserGroupMembership.objects.filter(user=actor).delete()
    assert check(actor.id) == UserPermissionCheckResponse(False)
    assert len(audits) == 5
    User.objects.filter(pk=actor.pk).update(disable=True)
    with pytest.raises(PluginPermissionError):
        check(actor.id)


def test_write_operation_cannot_opt_out_of_audit():
    """写操作不得声明为 routine read 以跳出审计。"""
    with pytest.raises(ValueError, match="仅敏感读取"):
        SystemOperationSpec(
            name="update", request_type=dict, response_type=dict,
            effect="write", audit="write", handler=lambda *_: {},
            is_routine_read=lambda *_: True,
        )


def test_gateway_uses_trusted_invocation_actor_for_system_service():
    """网关使用宿主绑定的受信调用身份执行系统服务操作。"""
    seen = []
    operation = SystemOperationSpec(
        name="summaries.read",
        request_type=UserSummariesRequest,
        response_type=UserSummariesResponse,
        handler=lambda identity, request: seen.append(identity) or UserSummariesResponse(users=()),
        effect="read",
    )
    registry = SystemServiceRegistry((SystemServiceSpec("users", (operation,)),))
    original_module_registry = module_registry.default_module_registry
    module_registry.default_module_registry = SimpleNamespace(plugin_service_registry=lambda: registry)
    try:
        plugin = SimpleNamespace(
            plugin_id="sample-plugin",
            context=SimpleNamespace(
                capability_set=SimpleNamespace(
                    system_operations=(SystemOperationGrant("users", "summaries.read", "显示创建人"),),
                )
            ),
        )
        gateway = PluginCapabilityGateway(plugin, {"api_version": 2})

        invocation = create_invocation_context(
            caller_plugin_id="system",
            target_plugin_id="sample-plugin",
            capability="plugin.route",
            callable_name="read_records",
            actor_user_id=9,
            project_ids=("project-a",),
            request_id="request-9",
        )
        with InvocationContextManager(invocation):
            result = gateway.call_system("users", "summaries.read", UserSummariesRequest((1,)))
    finally:
        module_registry.default_module_registry = original_module_registry

    assert result.users == ()
    assert seen[0].caller_plugin_id == "sample-plugin"
    assert seen[0].final_user_id == 9
    assert seen[0].project_ids == ("project-a",)
    assert seen[0].invocation_id == "request-9"


def test_nested_invocation_inherits_only_the_host_bound_project_scope():
    """嵌套调用仅继承宿主绑定的项目范围。"""
    parent = create_invocation_context(
        caller_plugin_id="system",
        target_plugin_id="source-plugin",
        capability="plugin.route",
        callable_name="source-route",
        actor_user_id=9,
        project_ids=("project-a", "project-b"),
        request_id="request-project-scope",
    )

    with InvocationContextManager(parent):
        child = create_invocation_context(
            caller_plugin_id="source-plugin",
            target_plugin_id="target-plugin",
            capability="plugin.api",
            callable_name="target-call",
            actor_user_id=parent.actor_user_id,
            request_id=parent.request_id,
        )

    assert child.project_ids == ("project-a", "project-b")


def test_approved_delegation_is_internal_and_matches_one_exact_hook_payload():
    """审批委托是内部标识，且只匹配一个精确 Hook 载荷摘要。"""
    payload = {"operation_id": "repair", "args": {"task_id": "task-1"}}
    binding = ApprovedExecutionBinding(
        approval_id="approval-1",
        caller_plugin_id="agent-core",
        final_user_id=9,
        target_plugin_id="install-repair-agent",
        hook_name="invoke_operation",
        operation_id="repair",
        hook_payload_digest=hashlib.sha256(canonical_hook_payload(payload).encode()).hexdigest(),
        system_service="node_install",
        system_operation="repair_command.execute",
        execution_task_uuid="task-binding-1",
    )
    parent = create_invocation_context(
        caller_plugin_id="system",
        target_plugin_id="agent-core",
        capability="plugin.websocket",
        callable_name="chat",
        actor_user_id=9,
        request_id="request-approval-1",
    )
    token = set_current_approved_execution(binding)
    try:
        with InvocationContextManager(parent):
            delegation_id = _approved_hook_delegation_id(
                "agent-core", "install-repair-agent", "invoke_operation", (payload,), {}, parent,
            )
            child = create_invocation_context(
                caller_plugin_id="agent-core",
                target_plugin_id="install-repair-agent",
                capability="plugin.hook",
                callable_name="invoke_operation",
                actor_user_id=9,
                request_id=parent.request_id,
                delegation_id=delegation_id,
            )
            with InvocationContextManager(child):
                identity = trusted_plugin_invocation_identity("install-repair-agent")
    finally:
        reset_current_approved_execution(token)

    assert child.to_dict().get("delegation_id") is None
    assert identity.delegation_id == "approval-1"
    with pytest.raises(PermissionError, match="摘要"):
        token = set_current_approved_execution(binding)
        try:
            _approved_hook_delegation_id(
                "agent-core", "install-repair-agent", "invoke_operation",
                ({"operation_id": "repair", "args": {"task_id": "task-2"}},), {}, parent,
            )
        finally:
            reset_current_approved_execution(token)


def test_approved_delegation_propagates_to_exact_hook_but_never_plugin_api(monkeypatch):
    """审批委托只传播到精确 Hook，绝不进入插件 API 调用链。"""
    payload = {"operation_id": "repair", "args": {"task_id": "task-1"}}
    binding = ApprovedExecutionBinding(
        approval_id="approval-2",
        caller_plugin_id="agent-core",
        final_user_id=9,
        target_plugin_id="install-repair-agent",
        hook_name="invoke_operation",
        operation_id="repair",
        hook_payload_digest=hashlib.sha256(canonical_hook_payload(payload).encode()).hexdigest(),
        system_service="node_install",
        system_operation="repair_command.execute",
        execution_task_uuid="task-binding-2",
    )
    parent = create_invocation_context(
        caller_plugin_id="system", target_plugin_id="agent-core", capability="plugin.websocket",
        callable_name="chat", actor_user_id=9, request_id="request-approval-2",
    )
    from unittest.mock import patch

    PluginRegistry.reset()
    registry = PluginRegistry()
    registry.register_plugin_api("install-repair-agent", "read_state", lambda payload: payload)
    registry.register_plugin_hook("install-repair-agent", "invoke_operation", lambda payload: payload)
    token = set_current_approved_execution(binding)
    try:
        with (
            patch.object(registry, "_assert_cross_plugin_access", lambda *args, **kwargs: None),
            patch.object(registry, "_validate_call_payload", lambda *args, **kwargs: None),
            patch.object(
                registry,
                "_invoke_plugin_callable_sync",
                lambda plugin_id, handler, *args, **kwargs: trusted_plugin_invocation_identity(plugin_id).delegation_id,
            ),
            InvocationContextManager(parent),
        ):
            api_delegation = registry.call_plugin_api(
                "agent-core", "install-repair-agent", "read_state", payload,
            )
            hook_delegation = registry.trigger_plugin_hook(
                "agent-core", "install-repair-agent", "invoke_operation", payload,
            )
    finally:
        reset_current_approved_execution(token)
        PluginRegistry.reset()

    assert api_delegation == ""
    assert hook_delegation == "approval-2"


def test_gateway_publishes_redacted_audit_for_declared_system_service():
    """网关为已声明的系统服务调用发布脱敏审计。"""
    captured = {}

    def write_audit(**kwargs):
        """捕获审计写入参数用于断言。"""
        captured.update(kwargs)

    record = SystemServiceAuditRecord(
        identity=PluginInvocationIdentity(
            caller_plugin_id="sample-plugin",
            final_user_id=9,
            project_ids=("project-1",),
            invocation_id="request-9",
            source="http",
        ),
        service="users",
        operation="profile.read",
        effect="read",
        level="sensitive_read",
    )

    with patch("src.apps.core.audit.actions.write_registered_audit", side_effect=write_audit):
        PluginCapabilityGateway._audit_system_service_call(record)

    assert captured["action_id"] == "plugin.system_service.invoke"
    assert captured["actor"] == 9
    assert captured["target_type"] == "system_service"
    assert captured["target_id"] == "users.profile.read"
    assert captured["payload"] == {
        "caller_plugin_id": "sample-plugin",
        "final_user_id": 9,
        "project_ids": ["project-1"],
        "invocation_id": "request-9",
        "source": "http",
        "service": "users",
        "operation": "profile.read",
        "effect": "read",
        "audit_level": "sensitive_read",
        "result": "succeeded",
    }


def test_gateway_system_service_audit_runs_inside_trusted_host_import_boundary():
    """系统服务审计在受信宿主导入边界内执行。"""
    trusted = {"active": False, "entered": 0}

    @contextmanager
    def trusted_imports():
        """模拟宿主受信导入边界，进入时置为激活。"""
        trusted["entered"] += 1
        trusted["active"] = True
        try:
            yield
        finally:
            trusted["active"] = False

    def write_audit(**_kwargs):
        """断言审计写入时受信边界处于激活状态。"""
        assert trusted["active"] is True

    record = SystemServiceAuditRecord(
        identity=PluginInvocationIdentity(
            caller_plugin_id="inventory-consumer-fixture",
            final_user_id=None,
            project_ids=(),
            invocation_id="inventory-worker",
            source="worker",
        ),
        service="nodes",
        operation="inventory.online.list",
        effect="read",
        level="sensitive_read",
    )

    with (
        patch(
            "src.apps.plugin.core.sdk_adapter.trusted_internal_imports",
            side_effect=trusted_imports,
        ),
        patch("src.apps.core.audit.actions.write_registered_audit", side_effect=write_audit),
    ):
        PluginCapabilityGateway._audit_system_service_call(record)

    assert trusted == {"active": False, "entered": 1}


def test_gateway_data_dispatch_uses_current_plugin_grants_and_trusted_actor():
    """数据派发使用当前插件授权与受信调用身份。"""
    seen = {}

    class DataGateway:
        """记录数据网关构造参数与调用的替身。"""

        def __init__(self, *, plugin_id, identity, grants):
            """记录插件 id、调用身份与授权集合。"""
            seen["plugin_id"] = plugin_id
            seen["identity"] = identity
            seen["grants"] = grants

        def call(self, repository, operation, request):
            """记录仓储、操作与请求并返回成功标记。"""
            seen["request"] = (repository, operation, request)
            return "ok"

    original_data_gateway = plugin_data.PluginDataGateway
    plugin_data.PluginDataGateway = DataGateway
    try:
        model_grant = object()
        plugin = SimpleNamespace(
            plugin_id="sample-plugin",
            context=SimpleNamespace(capability_set=SimpleNamespace(plugin_models=(model_grant,))),
        )
        gateway = PluginCapabilityGateway(plugin, {"api_version": 2})
        invocation = create_invocation_context(
            caller_plugin_id="system", target_plugin_id="sample-plugin", capability="plugin.route",
            callable_name="read_records", actor_user_id=9, request_id="request-9",
        )

        with InvocationContextManager(invocation):
            assert gateway.call_data("Record", "list", DataQuery()) == "ok"
    finally:
        plugin_data.PluginDataGateway = original_data_gateway

    assert seen["plugin_id"] == "sample-plugin"
    assert seen["identity"].final_user_id == 9
    assert seen["request"][0:2] == ("Record", "list")
    assert seen["grants"] == (model_grant,)


def test_gateway_runs_system_service_handler_outside_plugin_sandbox_context():
    """系统服务 handler 是宿主代码，不能继承调用方插件的沙箱导入限制。"""
    import importlib

    from src.apps.plugin.core.sandbox import (
        current_plugin_id,
        enter_plugin_context,
        exit_plugin_context,
        install_import_guard,
        uninstall_import_guard,
    )

    probe = "src.apps.plugin.core.__host_import_probe__"
    observed: dict[str, object] = {}

    def handler(identity, request):
        """宿主 handler：模拟 LLM 网关惰性导入宿主内部模块。"""
        observed["plugin_id"] = current_plugin_id()
        try:
            importlib.import_module(probe)
        except ModuleNotFoundError:
            observed["import_allowed"] = True
        return UserSummariesResponse(users=())

    operation = SystemOperationSpec(
        name="summaries.read",
        request_type=UserSummariesRequest,
        response_type=UserSummariesResponse,
        handler=handler,
        effect="read",
    )
    registry = SystemServiceRegistry((SystemServiceSpec("users", (operation,)),))
    original_module_registry = module_registry.default_module_registry
    module_registry.default_module_registry = SimpleNamespace(plugin_service_registry=lambda: registry)
    gateway = PluginCapabilityGateway(
        SimpleNamespace(
            plugin_id="sample-plugin",
            context=SimpleNamespace(
                capability_set=SimpleNamespace(
                    system_operations=(SystemOperationGrant("users", "summaries.read", "显示创建人"),),
                )
            ),
        ),
        {"api_version": 2},
    )
    invocation = create_invocation_context(
        caller_plugin_id="system", target_plugin_id="sample-plugin", capability="plugin.route",
        callable_name="read_records", actor_user_id=9, request_id="request-host-context",
    )
    install_import_guard()
    token = enter_plugin_context("sample-plugin", ["users.summaries.read"])
    try:
        with pytest.raises(ImportError, match="插件无权直接导入"):
            importlib.import_module(probe)
        with InvocationContextManager(invocation):
            result = gateway.call_system("users", "summaries.read", UserSummariesRequest((1,)))
    finally:
        exit_plugin_context(token)
        uninstall_import_guard()
        module_registry.default_module_registry = original_module_registry

    assert result.users == ()
    assert observed == {"plugin_id": "", "import_allowed": True}
    assert current_plugin_id() == ""
