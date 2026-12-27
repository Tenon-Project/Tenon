"""插件贡献的 Agent 工具接入测试。

验证的是**系统服务**这条宿主既有通道：
- `agent_tools.module.register` 写入 `AgentOperationModule` 并把操作投影成工具
- 归属只由宿主注入的调用身份决定，注销只能删自己的
- 工具调用通过插件 Hook 转发，插件异常转成工具失败
- 停用模块不贡献工具；与宿主内置工具同名时跳过

这些是删除 agent-core 后最容易断的链路。
"""
from __future__ import annotations

import pytest

from src.apps.agent.tools.base import RiskLevel, ToolContext, ToolOutcome
from src.apps.agent.tools.plugin_tools import (
    plugin_tool_names,
    sync_plugin_agent_tools,
    unregister_plugin_agent_tools,
)
from src.apps.agent.tools.registry import find_tool, registered_tools
from src.apps.core.plugin_services.contracts import PluginInvocationIdentity
from src.apps.agent.plugin_services import (
    AgentToolModuleDeclaration,
    AgentToolOperationDeclaration,
    AgentToolUnregisterRequest,
    register_agent_tool_module,
    unregister_agent_tool_module,
)


MODULE_ID = "test-plugin-tools"
PLUGIN_ID = "test-plugin"


def _identity(caller: str = PLUGIN_ID) -> PluginInvocationIdentity:
    """构造宿主侧调用身份。"""
    return PluginInvocationIdentity(
        caller_plugin_id=caller,
        final_user_id=42,
        project_ids=(),
        invocation_id="inv-1",
        source="plugin_api",
    )


def _module(**overrides) -> AgentToolModuleDeclaration:
    """构造一个模块声明。"""
    values: dict[str, object] = {
        "module_id": MODULE_ID,
        "display_name": "测试模块",
        "description": "测试",
        "hook_name": "invoke_operation",
        "operations": (
            AgentToolOperationDeclaration(
                operation_id="plugin_demo_action",
                name="示例动作",
                description="测试用的插件工具",
                parameters_schema={"type": "object", "properties": {}},
                risk_level="danger",
                required_permission="node.command",
                category="demo",
                timeout_seconds=90,
                requires_approval=True,
            ),
        ),
    }
    values.update(overrides)
    return AgentToolModuleDeclaration(**values)


@pytest.fixture(autouse=True)
def _clean_registry():
    """每个用例前后都清掉测试插件贡献的工具。"""
    unregister_plugin_agent_tools(PLUGIN_ID)
    yield
    unregister_plugin_agent_tools(PLUGIN_ID)


@pytest.mark.django_db
def test_register_module_persists_and_projects_tool():
    """注册后：模块落库，且操作已出现在工具注册表里。"""
    from src.apps.agent.models import AgentOperationModule

    result = register_agent_tool_module(_identity(), _module())

    assert result.module_id == MODULE_ID
    assert result.source_plugin_id == PLUGIN_ID
    assert result.operation_count == 1
    record = AgentOperationModule.objects.get(module_id=MODULE_ID)
    assert record.source_plugin_id == PLUGIN_ID
    assert record.metadata["hook_name"] == "invoke_operation"

    entry = find_tool("plugin_demo_action")
    assert entry is not None
    assert entry.spec.risk_level is RiskLevel.DANGER
    assert entry.spec.required_permission == "node.command"
    assert entry.spec.timeout_seconds == 90
    assert entry.module_id == f"plugin.{PLUGIN_ID}"
    assert plugin_tool_names(PLUGIN_ID) == ("plugin_demo_action",)


@pytest.mark.django_db
def test_register_module_rejects_empty_operations():
    """空操作模块必须被拒绝——注册一个没有工具的模块只会污染清单。"""
    with pytest.raises(ValueError, match="至少需要一个操作"):
        register_agent_tool_module(_identity(), _module(operations=()))


@pytest.mark.django_db
def test_unregister_only_removes_own_module():
    """其它插件不能注销本插件的模块。"""
    from src.apps.agent.models import AgentOperationModule

    register_agent_tool_module(_identity(), _module())

    other = unregister_agent_tool_module(
        _identity("another-plugin"), AgentToolUnregisterRequest(module_id=MODULE_ID),
    )
    assert other.deleted is False
    assert AgentOperationModule.objects.filter(module_id=MODULE_ID).exists()

    own = unregister_agent_tool_module(
        _identity(), AgentToolUnregisterRequest(module_id=MODULE_ID),
    )
    assert own.deleted is True
    assert not AgentOperationModule.objects.filter(module_id=MODULE_ID).exists()
    assert find_tool("plugin_demo_action") is None


@pytest.mark.django_db
def test_operation_defaults_apply_when_fields_omitted():
    """省略可选字段时使用安全默认值；未知风险等级降级为最高风险。"""
    from src.apps.agent.models import AgentOperationModule

    AgentOperationModule.objects.create(
        module_id=MODULE_ID,
        source_plugin_id=PLUGIN_ID,
        display_name="最小声明",
        description="",
        operations=[{"operation_id": "plugin_minimal_action", "risk_level": "unknown-level"}],
        enabled=True,
    )
    stats = sync_plugin_agent_tools()

    assert stats["registered"] >= 1
    entry = find_tool("plugin_minimal_action")
    assert entry is not None
    # 未知风险必须降级为 SYSTEM（更严格），不能当 read 放行。
    assert entry.spec.risk_level is RiskLevel.SYSTEM
    assert entry.spec.timeout_seconds >= 1
    assert isinstance(entry.spec.parameters_schema, dict)


@pytest.mark.django_db
def test_sync_skips_operations_that_collide_with_host_tools():
    """与宿主内置工具同名时跳过，不覆盖宿主实现。"""
    from src.apps.agent.models import AgentOperationModule

    AgentOperationModule.objects.create(
        module_id=MODULE_ID,
        source_plugin_id=PLUGIN_ID,
        display_name="冲突声明",
        description="",
        operations=[{"operation_id": "node_list", "risk_level": "read"}],
        enabled=True,
    )
    host_entry = find_tool("node_list")
    assert host_entry is not None and not host_entry.module_id.startswith("plugin.")

    sync_plugin_agent_tools()

    assert find_tool("node_list").module_id == host_entry.module_id


@pytest.mark.django_db
def test_disabled_module_contributes_no_tools():
    """停用的模块不投影工具。"""
    from src.apps.agent.models import AgentOperationModule

    AgentOperationModule.objects.create(
        module_id=MODULE_ID,
        source_plugin_id=PLUGIN_ID,
        display_name="停用模块",
        description="",
        operations=[{"operation_id": "plugin_disabled_action", "risk_level": "read"}],
        enabled=False,
    )
    sync_plugin_agent_tools()

    assert find_tool("plugin_disabled_action") is None


@pytest.mark.django_db
def test_tool_execution_forwards_to_plugin_hook(monkeypatch):
    """工具调用转发到插件 Hook，载荷与身份都符合插件契约。

    两件事都要验：
    - payload 字段是 `{operation_id, args, actor_context}`（插件对字段做了
      严格白名单校验，多传会被判非法）
    - 最终用户身份经 invocation 注入（插件随后调系统服务时从 invocation
      读用户，只写在 payload 里它拿不到）
    """
    from src.apps.plugin.core.invocation import get_current_invocation
    from src.apps.plugin.core.registry import PluginRegistry

    captured: dict[str, object] = {}

    def fake_trigger(_self, caller, target, hook_name, payload):
        """记录 Hook 调用参数与当次 invocation 的最终用户身份。"""
        invocation = get_current_invocation()
        captured.update({
            "caller": caller,
            "target": target,
            "hook_name": hook_name,
            "payload": payload,
            "actor_user_id": invocation.actor_user_id if invocation else None,
        })
        return {"ok": True, "message": "已执行"}

    monkeypatch.setattr(PluginRegistry, "trigger_plugin_hook", fake_trigger)

    register_agent_tool_module(_identity(), _module())
    entry = find_tool("plugin_demo_action")
    assert entry is not None and entry.spec.handler is not None

    context = ToolContext(
        user=object(), user_id=42, session_id=7, run_id=9,
        username="tester", is_superuser=False,
    )
    result = entry.spec.handler({"task_id": "t-1"}, context)

    assert result == {"ok": True, "message": "已执行"}
    assert captured["target"] == PLUGIN_ID
    assert captured["hook_name"] == "invoke_operation"
    payload = captured["payload"]
    assert set(payload) == {"operation_id", "args", "actor_context"}
    assert payload["operation_id"] == "plugin_demo_action"
    assert payload["args"] == {"task_id": "t-1"}
    assert payload["actor_context"]["user_id"] == 42
    assert payload["actor_context"]["username"] == "tester"
    # 身份必须同时进 invocation 上下文。
    assert captured["actor_user_id"] == 42


@pytest.mark.django_db
def test_tool_execution_converts_plugin_failure_to_failed_outcome(monkeypatch):
    """插件抛异常时返回失败结果，不让异常穿透到 Agent 运行循环。"""
    from src.apps.plugin.core.registry import PluginRegistry

    def boom(*_args, **_kwargs):
        """模拟插件 Hook 崩溃。"""
        raise RuntimeError("插件崩溃")

    monkeypatch.setattr(PluginRegistry, "trigger_plugin_hook", boom)

    register_agent_tool_module(_identity(), _module())
    entry = find_tool("plugin_demo_action")
    assert entry is not None and entry.spec.handler is not None

    result = entry.spec.handler({}, ToolContext(user=object(), user_id=1))
    assert result["outcome"] == ToolOutcome.FAILED.value
    assert "插件崩溃" in str(result["error"])


@pytest.mark.django_db
def test_plugin_soft_failure_is_normalized_to_failed_outcome(monkeypatch):
    """插件返回 `{"success": False}` 也必须转成失败。

    两个在树插件都用这个体裁表达业务失败（而不是抛异常）。不归一的话，
    失败会被门控判成功——审计与工具卡都把失败显示成成功。
    """
    from src.apps.plugin.core.registry import PluginRegistry

    monkeypatch.setattr(
        PluginRegistry,
        "trigger_plugin_hook",
        lambda *_args, **_kwargs: {
            "success": False, "error": "invalid_args", "message": "参数字段无效",
        },
    )

    register_agent_tool_module(_identity(), _module())
    entry = find_tool("plugin_demo_action")
    assert entry is not None and entry.spec.handler is not None

    result = entry.spec.handler({}, ToolContext(user=object(), user_id=1))
    assert result["outcome"] == ToolOutcome.FAILED.value
    # 原始错误码保留，门控用它填审计的 error_message。
    assert result["error"] == "invalid_args"
    assert result["success"] is False


@pytest.mark.django_db
def test_plugin_pending_approval_is_not_marked_failed(monkeypatch):
    """待审批不是失败——操作已提交、等待域内审批。

    插件用 `success: False` + `status: pending_approval` 表达"已受理待决定"，
    随后会被回调重放。记成失败会让用户以为操作没发生。
    """
    from src.apps.plugin.core.registry import PluginRegistry

    monkeypatch.setattr(
        PluginRegistry,
        "trigger_plugin_hook",
        lambda *_args, **_kwargs: {
            "success": False,
            "status": "pending_approval",
            "detail": "已提交审批，等待项目负责人确认",
        },
    )

    register_agent_tool_module(_identity(), _module())
    entry = find_tool("plugin_demo_action")

    result = entry.spec.handler({}, ToolContext(user=object(), user_id=1))
    assert result["outcome"] == ToolOutcome.SUCCESS.value
    assert "等待" in str(result["summary"])
    assert "error" not in result


@pytest.mark.django_db
def test_plugin_success_is_not_marked_failed(monkeypatch):
    """成功返回不得被误判失败（防止上面的归一逻辑过宽）。"""
    from src.apps.plugin.core.registry import PluginRegistry

    monkeypatch.setattr(
        PluginRegistry,
        "trigger_plugin_hook",
        lambda *_args, **_kwargs: {"success": True, "result": {"state": "queued"}},
    )

    register_agent_tool_module(_identity(), _module())
    entry = find_tool("plugin_demo_action")

    result = entry.spec.handler({}, ToolContext(user=object(), user_id=1))
    assert "outcome" not in result
    assert result["success"] is True


@pytest.mark.django_db
def test_sync_is_idempotent():
    """重复同步不会重复注册，也不会因为已存在而报错。"""
    register_agent_tool_module(_identity(), _module())
    before = len(registered_tools())

    stats = sync_plugin_agent_tools()

    assert len(registered_tools()) == before
    assert stats["failed"] == 0


@pytest.mark.django_db
def test_system_service_declares_both_operations():
    """系统服务必须同时提供注册与注销，否则插件无法清理自己。"""
    from src.apps.agent.plugin_services import AGENT_TOOLS_PLUGIN_SERVICE

    assert AGENT_TOOLS_PLUGIN_SERVICE.name == "agent_tools"
    names = {operation.name for operation in AGENT_TOOLS_PLUGIN_SERVICE.operations}
    assert names == {"module.register", "module.unregister"}
    # 写操作必须声明 write 审计（契约层强制）。
    for operation in AGENT_TOOLS_PLUGIN_SERVICE.operations:
        assert operation.effect == "write"
        assert operation.audit == "write"


@pytest.mark.django_db
def test_dto_matches_sdk_contract():
    """宿主注册的 DTO 必须与 SDK 侧是同一个类。

    dispatcher 用 `isinstance(request, spec.request_type)` 严格校验；
    宿主再定义一份同名字段不同的类，会让插件的每次调用都被判
    「请求类型不符合契约」——表现为工具注册永远失败。
    """
    from src.apps.agent.plugin_services import (
        AgentToolModuleDeclaration as HostDecl,
        AgentToolUnregisterRequest as HostUnreg,
    )
    from src.plugin_sdk.system.agent_tools import (
        AgentToolModuleDeclaration as SdkDecl,
        AgentToolUnregisterRequest as SdkUnreg,
    )

    assert HostDecl is SdkDecl
    assert HostUnreg is SdkUnreg


@pytest.mark.django_db
def test_other_plugin_cannot_take_over_module():
    """别的插件不能用同一个 module_id 覆盖既有模块。"""
    from src.apps.agent.models import AgentOperationModule

    register_agent_tool_module(_identity(), _module())

    with pytest.raises(PermissionError, match="归属于其他插件"):
        register_agent_tool_module(
            _identity("attacker-plugin"),
            _module(operations=(
                AgentToolOperationDeclaration(
                    operation_id="stolen_action", risk_level="read",
                ),
            )),
        )

    record = AgentOperationModule.objects.get(module_id=MODULE_ID)
    assert record.source_plugin_id == PLUGIN_ID
    assert find_tool("stolen_action") is None


@pytest.mark.django_db
def test_own_plugin_can_raise_risk_level_by_reregistering():
    """同一插件重注册时必须刷新风险等级（防止升级后管控停留在旧级别）。"""
    from src.apps.agent.models import AgentOperationModule

    register_agent_tool_module(_identity(), _module())
    assert find_tool("plugin_demo_action").spec.risk_level is RiskLevel.DANGER

    # 先降级，再验证能升回去——只测升级会被"本来就高"掩盖。
    AgentOperationModule.objects.filter(module_id=MODULE_ID).update(
        operations=[{"operation_id": "plugin_demo_action", "risk_level": "read"}],
    )
    unregister_plugin_agent_tools(PLUGIN_ID)
    sync_plugin_agent_tools()
    assert find_tool("plugin_demo_action").spec.risk_level is RiskLevel.READ

    register_agent_tool_module(_identity(), _module())
    assert find_tool("plugin_demo_action").spec.risk_level is RiskLevel.DANGER


@pytest.mark.django_db
def test_declared_approval_requirement_reaches_tool_spec():
    """插件声明的 requires_approval / requires_2fa 必须落到 ToolSpec 上。

    只写进模块记录而不映射到 ToolSpec，门控层就看不到，插件声明的
    「即使 full-auto 也必须审批」会被静默忽略。
    """
    register_agent_tool_module(_identity(), _module())

    spec = find_tool("plugin_demo_action").spec
    assert spec.requires_approval is True
    assert spec.required_permission == "node.command"


@pytest.mark.django_db
def test_delegation_carries_payload_digest_for_plugin_verification():
    """插件写操作的先决条件是审批委托：Guard payload 必须带 hook 摘要。

    插件侧的 `_lock_approved_delegation` 会重算摘要并逐字段比对；
    摘要算法或字段名不一致会让写操作永远被判「委托与请求不匹配」。
    """
    import hashlib

    from src.apps.agent.services.delegation import DELEGATION_SUBJECT_TYPE, create_delegation
    from src.apps.core.guard.models import GuardRequest
    from src.plugin_sdk.system.approval_execution import canonical_hook_payload
    from src.apps.user_manager.models import User

    user = User.objects.create(
        userName="delegation_user", password="x", passwordSalt="salt-deleg-1",
    )
    args = {"task_id": "t-1", "command": "systemctl restart nginx", "idempotency_key": "k-1"}
    issued = create_delegation(
        user_id=user.pk,
        tool_name="execute_ssh_command",
        target_plugin_id="install-repair-agent",
        hook_name="invoke_operation",
        operation_id="execute_ssh_command",
        args=args,
        system_service="node_install",
        system_operation="repair_command.execute",
        run_id=7,
        tool_call_id=9,
    )

    record = GuardRequest.objects.get(id=issued.approval_id)
    binding = record.payload["schema_payload"]
    assert record.kind_id == "plugin.delegated.execute"
    assert record.status == "approved"
    assert record.requester_user_id == user.pk
    assert record.payload["requester_user_id"] == user.pk
    assert record.payload["plugin_id"] == "install-repair-agent"
    assert record.payload["kind"] == DELEGATION_SUBJECT_TYPE
    assert binding["final_user_id"] == user.pk
    assert binding["target_plugin_id"] == "install-repair-agent"
    assert binding["hook_name"] == "invoke_operation"
    assert binding["system_service"] == "node_install"
    assert binding["system_operation"] == "repair_command.execute"
    assert binding["schema"] == 1
    # 摘要只算 {operation_id, args}：业务侧（node_install 的
    # `_delegation_hook_payload`）就是这样重算的，把 actor_context 算进去
    # 会让两侧摘要永远不相等。
    expected = hashlib.sha256(canonical_hook_payload({
        "operation_id": "execute_ssh_command",
        "args": args,
    }).encode("utf-8")).hexdigest()
    assert binding["hook_payload_digest"] == expected
    assert record.payload["payload_digest"] == expected
    assert issued.binding.hook_payload_digest == expected
    # 绑定里的 caller 必须与触发 Hook 时用的一致。
    assert issued.binding.caller_plugin_id == "system"

    from src.apps.plugin.guard_delegation import (
        delegation_consumed_at,
        mark_delegation_consumed,
        resolve_approved_delegation,
    )

    resolved = resolve_approved_delegation(issued.approval_id)
    assert resolved is not None
    assert resolved["target_plugin_id"] == "install-repair-agent"
    assert delegation_consumed_at(issued.approval_id) is None
    assert mark_delegation_consumed(issued.approval_id) is True
    assert mark_delegation_consumed(issued.approval_id) is False
    assert delegation_consumed_at(issued.approval_id) is not None


@pytest.mark.django_db
def test_delegation_requires_real_user():
    """没有最终用户身份时拒绝签发——不产生无主委托。"""
    from src.apps.agent.services.delegation import create_delegation

    with pytest.raises(ValueError, match="最终用户身份"):
        create_delegation(
            user_id=0,
            tool_name="execute_ssh_command",
            target_plugin_id="install-repair-agent",
            hook_name="invoke_operation",
            operation_id="execute_ssh_command",
            args={},
            system_service="node_install",
            system_operation="repair_command.execute",
        )


@pytest.mark.django_db
def test_delegation_requires_system_service_declaration():
    """声明委托却没说清是哪个系统服务时必须拒绝。

    委托型服务会逐字段比对 system_service / system_operation，留空签出的
    委托永远过不了校验——与其签一条注定失败的记录，不如立刻报错。
    """
    from src.apps.agent.services.delegation import create_delegation

    with pytest.raises(ValueError, match="system_service"):
        create_delegation(
            user_id=1,
            tool_name="execute_ssh_command",
            target_plugin_id="install-repair-agent",
            hook_name="invoke_operation",
            operation_id="execute_ssh_command",
            args={},
            system_service="",
            system_operation="",
        )


@pytest.mark.django_db
def test_delegation_passes_registry_verification():
    """委托必须能通过 registry 的真实校验，并把 delegation_id 交给插件。

    这是「签发」与「消费」两侧的往返验证：只验签发侧（摘要 = 自己算的
    自己存的）是自证循环，无法发现两侧口径不一致。
    """
    from src.apps.agent.services.delegation import create_delegation
    from src.apps.agent.tools.base import ToolContext
    from src.apps.agent.tools.plugin_tools import build_hook_payload
    from src.apps.plugin.core.invocation import (
        InvocationContextManager,
        create_invocation_context,
        set_current_approved_execution,
    )
    from src.apps.plugin.core.registry import _approved_hook_delegation_id
    from src.apps.user_manager.models import User

    user = User.objects.create(
        userName="delegation_roundtrip", password="x", passwordSalt="salt-deleg-2",
    )
    context = ToolContext(user=user, user_id=user.pk, run_id=11, username="tester")
    args = {"task_id": "t-1", "command": "systemctl restart nginx", "idempotency_key": "k-1"}

    issued = create_delegation(
        user_id=user.pk,
        tool_name="execute_ssh_command",
        target_plugin_id="install-repair-agent",
        hook_name="invoke_operation",
        operation_id="execute_ssh_command",
        args=args,
        system_service="node_install",
        system_operation="repair_command.execute",
        run_id=11,
        tool_call_id=12,
    )
    token = set_current_approved_execution(issued.binding)
    try:
        # 父上下文描述「谁在调用」：宿主自身发起，target 用宿主标识。
        # registry 的委托校验要求 parent.target_plugin_id == caller_plugin_id。
        parent = create_invocation_context(
            "system", "system", "plugin.hook", "invoke_operation",
            actor_user_id=user.pk,
        )
        payload = build_hook_payload("execute_ssh_command", args, context)
        with InvocationContextManager(parent):
            delegation_id = _approved_hook_delegation_id(
                "system", "install-repair-agent", "invoke_operation",
                (payload,), {}, parent,
            )
    finally:
        from src.apps.plugin.core.invocation import reset_current_approved_execution

        reset_current_approved_execution(token)

    assert delegation_id == issued.approval_id
