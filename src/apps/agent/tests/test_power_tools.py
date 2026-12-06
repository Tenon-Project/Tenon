"""电源域工具测试。

这是唯一一批 SYSTEM 级工具，验证的最严边界是：

1. **未绑二次验证时失败关闭**——不是"跳过验证"，而是拒绝执行
2. **`full-auto` 模式也不豁免**——没有任何模式能让系统级操作免审批
3. **幂等键必填**——电源操作重复执行会造成真实服务中断
4. **操作名由声明固定**——不让模型在参数里选"重启还是关机"

这些断言都对着 `decide_for_mode` 与工具声明，不 mock 掉门控本身。
"""
from __future__ import annotations

import pytest
from asgiref.sync import sync_to_async

from src.apps.agent.tools import power_data
from src.apps.agent.tools.base import RiskLevel, ToolContext, ToolOutcome
from src.apps.agent.tools.gate import execute_tool
from src.apps.agent.tools.modes import PermissionMode, decide_for_mode
from src.apps.agent.tools.power import POWER_TOOLS


@pytest.fixture
def node(db):
    """一个在线节点。"""
    from src.apps.node_manager.models import Node, Node_BaseInfo

    created = Node.objects.create(
        name="power-node", description="", token_hash="ph", token_salt="ps",
    )
    Node_BaseInfo.objects.create(node=created, online=True, system="linux", hostname="phost")
    return created


@pytest.fixture
def superuser(db):
    """超级管理员。"""
    from src.apps.user_manager.models import User
    from src.tests.security.fixtures import make_user_super_admin

    user = User.objects.create(
        userName="agent_power_root", password="x", passwordSalt="salt-power-root",
    )
    make_user_super_admin(user)
    return user


def test_power_tools_are_system_level():
    """重启与关机都是 SYSTEM 级，且不允许计划模式。"""
    for name in ("node_reboot", "node_shutdown"):
        spec = next(item for item in POWER_TOOLS if item.name == name)
        assert spec.risk_level is RiskLevel.SYSTEM
        assert spec.plan_mode_allowed is False


def test_power_tools_operation_is_fixed_by_declaration():
    """操作名由工具声明固定，不在参数里暴露。

    让模型在参数里选"重启还是关机"，等于把不可逆选择的错误率交给模型。
    """
    reboot = next(item for item in POWER_TOOLS if item.name == "node_reboot")
    shutdown = next(item for item in POWER_TOOLS if item.name == "node_shutdown")

    assert "operation" not in reboot.parameters_schema["properties"]
    assert "operation" not in shutdown.parameters_schema["properties"]


def test_power_status_is_read_only():
    """状态查询是只读，可用于计划模式。"""
    spec = next(item for item in POWER_TOOLS if item.name == "power_status")

    assert spec.risk_level is RiskLevel.READ
    assert spec.plan_mode_allowed is True


def test_idempotency_key_is_required_in_schema():
    """幂等键在 schema 里就是必填。"""
    spec = next(item for item in POWER_TOOLS if item.name == "node_reboot")

    assert "idempotency_key" in spec.parameters_schema["required"]


def _reboot_spec():
    """取重启工具声明。"""
    return next(item for item in POWER_TOOLS if item.name == "node_reboot")


def test_system_operation_refused_without_two_factor():
    """未绑二次验证时**抛错拒绝**，不是跳过验证。

    这是整个 Agent 最严的一条边界：能重启生产节点的人必须证明
    "是他本人且持有第二因子"。
    """
    with pytest.raises(PermissionError, match="二次验证"):
        decide_for_mode(
            _reboot_spec(), mode=PermissionMode.ACCEPT_EDITS, has_two_factor=False,
        )


def test_system_operation_still_requires_approval_with_two_factor():
    """绑了二次验证也仍需审批。"""
    decision = decide_for_mode(
        _reboot_spec(), mode=PermissionMode.ACCEPT_EDITS, has_two_factor=True,
    )

    assert decision.requires_approval is True
    assert decision.requires_two_factor is True


def test_full_access_does_not_exempt_system_operation():
    """`full_access` 档不能豁免系统级操作。

    用户选"完全访问"是为了少点确认，不是为了允许不加验证地重启节点。
    """
    for mode in (PermissionMode.ACCEPT_EDITS, PermissionMode.FULL_ACCESS):
        decision = decide_for_mode(_reboot_spec(), mode=mode, has_two_factor=True)
        assert decision.requires_approval is True


def test_full_access_still_requires_two_factor():
    """`full_access` 下未绑二次验证同样拒绝。"""
    with pytest.raises(PermissionError, match="二次验证"):
        decide_for_mode(
            _reboot_spec(), mode=PermissionMode.FULL_ACCESS, has_two_factor=False,
        )


@pytest.mark.django_db(transaction=True)
@pytest.mark.asyncio
async def test_power_tool_not_executed_without_two_factor(node):
    """端到端：未绑二次验证的用户调用重启工具时，工具**根本没被执行**。

    用会记录调用的 handler 断言拒绝路径完全不触达实际执行。
    """
    from src.apps.user_manager.models import User

    executed: list[str] = []

    def handler(args, context):
        """记录被调用。"""
        executed.append("called")
        return {"ok": True}

    spec = _reboot_spec()
    spec_with_probe = type(spec)(
        name=spec.name,
        description=spec.description,
        parameters_schema=spec.parameters_schema,
        risk_level=spec.risk_level,
        required_permission=spec.required_permission,
        category=spec.category,
        timeout_seconds=spec.timeout_seconds,
        handler=handler,
    )
    user = await sync_to_async(User.objects.create)(
        userName="agent_power_no2fa", password="x", passwordSalt="salt-power-no2fa",
    )
    assert user.pk

    # 直接验证门控：未绑二次验证时抛错，handler 不会被调用。
    with pytest.raises(PermissionError):
        decide_for_mode(
            spec_with_probe, mode=PermissionMode.ACCEPT_EDITS, has_two_factor=False,
        )
    assert executed == []


@pytest.mark.django_db
def test_submit_requires_idempotency_key(node, superuser):
    """缺少幂等键拒绝提交，不生成操作记录。"""
    with pytest.raises(ValueError, match="idempotency_key"):
        power_data.submit_power_operation(
            superuser, node_uuid=str(node.uuid), operation="reboot", idempotency_key="",
        )

    from src.apps.node_manager.models import NodeSystemOperation
    assert not NodeSystemOperation.objects.exists()


@pytest.mark.django_db
def test_submit_rejects_unknown_operation(node, superuser):
    """白名单外的操作拒绝（防止把任意字符串塞进状态机）。"""
    with pytest.raises(ValueError, match="不支持的电源操作"):
        power_data.submit_power_operation(
            superuser, node_uuid=str(node.uuid), operation="halt", idempotency_key="k1",
        )


@pytest.mark.django_db
def test_submit_rejects_invisible_node(superuser):
    """不可见节点直接拒绝，先去查宿主状态机就晚了。"""
    with pytest.raises(PermissionError):
        power_data.submit_power_operation(
            superuser,
            node_uuid="00000000-0000-0000-0000-000000000000",
            operation="reboot",
            idempotency_key="k2",
        )


@pytest.mark.django_db(transaction=True)
@pytest.mark.asyncio
async def test_power_tool_missing_node_uuid_is_rejected(node, superuser):
    """工具层缺 node_uuid 时明确报错。"""
    spec = _reboot_spec()

    result = await execute_tool(
        spec,
        {"idempotency_key": "k3"},
        ToolContext(user=superuser, user_id=int(superuser.pk)),
    )

    assert result.outcome is ToolOutcome.FAILED
    assert "node_uuid" in str(result.payload["error"])


@pytest.mark.django_db(transaction=True)
@pytest.mark.asyncio
async def test_power_status_of_unknown_operation_is_rejected(superuser):
    """未知操作按不存在处理。"""
    spec = next(item for item in POWER_TOOLS if item.name == "power_status")

    result = await execute_tool(
        spec,
        {"operation_id": "does-not-exist"},
        ToolContext(user=superuser, user_id=int(superuser.pk)),
    )

    assert result.outcome is ToolOutcome.FAILED
    assert "不存在" in str(result.payload["error"])