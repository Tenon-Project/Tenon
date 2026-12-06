"""命令域工具与审批流测试。

核心安全边界：
- 审批未通过时**绝不执行**命令（拒绝路径不能"先执行再报告"）
- 跨用户读取别人的命令任务是"不存在"
- 命令提交经宿主统一门控（禁用命令、审批钩子、审计）

审批流测试用真实数据库记录，不 mock 审批本身——那正是要验证的部分。
"""
from __future__ import annotations

import pytest
from asgiref.sync import sync_to_async
from django.utils import timezone

from src.apps.agent import repositories as repo
from src.apps.agent.models import AgentApproval, ApprovalStatus, ToolCallStatus
from src.apps.agent.tools import approval_flow, command_data
from src.apps.agent.tools.base import RiskLevel, ToolContext, ToolOutcome, ToolSpec
from src.apps.agent.tools.command import COMMAND_TOOLS
from src.apps.agent.tools.gate import execute_tool


@pytest.fixture
def user(db):
    """带 super_admin 角色的用户。

    命令状态读取会经宿主的组权限校验（`group_resolver`），普通用户没有组
    授权时会被拒。这里用超管身份，让本文件专注于「命令域工具的语义」与
    「审批门控」；组权限本身的测试属宿主 `apps.group.manager` 的职责。
    """
    from src.apps.user_manager.models import User
    from src.tests.security.fixtures import make_user_super_admin

    created = User.objects.create(
        userName="agent_cmd_user", password="x", passwordSalt="salt-cmd-user",
    )
    make_user_super_admin(created)
    return created


@pytest.fixture
def run_context(user):
    """一个带 run 的上下文（审批必须挂到 run 上）。"""
    session = repo.create_session(user, title="命令会话")
    run = repo.create_run(session.pk, user_message="执行命令")
    return ToolContext(
        user=user,
        user_id=int(user.pk),
        session_id=session.pk,
        run_id=run.pk,
    )


def test_write_tool_requires_cluster_permission():
    """执行命令必须声明 clusterTask 权限。"""
    spec = next(item for item in COMMAND_TOOLS if item.name == "command_execute")

    assert spec.risk_level is RiskLevel.WRITE
    assert spec.required_permission == "cluster.task.manage"


def test_read_tools_are_plan_mode_allowed():
    """只读命令工具可用于计划模式，写工具不能。"""
    read_specs = [item for item in COMMAND_TOOLS if item.risk_level is RiskLevel.READ]
    assert read_specs
    assert all(item.plan_mode_allowed for item in read_specs)

    write_spec = next(item for item in COMMAND_TOOLS if item.name == "command_execute")
    assert write_spec.plan_mode_allowed is False


def test_execute_requires_group_id_and_shell(user):
    """缺参数时明确报错，不静默提交空命令。"""
    spec = next(item for item in COMMAND_TOOLS if item.name == "command_execute")
    context = ToolContext(user=user, user_id=int(user.pk))

    with pytest.raises(ValueError, match="group_id"):
        spec.handler({}, context)
    with pytest.raises(ValueError, match="shell"):
        spec.handler({"group_id": 1}, context)


@pytest.mark.django_db
def test_command_status_of_other_user_is_not_found(user):
    """别人的任务按不存在处理：不区分错误类型以免泄露存在性。"""
    from src.apps.group.commandExecution.models import ClusterExecute
    from src.apps.group.manager.models import Node_Group
    from src.apps.user_manager.models import User

    other = User.objects.create(
        userName="agent_cmd_other", password="x", passwordSalt="salt-cmd-other",
    )
    group = Node_Group.objects.create(name="cmd-group", description="")
    task = ClusterExecute.objects.create(
        group=group, user=other, shell="ls", base_path="",
    )

    with pytest.raises(ValueError, match="不存在"):
        command_data.get_command_status(user, str(task.uuid))


@pytest.mark.django_db
def test_command_status_truncates_long_output(user, monkeypatch):
    """输出被截断到上限，避免整段塞进 LLM 上下文。"""
    from src.apps.group.commandExecution.models import ClusterExecute
    from src.apps.group.commandExecution.services.execute_service import ExecuteService
    from src.apps.group.manager.models import Node_Group

    group = Node_Group.objects.create(name="cmd-group-2", description="")
    task = ClusterExecute.objects.create(
        group=group, user=user, shell="ls", base_path="",
    )
    monkeypatch.setattr(
        ExecuteService, "get_node_result_list",
        staticmethod(lambda task_uuid, user: [
            {"node_name": f"node{index}", "result": "x" * 10}
            for index in range(command_data.MAX_OUTPUT_LINES + 5)
        ]),
    )

    payload = command_data.get_command_status(user, str(task.uuid))

    assert len(payload["output_lines"]) == command_data.MAX_OUTPUT_LINES
    assert payload["truncated"] is True


@pytest.mark.django_db
def test_command_status_reports_phase(user):
    """状态取自 `phase` 字段（模型里没有 `status`）。"""
    from src.apps.group.commandExecution.models import ClusterExecute
    from src.apps.group.manager.models import Node_Group

    group = Node_Group.objects.create(name="cmd-group-3", description="")
    task = ClusterExecute.objects.create(
        group=group, user=user, shell="ls", base_path="", phase="executing",
    )

    payload = command_data.get_command_status(user, str(task.uuid))

    assert payload["status"] == "executing"


def _write_spec() -> ToolSpec:
    """一个写工具声明（不带 handler，只测门控）。"""
    return ToolSpec(
        name="dangerous_write",
        description="写操作",
        parameters_schema={"type": "object", "properties": {}},
        risk_level=RiskLevel.WRITE,
    )


@pytest.mark.django_db
def test_create_approval_records_tool_call_and_approval(user, run_context):
    """审批创建时同时落 tool_call 与 approval，且 tool_call 进入待审批状态。"""
    spec = _write_spec()

    approval = approval_flow.create_tool_approval(
        spec, {"target": "node-a"}, run_context,
    )

    assert approval is not None
    assert approval.status == ApprovalStatus.PENDING
    from src.apps.agent.models import AgentToolCall
    tool_call = AgentToolCall.objects.get(pk=approval.tool_call_id)
    assert tool_call.status == ToolCallStatus.WAITING_APPROVAL
    assert tool_call.risk_level == "write"


@pytest.mark.django_db
def test_create_approval_sanitizes_arguments(user, run_context):
    """参数里的凭据在落库前被脱敏。"""
    spec = _write_spec()

    approval = approval_flow.create_tool_approval(
        spec,
        {"api_key": "sk-super-secret", "target": "node-a"},
        run_context,
    )

    from src.apps.agent.models import AgentToolCall
    tool_call = AgentToolCall.objects.get(pk=approval.tool_call_id)
    assert tool_call.args_redacted["api_key"] == "***REDACTED***"
    assert tool_call.args_redacted["target"] == "node-a"


@pytest.mark.django_db
def test_create_approval_without_run_id_returns_none(user):
    """没有运行上下文时无法建审批，返回 None 让调用方拒绝执行。"""
    spec = _write_spec()
    context = ToolContext(user=user, user_id=int(user.pk))

    assert approval_flow.create_tool_approval(spec, {}, context) is None


@pytest.mark.django_db(transaction=True)
@pytest.mark.asyncio
async def test_request_approval_returns_pending_then_rejected(user, run_context):
    """挂起语义：创建即返回 pending；拒绝落库后状态对齐。"""
    spec = _write_spec()
    outcome = await approval_flow.request_approval(spec, {}, run_context)

    # 关键：pending 不是拒绝——本轮正常收尾，决策在之后发生。
    assert outcome.approved is False
    assert outcome.status == ApprovalStatus.PENDING

    await sync_to_async(repo.decide_approval)(
        approver=user,
        approval_id=outcome.approval_id,
        status=ApprovalStatus.REJECTED,
        reason="不允许",
    )
    # 决策落库即为本测试的边界；tool_call 推进到 denied 由续跑路径负责
    # （`_resume_after_decision` → `resume_after_approval`）。
    record = await sync_to_async(AgentApproval.objects.get)(pk=outcome.approval_id)
    assert record.status == ApprovalStatus.REJECTED


@pytest.mark.django_db(transaction=True)
@pytest.mark.asyncio
async def test_request_approval_returns_pending_then_approved(user, run_context):
    """挂起语义：创建即返回 pending；批准落库后记录与状态一致。"""
    spec = _write_spec()
    outcome = await approval_flow.request_approval(spec, {}, run_context)

    assert outcome.approved is False
    assert outcome.status == ApprovalStatus.PENDING

    await sync_to_async(repo.decide_approval)(
        approver=user,
        approval_id=outcome.approval_id,
        status=ApprovalStatus.APPROVED,
    )
    approved_record = await sync_to_async(approval_flow.load_approved_record)(
        outcome.approval_id,
    )
    assert approved_record is not None
    tool_call = await sync_to_async(_tool_call_for_approval)(outcome.approval_id)
    # 挂起路径下 tool_call 停在 waiting_approval，续跑批准时才推进——
    # 这里验证"批准记录可被恢复路径读到"。
    assert tool_call.status == ToolCallStatus.WAITING_APPROVAL


def _pending_approval():
    """取一条待审批记录（同步，供线程池调用）。

    Returns
    -------
    AgentApproval | None
        待审批记录。
    """
    return AgentApproval.objects.filter(status=ApprovalStatus.PENDING).first()


def _tool_call_for_approval(approval_id):
    """按审批取对应的工具调用。

    Parameters
    ----------
    approval_id:
        审批主键。

    Returns
    -------
    AgentToolCall
        工具调用记录。
    """
    from src.apps.agent.models import AgentToolCall

    approval = AgentApproval.objects.get(pk=approval_id)
    return AgentToolCall.objects.get(pk=approval.tool_call_id)


@pytest.mark.django_db(transaction=True)
@pytest.mark.asyncio
async def test_rejected_approval_prevents_execution(user, run_context):
    """审批未通过时**绝不执行**工具——这是最关键的安全断言。

    用一个会记录自己是否被调用的 handler：拒绝路径必须完全绕过它。
    """
    executed: list[str] = []

    def handler(args, context):
        """记录被调用。"""
        executed.append("called")
        return {"ok": True}

    spec = ToolSpec(
        name="guarded_write",
        description="写",
        parameters_schema={"type": "object", "properties": {}},
        risk_level=RiskLevel.WRITE,
        handler=handler,
    )

    # 构造一个已被拒绝的审批。
    approval = await sync_to_async(approval_flow.create_tool_approval)(
        spec, {}, run_context,
    )
    from src.apps.agent.models import AgentToolCall
    await sync_to_async(repo.set_tool_call_status)(
        approval.tool_call_id, status=ToolCallStatus.DENIED,
    )
    await sync_to_async(
        AgentApproval.objects.filter(pk=approval.pk).update
    )(status=ApprovalStatus.REJECTED, decision_at=timezone.now())

    # 门控层看到未批准，直接返回拒绝。
    result = await execute_tool(
        spec, {}, run_context,
        approval_record=await sync_to_async(AgentApproval.objects.get)(pk=approval.pk),
    )

    assert result.outcome is ToolOutcome.DENIED
    assert executed == []