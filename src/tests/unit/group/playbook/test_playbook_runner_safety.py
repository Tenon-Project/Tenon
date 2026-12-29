"""Playbook 安全特性集成测试：audit_level 执行管控 + 危险命令自动升级。"""
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from src.apps.group.playbook.services.dangerous_command_detector import detect


def _make_run(audit_level="low", playbook=None):
    """构造一个待执行的 PlaybookRun 桩对象。"""
    run = MagicMock()
    run.status = "pending"
    run.completed_at = None
    run.started_at = None
    run.playbook_id = "playbook-uuid"
    run.target_group_id = 1
    run.started_by_id = 1
    run.variables = {}
    run.current_step = 0
    run.uuid = "run-uuid"
    run.save = MagicMock()
    if playbook is None:
        playbook = MagicMock()
        playbook.audit_level = audit_level
    run.playbook = playbook
    return run


def _make_step(template_body="echo hello", order=0, name="step1"):
    """构造一个 PlaybookStep 桩对象及其命令模板。"""
    step = MagicMock()
    step.order = order
    step.name = name
    step.on_failure = "stop"
    step.register_as = ""
    step.params_override = {}
    step.rollback_template = None
    step.rollback_params = {}
    template = MagicMock()
    template.body = template_body
    template.params_schema = []
    step.template = template
    return step


class _SyncQueryset:
    """同步可迭代的假查询集，替代 ORM 的链式过滤结果。"""

    def __init__(self, items):
        """保存待返回的元素列表。"""
        self._items = list(items)
    def select_related(self, *a):
        """忽略预取参数并返回自身以维持链式调用。"""
        return self
    def order_by(self, *a):
        """忽略排序参数并返回自身以维持链式调用。"""
        return self
    def __iter__(self):
        """按保存顺序迭代元素。"""
        return iter(self._items)


def _sta(fn, **kw):
    """sync_to_async 替身：返回立即执行 fn 的 async 包装。"""
    async def _wrapper(*args, **kwargs):
        """异步包装：立即执行同步函数。"""
        return fn(*args, **kwargs)
    return _wrapper


STA = "src.apps.group.playbook.services.playbook_runner.sync_to_async"
FILTER = "src.apps.group.playbook.services.playbook_runner.PlaybookStep.objects.filter"
CREATE_STEP_RUN = "src.apps.group.playbook.services.playbook_runner.PlaybookRunStep.objects.create"
AUTHORIZE = "src.apps.group.playbook.services.playbook_runner.PlaybookRunner._authorize_rendered_command"
RENDER = "src.apps.group.playbook.services.playbook_runner.render_template"
CE_CREATE = "src.apps.group.playbook.services.playbook_runner.ClusterExecute.objects.create"
GR = "src.apps.group.playbook.services.playbook_runner.group_resolver"
DISPATCHER = "src.apps.group.playbook.services.playbook_runner.CommandDispatcher"
AUDIT = "src.apps.group.playbook.services.playbook_runner.write_registered_audit"


def _make_dispatch_result(failed=0, total_nodes=1, phase="completed"):
    """创建模拟的 DispatchResult。"""
    from src.apps.group.commandExecution.services.dispatcher import DispatchResult
    return DispatchResult(
        task_uuid="exec-uuid",
        phase=phase,
        total_nodes=total_nodes,
        succeeded=total_nodes - failed,
        failed=failed,
        skipped=0,
    )


class TestAuditLevelEnforcement:
    """audit_level 决定命令是否必须先经 Guard 放行。"""

    @pytest.mark.asyncio
    async def test_low_audit_level_reaches_guard_and_executes(self):
        """low 级别即使走 Guard 校验，放行后仍正常执行不阻塞。"""
        from src.apps.group.playbook.services.playbook_runner import PlaybookRunner
        run = _make_run(audit_level="low")
        step = _make_step(template_body="echo hello")

        with patch(FILTER, return_value=_SyncQueryset([step])), \
             patch(CREATE_STEP_RUN, return_value=MagicMock()), \
             patch(AUTHORIZE, new=AsyncMock(return_value=(True, ""))), \
             patch(RENDER, return_value="echo hello"), \
             patch(CE_CREATE, return_value=MagicMock(uuid="exec-uuid")), \
             patch(GR, resolve=MagicMock(return_value=MagicMock())), \
             patch(DISPATCHER, return_value=MagicMock(execute=AsyncMock(return_value=_make_dispatch_result()))), \
             patch(STA, side_effect=_sta):
            await PlaybookRunner(run).execute()

        assert run.status != "blocked"

    @pytest.mark.asyncio
    async def test_high_audit_level_blocks_when_guard_requires_confirmation(self):
        """high 级别在 Guard 未放行时进入 blocked 等待确认。"""
        from src.apps.group.playbook.services.playbook_runner import PlaybookRunner
        run = _make_run(audit_level="high")
        step = _make_step(template_body="echo hello")

        with patch(FILTER, return_value=_SyncQueryset([step])), \
             patch(CREATE_STEP_RUN, return_value=MagicMock()), \
             patch(GR, resolve=MagicMock(return_value=MagicMock())), \
             patch(AUTHORIZE, new=AsyncMock(return_value=(False, "guard-id"))), \
             patch(STA, side_effect=_sta):
            await PlaybookRunner(run).execute()

        assert run.status == "blocked"

    @pytest.mark.asyncio
    async def test_high_audit_level_allows_after_guard_confirmation(self):
        """high 级别经 Guard 确认后正常执行，不再阻塞。"""
        from src.apps.group.playbook.services.playbook_runner import PlaybookRunner
        run = _make_run(audit_level="high")
        step = _make_step(template_body="echo hello")

        with patch(FILTER, return_value=_SyncQueryset([step])), \
             patch(CREATE_STEP_RUN, return_value=MagicMock()), \
             patch(AUTHORIZE, new=AsyncMock(return_value=(True, "guard-id"))), \
             patch(RENDER, return_value="echo hello"), \
             patch(CE_CREATE, return_value=MagicMock(uuid="exec-uuid")), \
             patch(GR, resolve=MagicMock(return_value=MagicMock())), \
             patch(DISPATCHER, return_value=MagicMock(execute=AsyncMock(return_value=_make_dispatch_result()))), \
             patch(STA, side_effect=_sta):
            await PlaybookRunner(run).execute()

        assert run.status != "blocked"

    @pytest.mark.asyncio
    async def test_medium_audit_level_records_note(self):
        """medium 级别执行时写入审计备注，但不阻塞执行。"""
        from src.apps.group.playbook.services.playbook_runner import PlaybookRunner
        run = _make_run(audit_level="medium")
        step = _make_step(template_body="echo hello")

        with patch(FILTER, return_value=_SyncQueryset([step])), \
             patch(CREATE_STEP_RUN, return_value=MagicMock()), \
             patch(AUTHORIZE, new=AsyncMock(return_value=(True, ""))), \
             patch(RENDER, return_value="echo hello"), \
             patch(CE_CREATE, return_value=MagicMock(uuid="exec-uuid")), \
             patch(GR, resolve=MagicMock(return_value=MagicMock())), \
             patch(DISPATCHER, return_value=MagicMock(execute=AsyncMock(return_value=_make_dispatch_result()))), \
             patch(AUDIT) as audit_mock, \
             patch(STA, side_effect=_sta):
            await PlaybookRunner(run).execute()

        assert audit_mock.called
        assert run.status != "blocked"


class TestDangerousCommandEscalation:
    """命中危险命令时审计级别自动升级到 high。"""

    @pytest.mark.asyncio
    async def test_dangerous_command_escalates_to_high(self):
        """low 级别的危险命令被强制升级到 high，未确认时阻塞。"""
        from src.apps.group.playbook.services.playbook_runner import PlaybookRunner
        run = _make_run(audit_level="low")
        step = _make_step(template_body="rm -rf /")

        with patch(FILTER, return_value=_SyncQueryset([step])), \
             patch(CREATE_STEP_RUN, return_value=MagicMock()), \
             patch(GR, resolve=MagicMock(return_value=MagicMock())), \
             patch(AUTHORIZE, new=AsyncMock(return_value=(False, "guard-id"))), \
             patch(STA, side_effect=_sta):
            await PlaybookRunner(run).execute()

        assert run.status == "blocked"

    def test_safe_command_no_escalation(self):
        """安全命令不触发任何危险模式，因而不升级审计级别。"""
        assert len(detect("echo hello && ls -la")) == 0

    def test_dangerous_command_detected_in_step(self):
        """步骤正文中的 rm -rf / 被危险命令检测器命中。"""
        results = detect("rm -rf /")
        assert len(results) >= 1
        assert any(r.pattern_id == "rm_rf_root" for r in results)

    @pytest.mark.asyncio
    async def test_dangerous_command_with_guard_confirmation_passes(self):
        """危险命令经 Guard 确认后放行执行，并留下审计记录。"""
        from src.apps.group.playbook.services.playbook_runner import PlaybookRunner
        run = _make_run(audit_level="low")
        step = _make_step(template_body="rm -rf /")

        with patch(FILTER, return_value=_SyncQueryset([step])), \
             patch(CREATE_STEP_RUN, return_value=MagicMock()), \
             patch(AUTHORIZE, new=AsyncMock(return_value=(True, "guard-id"))), \
             patch(RENDER, return_value="rm -rf /"), \
             patch(CE_CREATE, return_value=MagicMock(uuid="exec-uuid")), \
             patch(GR, resolve=MagicMock(return_value=MagicMock())), \
             patch(DISPATCHER, return_value=MagicMock(execute=AsyncMock(return_value=_make_dispatch_result()))), \
             patch(AUDIT), \
             patch(STA, side_effect=_sta):
            await PlaybookRunner(run).execute()

        assert run.status != "blocked"


class TestComputeEffectiveAuditLevel:
    """有效审计级别按风险集合计算的规则。"""

    def test_low_stays_low_without_risks(self):
        """无风险时 low 级别保持不变。"""
        from src.apps.group.playbook.services.playbook_runner import _compute_effective_audit_level
        assert _compute_effective_audit_level("low", []) == "low"

    def test_medium_stays_medium_without_risks(self):
        """无风险时 medium 级别保持不变。"""
        from src.apps.group.playbook.services.playbook_runner import _compute_effective_audit_level
        assert _compute_effective_audit_level("medium", []) == "medium"

    def test_high_stays_high_without_risks(self):
        """无风险时 high 级别保持不变。"""
        from src.apps.group.playbook.services.playbook_runner import _compute_effective_audit_level
        assert _compute_effective_audit_level("high", []) == "high"

    def test_any_risk_escalates_to_high(self):
        """存在任一风险时一律升级到 high。"""
        from src.apps.group.playbook.services.playbook_runner import _compute_effective_audit_level
        risk = MagicMock()
        assert _compute_effective_audit_level("low", [risk]) == "high"
        assert _compute_effective_audit_level("medium", [risk]) == "high"

    def test_invalid_level_defaults_to_low(self):
        """非法级别名回落为 low，不抛异常。"""
        from src.apps.group.playbook.services.playbook_runner import _compute_effective_audit_level
        assert _compute_effective_audit_level("invalid", []) == "low"


def test_guard_payload_matches_requires_same_shell_and_binding():
    """Guard 审批只对同一渲染命令与目标绑定生效。"""
    from src.apps.group.playbook.services.playbook_runner import PlaybookRunner

    binding = {
        "run_uuid": "run-1",
        "step_uuid": "step-1",
        "step_order": 0,
        "operation": "execute",
        "target_group_id": 1,
        "node_uuids": ["node-a"],
    }
    payload = {**binding, "shell": "echo ok"}
    assert PlaybookRunner._guard_payload_matches(
        payload,
        shell_command="echo ok",
        binding=binding,
    )
    assert not PlaybookRunner._guard_payload_matches(
        {**payload, "shell": "echo changed"},
        shell_command="echo ok",
        binding=binding,
    )
    assert not PlaybookRunner._guard_payload_matches(
        {**payload, "node_uuids": ["node-b"]},
        shell_command="echo ok",
        binding=binding,
    )


def test_playbook_guard_execute_enqueues_bound_run():
    """Guard 通过后重新入队 Playbook worker，并携带 Guard id。"""
    from types import SimpleNamespace

    from src.apps.group.playbook.guard_handlers import PlaybookRunGuard

    ctx = SimpleNamespace(
        guard_id="00000000-0000-0000-0000-000000000099",
        payload={"run_uuid": "run-1"},
    )
    with patch(
        "src.apps.group.playbook.tasks.enqueue_playbook_run",
    ) as enqueue:
        result = PlaybookRunGuard().execute(ctx)

    assert result.ok is True
    assert result.accepted is True
    enqueue.assert_called_once_with(
        "run-1",
        approval_request_uuid="00000000-0000-0000-0000-000000000099",
    )
