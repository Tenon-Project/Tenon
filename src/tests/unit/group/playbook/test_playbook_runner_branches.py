"""PlaybookRunner 分支覆盖测试 — 回滚路径、continue-on-error、无步骤、变量超限、模板错误、回滚无模板。

覆盖分支：
1. execute: no steps → status=completed 直接返回
2. execute: step on_failure=continue → 继续执行下一步
3. execute: step on_failure=rollback → 回滚后 status=rolled_back
4. execute: step on_failure=stop (default) → status=failed
5. _execute_step: 变量名超长截断
6. _execute_step: step.register_as 非空 → 注册变量
7. _rollback: rollback_template 为 None → 跳过回滚
8. _rollback: rollback_template 存在 → 执行回滚
9. _rollback: 回滚模板渲染异常 → 捕获异常
10. _variables_too_large: 正常大小 → False
11. _variables_too_large: 超限 → True
12. _variables_too_large: 序列化异常 → True
13. _collect_playbook_risks: 正常步骤
14. _collect_playbook_risks: 步骤加载异常
15. _write_medium_audit_note: 有风险 vs 无风险
"""
from unittest.mock import AsyncMock, MagicMock, patch

import pytest


def _make_run(audit_level="low", playbook=None, variables=None):
    """构造一个待执行的 PlaybookRun 桩对象。"""
    run = MagicMock()
    run.status = "pending"
    run.completed_at = None
    run.started_at = None
    run.playbook_id = "playbook-uuid"
    run.target_group_id = 1
    run.started_by_id = 1
    run.variables = variables or {}
    run.current_step = 0
    run.uuid = "run-uuid"
    run.save = MagicMock()
    if playbook is None:
        playbook = MagicMock()
        playbook.audit_level = audit_level
    run.playbook = playbook
    run.target_group = MagicMock()
    run.started_by = MagicMock()
    return run


def _make_step(
    template_body="echo hello",
    order=0,
    name="step1",
    on_failure="stop",
    register_as="",
    params_override=None,
    rollback_template=None,
    rollback_params=None,
):
    """构造一个 PlaybookStep 桩对象，含其命令模板与回滚模板。"""
    step = MagicMock()
    step.order = order
    step.name = name
    step.on_failure = on_failure
    step.register_as = register_as
    step.params_override = params_override or {}
    step.rollback_template = rollback_template
    step.rollback_params = rollback_params or {}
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
        """立即同步执行原函数并返回结果。"""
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


class TestNoStepsPath:
    """execute: 无步骤 → 直接 completed。"""

    @pytest.mark.asyncio
    async def test_no_steps_returns_completed(self):
        """无任何步骤时 execute 直接返回 completed，不下发命令。"""
        from src.apps.group.playbook.services.playbook_runner import PlaybookRunner
        run = _make_run(audit_level="low")

        with patch(FILTER, return_value=_SyncQueryset([])), \
             patch(AUTHORIZE, new=AsyncMock(return_value=(True, ""))), \
             patch(STA, side_effect=_sta):
            result = await PlaybookRunner(run).execute()

        assert result.status == "completed"


class TestContinueOnError:
    """execute: on_failure=continue → 继续下一步。"""

    @pytest.mark.asyncio
    async def test_continue_on_error_proceeds_to_next_step(self):
        """on_failure=continue 时第一步失败仍继续执行后续步骤。"""
        from src.apps.group.playbook.services.playbook_runner import PlaybookRunner
        run = _make_run(audit_level="low")
        step1 = _make_step(order=1, on_failure="continue")
        step2 = _make_step(order=2, on_failure="stop")
        step_run1 = MagicMock()
        step_run1.status = "pending"
        step_run2 = MagicMock()
        step_run2.status = "pending"
        call_count = 0

        def _create_step_run(**kwargs):
            """按调用次序返回对应的步骤执行记录桩。"""
            nonlocal call_count
            call_count += 1
            return step_run1 if call_count == 1 else step_run2

        def _execute_step_side_effect(step, step_run, variables):
            """第一步抛错，其余步骤正常返回。"""
            if step.order == 1:
                raise RuntimeError("step1 failed")
            return None

        with patch(FILTER, return_value=_SyncQueryset([step1, step2])), \
             patch(CREATE_STEP_RUN, side_effect=_create_step_run), \
             patch(AUTHORIZE, new=AsyncMock(return_value=(True, ""))), \
             patch(RENDER, return_value="cmd"), \
             patch(CE_CREATE, return_value=MagicMock(uuid="exec-uuid")), \
             patch(GR, resolve=MagicMock(return_value=MagicMock())), \
             patch(DISPATCHER, return_value=MagicMock(execute=AsyncMock(return_value=_make_dispatch_result()))), \
             patch("src.apps.group.playbook.services.playbook_runner.Log"), \
             patch.object(PlaybookRunner, "_execute_step", side_effect=_execute_step_side_effect), \
             patch(STA, side_effect=_sta):
            result = await PlaybookRunner(run).execute()

        assert step_run1.status == "failed"
        assert result.status == "completed"


class TestRollbackPath:
    """execute: on_failure=rollback → 执行回滚。"""

    @pytest.mark.asyncio
    async def test_rollback_path_sets_rolled_back_status(self):
        """on_failure=rollback 时执行回滚并把 run 置为 rolled_back。"""
        from src.apps.group.playbook.services.playbook_runner import PlaybookRunner
        run = _make_run(audit_level="low")
        step1 = _make_step(order=1, on_failure="rollback")
        step_run1 = MagicMock()
        step_run1.status = "pending"
        rollback_template = MagicMock()
        rollback_template.name = "rollback-tpl"
        step1.rollback_template = rollback_template
        step1.rollback_params = {}

        with patch(FILTER, return_value=_SyncQueryset([step1])), \
             patch(CREATE_STEP_RUN, return_value=step_run1), \
             patch(AUTHORIZE, new=AsyncMock(return_value=(True, ""))), \
             patch(RENDER, return_value="cmd"), \
             patch(CE_CREATE, return_value=MagicMock(uuid="exec-uuid")), \
             patch(GR, resolve=MagicMock(return_value=MagicMock())), \
             patch(DISPATCHER, return_value=MagicMock(execute=AsyncMock(return_value=_make_dispatch_result()))), \
             patch("src.apps.group.playbook.services.playbook_runner.Log"), \
             patch.object(PlaybookRunner, "_execute_step", side_effect=RuntimeError("step failed")), \
             patch.object(PlaybookRunner, "_rollback", return_value=None), \
             patch(STA, side_effect=_sta):
            result = await PlaybookRunner(run).execute()

        assert result.status == "rolled_back"
        assert step_run1.status == "failed"

    @pytest.mark.asyncio
    async def test_rollback_no_template_skips(self):
        """_rollback: rollback_template 为 None → 跳过回滚。"""
        from src.apps.group.playbook.services.playbook_runner import PlaybookRunner
        run = _make_run()
        step = _make_step(order=1, on_failure="rollback")
        step.rollback_template = None
        step_run = MagicMock()
        step_run.status = "pending"

        runner = PlaybookRunner(run)
        await runner._rollback(step, step_run, {})
        step_run.save.assert_not_called()

    @pytest.mark.asyncio
    async def test_rollback_with_template_executes(self):
        """_rollback: rollback_template 存在 → 执行回滚。"""
        from src.apps.group.playbook.services.playbook_runner import PlaybookRunner
        run = _make_run()
        step = _make_step(order=1, on_failure="rollback")
        rollback_tpl = MagicMock()
        rollback_tpl.name = "rollback-tpl"
        step.rollback_template = rollback_tpl
        step.rollback_params = {"key": "val"}
        step_run = MagicMock()
        step_run.status = "pending"

        runner = PlaybookRunner(run)

        with patch(RENDER, return_value="rollback-cmd"), \
             patch(AUTHORIZE, new=AsyncMock(return_value=(True, ""))), \
             patch(CE_CREATE, return_value=MagicMock(uuid="rb-exec-uuid")), \
             patch(GR, resolve=MagicMock(return_value=MagicMock())), \
             patch(DISPATCHER, return_value=MagicMock(execute=AsyncMock(return_value=_make_dispatch_result()))), \
             patch(STA, side_effect=_sta):
            await runner._rollback(step, step_run, {})

        step_run.save.assert_called()

    @pytest.mark.asyncio
    async def test_rollback_exception_is_caught(self):
        """_rollback: 模板渲染异常 → 捕获异常，不向上传播。"""
        from src.apps.group.playbook.services.playbook_runner import PlaybookRunner
        run = _make_run()
        step = _make_step(order=1, on_failure="rollback")
        rollback_tpl = MagicMock()
        rollback_tpl.name = "rollback-tpl"
        step.rollback_template = rollback_tpl
        step.rollback_params = {}
        step_run = MagicMock()

        runner = PlaybookRunner(run)

        with patch(RENDER, side_effect=Exception("render error")), \
             patch(STA, side_effect=_sta):
            await runner._rollback(step, step_run, {})


class TestStopOnFailure:
    """执行：on_failure=stop（默认）→ 状态为 failed。"""

    @pytest.mark.asyncio
    async def test_stop_on_failure_sets_failed_status(self):
        """默认的 on_failure=stop 使步骤失败后整个 run 置为 failed。"""
        from src.apps.group.playbook.services.playbook_runner import PlaybookRunner
        run = _make_run(audit_level="low")
        step1 = _make_step(order=1, on_failure="stop")
        step_run1 = MagicMock()
        step_run1.status = "pending"

        with patch(FILTER, return_value=_SyncQueryset([step1])), \
             patch(CREATE_STEP_RUN, return_value=step_run1), \
             patch(AUTHORIZE, new=AsyncMock(return_value=(True, ""))), \
             patch(RENDER, return_value="cmd"), \
             patch(CE_CREATE, return_value=MagicMock(uuid="exec-uuid")), \
             patch(GR, resolve=MagicMock(return_value=MagicMock())), \
             patch(DISPATCHER, return_value=MagicMock(execute=AsyncMock(return_value=_make_dispatch_result()))), \
             patch("src.apps.group.playbook.services.playbook_runner.Log"), \
             patch.object(PlaybookRunner, "_execute_step", side_effect=RuntimeError("fail")), \
             patch(STA, side_effect=_sta):
            result = await PlaybookRunner(run).execute()

        assert result.status == "failed"
        assert step_run1.status == "failed"


class TestVariablesTooLarge:
    """_variables_too_large 静态方法分支。"""

    def test_normal_variables_not_too_large(self):
        """常规大小的变量上下文判定为未超限。"""
        from src.apps.group.playbook.services.playbook_runner import PlaybookRunner
        assert PlaybookRunner._variables_too_large({"key": "value"}) is False

    def test_oversized_variables(self):
        """单个变量值超过阈值时判定为超限。"""
        from src.apps.group.playbook.services.playbook_runner import PlaybookRunner
        big_vars = {"key": "x" * 70000}
        assert PlaybookRunner._variables_too_large(big_vars) is True

    def test_serialization_exception_returns_true(self):
        """无法序列化的变量（自引用）保守判定为超限。"""
        from src.apps.group.playbook.services.playbook_runner import PlaybookRunner
        d = {}
        d["self"] = d
        assert PlaybookRunner._variables_too_large(d) is True

    @pytest.mark.asyncio
    async def test_variables_too_large_stops_execution(self):
        """变量上下文超限 → run status=failed。"""
        from src.apps.group.playbook.services.playbook_runner import PlaybookRunner
        run = _make_run(audit_level="low", variables={"key": "value"})
        step1 = _make_step(order=1, on_failure="stop")
        step_run1 = MagicMock()
        step_run1.status = "pending"

        with patch(FILTER, return_value=_SyncQueryset([step1])), \
             patch(CREATE_STEP_RUN, return_value=step_run1), \
             patch(AUTHORIZE, new=AsyncMock(return_value=(True, ""))), \
             patch.object(PlaybookRunner, "_variables_too_large", return_value=True), \
             patch(STA, side_effect=_sta):
            result = await PlaybookRunner(run).execute()

        assert result.status == "failed"
        assert step_run1.status == "failed"


class TestVariableRegistration:
    """_execute_step: register_as 分支。"""

    @pytest.mark.asyncio
    async def test_register_as_stores_variable(self):
        """register_as 非空时把执行结果注册进变量上下文。"""
        from src.apps.group.playbook.services.playbook_runner import PlaybookRunner
        run = _make_run(audit_level="low")
        step = _make_step(order=1, register_as="my_var")
        step_run = MagicMock()
        step_run.status = "pending"
        variables = {}

        runner = PlaybookRunner(run)

        with patch(AUTHORIZE, new=AsyncMock(return_value=(True, ""))), \
             patch(RENDER, return_value="echo hello"), \
             patch(CE_CREATE, return_value=MagicMock(uuid="exec-uuid")), \
             patch(GR, resolve=MagicMock(return_value=MagicMock())), \
             patch(DISPATCHER, return_value=MagicMock(execute=AsyncMock(return_value=_make_dispatch_result()))), \
             patch("src.apps.group.playbook.services.playbook_runner.Log"), \
             patch(STA, side_effect=_sta):
            await runner._execute_step(step, step_run, variables)

        assert "my_var" in variables
        assert variables["my_var"]["task_uuid"] == "exec-uuid"

    @pytest.mark.asyncio
    async def test_register_as_truncates_long_name(self):
        """过长的变量名被截断到 64 字符以内。"""
        from src.apps.group.playbook.services.playbook_runner import PlaybookRunner
        run = _make_run(audit_level="low")
        long_name = "a" * 100
        step = _make_step(order=1, register_as=long_name)
        step_run = MagicMock()
        step_run.status = "pending"
        variables = {}

        runner = PlaybookRunner(run)

        with patch(AUTHORIZE, new=AsyncMock(return_value=(True, ""))), \
             patch(RENDER, return_value="echo hello"), \
             patch(CE_CREATE, return_value=MagicMock(uuid="exec-uuid")), \
             patch(GR, resolve=MagicMock(return_value=MagicMock())), \
             patch(DISPATCHER, return_value=MagicMock(execute=AsyncMock(return_value=_make_dispatch_result()))), \
             patch("src.apps.group.playbook.services.playbook_runner.Log"), \
             patch(STA, side_effect=_sta):
            await runner._execute_step(step, step_run, variables)

        assert len(list(variables.keys())[0]) == 64

    @pytest.mark.asyncio
    async def test_no_register_as_no_variable(self):
        """register_as 为空时不向变量上下文写入任何键。"""
        from src.apps.group.playbook.services.playbook_runner import PlaybookRunner
        run = _make_run(audit_level="low")
        step = _make_step(order=1, register_as="")
        step_run = MagicMock()
        step_run.status = "pending"
        variables = {}

        runner = PlaybookRunner(run)

        with patch(AUTHORIZE, new=AsyncMock(return_value=(True, ""))), \
             patch(RENDER, return_value="echo hello"), \
             patch(CE_CREATE, return_value=MagicMock(uuid="exec-uuid")), \
             patch(GR, resolve=MagicMock(return_value=MagicMock())), \
             patch(DISPATCHER, return_value=MagicMock(execute=AsyncMock(return_value=_make_dispatch_result()))), \
             patch("src.apps.group.playbook.services.playbook_runner.Log"), \
             patch(STA, side_effect=_sta):
            await runner._execute_step(step, step_run, variables)

        assert len(variables) == 0


class TestCollectPlaybookRisks:
    """_collect_playbook_risks 静态方法分支。"""

    def test_normal_steps(self):
        """正常步骤中命中危险模式时被收集为风险项。"""
        from src.apps.group.playbook.services.playbook_runner import PlaybookRunner
        playbook = MagicMock()
        step = MagicMock()
        template = MagicMock()
        template.body = "rm -rf /"
        step.template = template
        step.order = 1

        with patch(FILTER, return_value=_SyncQueryset([step])):
            risks = PlaybookRunner._collect_playbook_risks(playbook)
        assert len(risks) >= 1

    def test_steps_load_failure(self):
        """步骤加载抛异常时返回空风险列表，不向上传播。"""
        from src.apps.group.playbook.services.playbook_runner import PlaybookRunner
        playbook = MagicMock()

        with patch(FILTER, side_effect=Exception("db error")):
            risks = PlaybookRunner._collect_playbook_risks(playbook)
        assert risks == []

    def test_empty_template_body(self):
        """模板正文为空时不产生风险项。"""
        from src.apps.group.playbook.services.playbook_runner import PlaybookRunner
        playbook = MagicMock()
        step = MagicMock()
        template = MagicMock()
        template.body = ""
        step.template = template

        with patch(FILTER, return_value=_SyncQueryset([step])):
            risks = PlaybookRunner._collect_playbook_risks(playbook)
        assert risks == []


class TestWriteMediumAuditNote:
    """_write_medium_audit_note 分支。"""

    def test_with_risks(self):
        """存在风险时审计内容点名命中的风险模式 ID。"""
        from src.apps.group.playbook.services.playbook_runner import PlaybookRunner
        run = MagicMock()
        run.uuid = "test-uuid"
        run.started_by_id = 1
        risk = MagicMock()
        risk.pattern_id = "rm_rf_root"

        with patch(AUDIT) as audit_mock:
            PlaybookRunner._write_medium_audit_note(run, [risk])
        audit_mock.assert_called_once()
        call_content = audit_mock.call_args[1].get("content", "")
        assert "rm_rf_root" in call_content

    def test_without_risks(self):
        """无风险时审计内容不含风险模式措辞。"""
        from src.apps.group.playbook.services.playbook_runner import PlaybookRunner
        run = MagicMock()
        run.uuid = "test-uuid"
        run.started_by_id = 1

        with patch(AUDIT) as audit_mock:
            PlaybookRunner._write_medium_audit_note(run, [])
        audit_mock.assert_called_once()
        call_content = audit_mock.call_args[1].get("content", "")
        assert "命中风险模式" not in call_content

    def test_exception_is_caught(self):
        """写审计失败时异常被吞掉，不影响主流程。"""
        from src.apps.group.playbook.services.playbook_runner import PlaybookRunner
        run = MagicMock()
        run.uuid = "test-uuid"
        run.started_by_id = 1

        with patch(AUDIT) as audit_mock:
            audit_mock.side_effect = Exception("audit error")
            PlaybookRunner._write_medium_audit_note(run, [])

    def test_no_started_by_id(self):
        """缺少发起人时审计 actor 回落为 0（系统身份）。"""
        from src.apps.group.playbook.services.playbook_runner import PlaybookRunner
        run = MagicMock()
        run.uuid = "test-uuid"
        run.started_by_id = None

        with patch(AUDIT) as audit_mock:
            PlaybookRunner._write_medium_audit_note(run, [])
        audit_mock.assert_called_once()
        call_args = audit_mock.call_args
        assert call_args[1].get("actor") == 0


class TestGuardPendingBlocksRun:
    """Guard 未放行 → run 进入 blocked，等待确认/审批。"""

    @pytest.mark.asyncio
    async def test_guard_pending_blocks_execution(self):
        """Guard 未放行时 run 进入 blocked，不下发命令。"""
        from src.apps.group.playbook.services.playbook_runner import PlaybookRunner
        run = _make_run(audit_level="low")
        step = _make_step(template_body="echo hello")

        with patch(FILTER, return_value=_SyncQueryset([step])), \
             patch(CREATE_STEP_RUN, return_value=MagicMock()), \
             patch(GR, resolve=MagicMock(return_value=MagicMock())), \
             patch(AUTHORIZE, new=AsyncMock(return_value=(False, "guard-id"))), \
             patch(STA, side_effect=_sta):
            result = await PlaybookRunner(run).execute()

        assert result.status == "blocked"


class TestDispatchResultChecking:
    """_execute_step: CommandDispatcher 返回失败 → 触发 on_failure 策略。"""

    @pytest.mark.asyncio
    async def test_step_fails_when_dispatch_has_failures(self):
        """dispatch_result.failed > 0 → 步骤标记为失败。"""
        from src.apps.group.playbook.services.playbook_runner import PlaybookRunner
        run = _make_run(audit_level="low")
        step = _make_step(order=1, on_failure="stop")
        step_run = MagicMock()
        step_run.status = "pending"
        variables = {}

        runner = PlaybookRunner(run)

        with patch(AUTHORIZE, new=AsyncMock(return_value=(True, ""))), \
             patch(RENDER, return_value="echo hello"), \
             patch(CE_CREATE, return_value=MagicMock(uuid="exec-uuid")), \
             patch(GR, resolve=MagicMock(return_value=MagicMock())), \
             patch(DISPATCHER, return_value=MagicMock(
                 execute=AsyncMock(return_value=_make_dispatch_result(failed=2, total_nodes=3)))), \
             patch("src.apps.group.playbook.services.playbook_runner.Log"), \
             patch(STA, side_effect=_sta):
            with pytest.raises(RuntimeError, match="步骤执行失败"):
                await runner._execute_step(step, step_run, variables)

        assert step_run.status == "failed"

    @pytest.mark.asyncio
    async def test_step_fails_when_dispatch_aborted(self):
        """dispatch_result.phase == 'aborted' → 步骤标记为失败。"""
        from src.apps.group.playbook.services.playbook_runner import PlaybookRunner
        run = _make_run(audit_level="low")
        step = _make_step(order=1, on_failure="stop")
        step_run = MagicMock()
        step_run.status = "pending"
        variables = {}

        runner = PlaybookRunner(run)

        with patch(AUTHORIZE, new=AsyncMock(return_value=(True, ""))), \
             patch(RENDER, return_value="echo hello"), \
             patch(CE_CREATE, return_value=MagicMock(uuid="exec-uuid")), \
             patch(GR, resolve=MagicMock(return_value=MagicMock())), \
             patch(DISPATCHER, return_value=MagicMock(
                 execute=AsyncMock(return_value=_make_dispatch_result(phase="aborted")))), \
             patch("src.apps.group.playbook.services.playbook_runner.Log"), \
             patch(STA, side_effect=_sta):
            with pytest.raises(RuntimeError, match="步骤执行失败"):
                await runner._execute_step(step, step_run, variables)

        assert step_run.status == "failed"

    @pytest.mark.asyncio
    async def test_step_succeeds_when_dispatch_all_pass(self):
        """dispatch_result.failed == 0 且 phase == 'completed' → 步骤成功。"""
        from src.apps.group.playbook.services.playbook_runner import PlaybookRunner
        run = _make_run(audit_level="low")
        step = _make_step(order=1, on_failure="stop")
        step_run = MagicMock()
        step_run.status = "pending"
        variables = {}

        runner = PlaybookRunner(run)

        with patch(AUTHORIZE, new=AsyncMock(return_value=(True, ""))), \
             patch(RENDER, return_value="echo hello"), \
             patch(CE_CREATE, return_value=MagicMock(uuid="exec-uuid")), \
             patch(GR, resolve=MagicMock(return_value=MagicMock())), \
             patch(DISPATCHER, return_value=MagicMock(
                 execute=AsyncMock(return_value=_make_dispatch_result(failed=0, total_nodes=3)))), \
             patch("src.apps.group.playbook.services.playbook_runner.Log"), \
             patch(STA, side_effect=_sta):
            await runner._execute_step(step, step_run, variables)

        assert step_run.status == "completed"

    @pytest.mark.asyncio
    async def test_on_failure_continue_with_dispatch_failure(self):
        """dispatch 失败 + on_failure=continue → 继续下一步。"""
        from src.apps.group.playbook.services.playbook_runner import PlaybookRunner
        run = _make_run(audit_level="low")
        step1 = _make_step(order=1, on_failure="continue")
        step2 = _make_step(order=2, on_failure="stop")
        step_run1 = MagicMock()
        step_run1.status = "pending"
        step_run2 = MagicMock()
        step_run2.status = "pending"
        call_count = 0

        def _create_step_run(**kwargs):
            """按调用次序返回对应的步骤执行记录桩。"""
            nonlocal call_count
            call_count += 1
            return step_run1 if call_count == 1 else step_run2

        with patch(FILTER, return_value=_SyncQueryset([step1, step2])), \
             patch(CREATE_STEP_RUN, side_effect=_create_step_run), \
             patch(AUTHORIZE, new=AsyncMock(return_value=(True, ""))), \
             patch(RENDER, return_value="cmd"), \
             patch(CE_CREATE, return_value=MagicMock(uuid="exec-uuid")), \
             patch(GR, resolve=MagicMock(return_value=MagicMock())), \
             patch(DISPATCHER, return_value=MagicMock(
                 execute=AsyncMock(side_effect=[
                     _make_dispatch_result(failed=1, total_nodes=1),
                     _make_dispatch_result(failed=0, total_nodes=1),
                 ]))), \
             patch("src.apps.group.playbook.services.playbook_runner.Log"), \
             patch(STA, side_effect=_sta):
            result = await PlaybookRunner(run).execute()

        assert step_run1.status == "failed"
        assert step_run2.status == "completed"
        assert result.status == "completed"

    @pytest.mark.asyncio
    async def test_on_failure_stop_with_dispatch_failure(self):
        """dispatch 失败 + on_failure=stop → 停止执行。"""
        from src.apps.group.playbook.services.playbook_runner import PlaybookRunner
        run = _make_run(audit_level="low")
        step1 = _make_step(order=1, on_failure="stop")
        step2 = _make_step(order=2, on_failure="stop")
        step_run1 = MagicMock()
        step_run1.status = "pending"
        step_run2 = MagicMock()
        step_run2.status = "pending"
        call_count = 0

        def _create_step_run(**kwargs):
            """按调用次序返回对应的步骤执行记录桩。"""
            nonlocal call_count
            call_count += 1
            return step_run1 if call_count == 1 else step_run2

        with patch(FILTER, return_value=_SyncQueryset([step1, step2])), \
             patch(CREATE_STEP_RUN, side_effect=_create_step_run), \
             patch(AUTHORIZE, new=AsyncMock(return_value=(True, ""))), \
             patch(RENDER, return_value="cmd"), \
             patch(CE_CREATE, return_value=MagicMock(uuid="exec-uuid")), \
             patch(GR, resolve=MagicMock(return_value=MagicMock())), \
             patch(DISPATCHER, return_value=MagicMock(
                 execute=AsyncMock(return_value=_make_dispatch_result(failed=1, total_nodes=1)))), \
             patch("src.apps.group.playbook.services.playbook_runner.Log"), \
             patch(STA, side_effect=_sta):
            result = await PlaybookRunner(run).execute()

        assert step_run1.status == "failed"
        assert result.status == "failed"
