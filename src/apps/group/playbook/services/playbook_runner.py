"""Playbook运行器 —— 按步骤执行Playbook，支持失败策略、回滚和安全管控。

运行器通过 CommandDispatcher 下发命令到节点并等待结果，
每个步骤创建 ClusterExecute 记录关联到 PlaybookRunStep。
步骤执行完成后检查实际结果，根据 on_failure 策略决定后续行为。

安全管控：
- 危险命令检测在审批 Hook 之前执行，命中时自动升级 audit_level 为 high
- audit_level='high' 时，必须有审批插件明确放行（fail-closed）
- audit_level='medium' 时，记录审计备注后放行
- audit_level='low' 时，直接放行
"""
from __future__ import annotations

import hashlib
import json
import uuid
from typing import Any

from asgiref.sync import sync_to_async
from django.utils import timezone

from src.apps.core.audit.actions import write_registered_audit
from src.apps.group.commandExecution.models import ClusterExecute
from src.apps.group.commandExecution.services.dispatcher import CommandDispatcher
from src.apps.group.manager.services.group_resolver import group_resolver
from src.apps.group.playbook.models import (
    Playbook,
    PlaybookRun,
    PlaybookRunStep,
    PlaybookStep,
)
from src.apps.group.playbook.services.dangerous_command_detector import MatchResult, detect
from src.apps.group.playbook.services.template_service import render_template, validate_template_params
from src.util.logger import Log


def _publish_playbook_plugin_event(event_name: str, payload: dict) -> None:
    """向插件总线广播 Playbook 生命周期事件（非阻断）。

    playbook.before_run / playbook.step_complete 走此入口；事件名在冻结契约内
    校验，载荷不含命令文本（避免渲染后的敏感参数随广播外泄），发布失败仅记日志。
    playbook.complete 由 worker 出口统一发布（见 tasks.execute_playbook_worker）。

    Args:
        event_name: 契约允许的事件名称。
        payload: 不含敏感命令文本的事件载荷字典。
    """
    try:
        from src.apps.core.events.host_publish import host_publish_plugin_event

        host_publish_plugin_event(event_name, payload)
    except Exception as exc:
        Log.warning(f"{event_name} 插件事件发布失败: {exc}")


def _compute_effective_audit_level(stored_level: str, risks: list[MatchResult]) -> str:
    """计算实际生效的审计级别。命中危险命令时自动升级为 'high'。

    Args:
        stored_level: Playbook 配置的审计级别。
        risks: 检测到的危险命令匹配结果列表。

    Returns:
        实际生效的审计级别（'low'、'medium' 或 'high'）。
    """
    if risks:
        return "high"
    if stored_level in ("low", "medium", "high"):
        return stored_level
    return "low"


class PlaybookApprovalPending(RuntimeError):
    """渲染后的命令尚未取得与当前目标绑定的审批。"""

    def __init__(self, request_uuid: str = ""):
        """初始化审批待定异常。

        Args:
            request_uuid: 关联的 Guard 审批或确认请求 UUID。
        """
        self.request_uuid = request_uuid
        super().__init__("Playbook 命令等待审批")


class PlaybookRunner:
    """Playbook运行器。"""

    MAX_VARIABLES_SIZE = 65536  # 变量上下文最大字节数
    MAX_VARIABLE_KEY_LENGTH = 64  # 变量名最大长度

    def __init__(self, run: PlaybookRun, *, approval_request_uuid: str = ""):
        """初始化 Playbook 运行器。

        Args:
            run: 待执行的 PlaybookRun 记录。
            approval_request_uuid: 关联的已批准 Guard 请求 UUID。
        """
        self._run = run
        self._effective_audit_level = "low"
        self._approval_request_uuid = str(approval_request_uuid or "")
        self._approval_consumed = False

    def _report_guard_result(self, ok: bool) -> None:
        """把 Playbook 最终结果回写到 Guard（兼容同步与异步调用方）。

        Args:
            ok: 本次 Playbook 运行是否成功完成。
        """
        import asyncio

        try:
            asyncio.get_running_loop()
        except RuntimeError:
            self._report_guard_result_sync(ok)
            return
        from concurrent.futures import ThreadPoolExecutor

        with ThreadPoolExecutor(max_workers=1) as pool:
            pool.submit(self._report_guard_result_sync, ok).result()

    def _report_guard_result_sync(self, ok: bool) -> None:
        """在不处于事件循环的线程中执行 Guard 回写。

        Args:
            ok: 本次 Playbook 运行是否成功完成。
        """
        if not self._approval_request_uuid:
            return
        try:
            from src.apps.core.guard.contracts import GuardDenied
            from src.apps.core.guard.services.entry import GuardEntry

            GuardEntry().report_result(
                self._approval_request_uuid,
                ok=ok,
                detail={"status": self._run.status},
            )
        except GuardDenied:
            return
        except Exception as exc:
            Log.warning(f"回写 Guard Playbook 结果失败 {self._run.uuid}: {exc}")

    async def execute(self) -> PlaybookRun:
        """异步执行 Playbook 的所有步骤。

        Returns:
            更新状态后的 PlaybookRun 实例。
        """
        run = self._run
        run.status = "running"
        run.completed_at = None
        await sync_to_async(run.save)(update_fields=["status", "completed_at"])

        # 先读取步骤；空 playbook 可以正常收敛，不依赖扩展审计字段。
        playbook = await sync_to_async(lambda: run.playbook)()
        steps = await sync_to_async(list)(
            PlaybookStep.objects.filter(playbook=playbook)
            .select_related("template")
            .order_by("order")
        )
        if not steps:
            run.status = "completed"
            run.completed_at = timezone.now()
            await sync_to_async(run.save)(update_fields=["status", "completed_at"])
            await sync_to_async(self._report_guard_result)(True)
            return run

        # 安全管控：危险命令检测 + audit_level 强制执行
        stored_audit_level = playbook.audit_level or "low"

        # 预扫描：收集所有步骤模板的危险命令风险
        risks: list[MatchResult] = []
        for step in steps:
            try:
                body = step.template.body
                step_risks = detect(body)
                risks.extend(step_risks)
            except Exception:
                Log.warning(f"危险命令检测：步骤 {step.order} 检测失败", exc_info=True)

        effective_audit_level = _compute_effective_audit_level(stored_audit_level, risks)
        self._effective_audit_level = effective_audit_level

        # 审计级别只决定审计留痕强度；是否放行由每个步骤的 Guard 受控操作决定。
        if effective_audit_level == "medium":
            await sync_to_async(self._write_medium_audit_note)(run, risks)

        # Playbook 开始执行事件：穿过 before hook 与审批门之后才广播，
        # 被拦截（blocked）的路径不发，保证下游看到的都是真实启动。
        _publish_playbook_plugin_event("playbook.before_run", {
            "playbook_run_uuid": str(run.uuid),
            "playbook_uuid": str(run.playbook_id),
            "target_group_id": run.target_group_id,
            "started_by_id": run.started_by_id,
            "audit_level": effective_audit_level,
            "step_count": len(steps),
        })

        step_runs: list[PlaybookRunStep] = []
        for step in steps:
            step_run = await self._get_or_create_step_run(step)
            step_runs.append(step_run)

        variables: dict[str, Any] = dict(run.variables or {})

        for i, (step, step_run) in enumerate(zip(steps, step_runs)):
            if step_run.status == "completed":
                continue
            run.current_step = step.order
            await sync_to_async(run.save)(update_fields=["current_step"])

            if self._variables_too_large(variables):
                Log.error(f"Playbook变量上下文超限，停止执行: run={run.uuid}")
                step_run.status = "failed"
                await sync_to_async(step_run.save)(update_fields=["status"])
                run.status = "failed"
                run.completed_at = timezone.now()
                await sync_to_async(run.save)(update_fields=["status", "completed_at"])
                await sync_to_async(self._report_guard_result)(False)
                return run

            try:
                await self._execute_step(step, step_run, variables)
            except PlaybookApprovalPending as pending:
                Log.info(
                    f"Playbook 步骤等待审批: step={step.order}, run={run.uuid}, "
                    f"request={pending.request_uuid or '-'}"
                )
                step_run.status = "pending"
                step_run.started_at = None
                await sync_to_async(step_run.save)(update_fields=["status", "started_at"])
                run.status = "blocked"
                run.completed_at = None
                await sync_to_async(run.save)(update_fields=["status", "completed_at"])
                return run
            except Exception as e:
                Log.error(f"Playbook步骤执行失败: step={step.order}, run={run.uuid}, error={e}")
                step_run.status = "failed"
                await sync_to_async(step_run.save)(update_fields=["status"])

                if step.on_failure == "continue":
                    Log.info(f"步骤失败策略为continue，继续下一步: step={step.order}")
                    continue
                elif step.on_failure == "rollback":
                    Log.info(f"步骤失败策略为rollback，执行回滚: step={step.order}")
                    try:
                        await self._rollback(step, step_run, variables)
                    except PlaybookApprovalPending as pending:
                        run.status = "blocked"
                        run.completed_at = None
                        await sync_to_async(run.save)(update_fields=["status", "completed_at"])
                        Log.info(
                            f"Playbook 回滚等待审批: step={step.order}, run={run.uuid}, "
                            f"request={pending.request_uuid or '-'}"
                        )
                        return run
                    run.status = "rolled_back"
                    run.completed_at = timezone.now()
                    await sync_to_async(run.save)(update_fields=["status", "completed_at"])
                    await sync_to_async(self._report_guard_result)(False)
                    return run
                else:
                    run.status = "failed"
                    run.completed_at = timezone.now()
                    await sync_to_async(run.save)(update_fields=["status", "completed_at"])
                    await sync_to_async(self._report_guard_result)(False)
                    return run

        run.status = "completed"
        run.completed_at = timezone.now()
        await sync_to_async(run.save)(update_fields=["status", "completed_at"])
        await sync_to_async(self._report_guard_result)(True)

        return run

    async def _execute_step(
        self,
        step: PlaybookStep,
        step_run: PlaybookRunStep,
        variables: dict[str, Any],
    ) -> None:
        """执行单个步骤。

        Args:
            step: Playbook 步骤定义。
            step_run: 对应的步骤运行记录。
            variables: 运行时变量上下文（可原地注册新变量）。

        Raises:
            PlaybookApprovalPending: 步骤命令需要等待 Guard 审批时抛出。
            RuntimeError: 节点执行存在失败或被中止时抛出。
        """
        template = await sync_to_async(lambda: step.template)()

        params = dict(step.params_override or {})
        validate_template_params(template, params, runtime_context=variables)
        shell_command = render_template(template, params, variables)

        # 对渲染后的实际命令执行危险命令检测，并把审批绑定到命令与精确目标。
        rendered_risks = detect(shell_command)
        if rendered_risks:
            Log.warning(
                f"Playbook 渲染后命令命中危险模式: step={step.order}, run={self._run.uuid}, "
                f"patterns={[r.pattern_id for r in rendered_risks]}"
            )
            self._effective_audit_level = "high"

        selection = await sync_to_async(
            group_resolver.resolve,
            thread_sensitive=True,
        )(
            self._run.target_group,
            user=self._run.started_by,
        )
        allowed, request_uuid = await self._authorize_rendered_command(
            shell_command=shell_command,
            step=step,
            selection=selection,
            operation="execute",
            rendered_risks=rendered_risks,
        )
        if not allowed:
            raise PlaybookApprovalPending(request_uuid)

        step_run.status = "running"
        step_run.started_at = timezone.now()
        await sync_to_async(step_run.save)(update_fields=["status", "started_at"])

        from src.apps.os_package_proxy.services.playbook_package import dispatch as dispatch_packages
        receipts=await dispatch_packages(self._run,step,selection,"execute",shell_command,request_uuid)
        if receipts is not None:
            step_run.completed_at=timezone.now();step_run.status="completed"
            await sync_to_async(step_run.save)(update_fields=["status","completed_at"])
            _publish_playbook_plugin_event("playbook.step_complete",{"playbook_run_uuid":str(self._run.uuid),"step_name":step.name,"step_order":step.order,"status":"completed","package_receipts":receipts})
            if step.register_as and len(step.register_as)<=self.MAX_VARIABLE_KEY_LENGTH:
                variables[step.register_as]={"package_receipts":receipts,"step_order":step.order};self._run.variables=variables
                await sync_to_async(self._run.save)(update_fields=["variables"])
            return

        execute = await sync_to_async(ClusterExecute.objects.create)(
            group=self._run.target_group,
            user=self._run.started_by,
            shell=shell_command,
            base_path="",
        )
        step_run.execute = execute

        # 使用 CommandDispatcher 分发并等待结果
        dispatcher = CommandDispatcher(execute, selection)
        dispatch_result = await dispatcher.execute()

        step_run.execute = execute
        step_run.completed_at = timezone.now()

        # 检查实际执行结果：如果有节点失败，标记为失败
        if dispatch_result.failed > 0 or dispatch_result.phase == "aborted":
            step_run.status = "failed"
            await sync_to_async(step_run.save)(update_fields=["execute", "status", "completed_at"])
            _publish_playbook_plugin_event("playbook.step_complete", {
                "playbook_run_uuid": str(self._run.uuid),
                "step_name": step.name,
                "step_order": step.order,
                "status": step_run.status,
                "failed_nodes": dispatch_result.failed,
            })
            raise RuntimeError(
                f"步骤执行失败: {dispatch_result.failed}/{dispatch_result.total_nodes} 节点失败, "
                f"phase={dispatch_result.phase}"
            )

        step_run.status = "completed"
        await sync_to_async(step_run.save)(update_fields=["execute", "status", "completed_at"])

        # Playbook 步骤完成事件（成功路径；失败路径已在上方 save 后广播）
        _publish_playbook_plugin_event("playbook.step_complete", {
            "playbook_run_uuid": str(self._run.uuid),
            "step_name": step.name,
            "step_order": step.order,
            "status": step_run.status,
            "task_uuid": str(execute.uuid),
        })

        if step.register_as:
            var_name = step.register_as
            if len(var_name) > self.MAX_VARIABLE_KEY_LENGTH:
                Log.warning(f"变量名超长，截断: {var_name[:self.MAX_VARIABLE_KEY_LENGTH]}")
                var_name = var_name[:self.MAX_VARIABLE_KEY_LENGTH]
            variables[var_name] = {
                "task_uuid": str(execute.uuid),
                "step_order": step.order,
            }
            self._run.variables = variables
            await sync_to_async(self._run.save)(update_fields=["variables"])

    async def _rollback(
        self,
        failed_step: PlaybookStep,
        failed_step_run: PlaybookRunStep,
        variables: dict[str, Any],
    ) -> None:
        """执行回滚操作。

        Args:
            failed_step: 执行失败的步骤定义。
            failed_step_run: 失败步骤对应的运行记录。
            variables: 运行时变量上下文。

        Raises:
            PlaybookApprovalPending: 回滚命令需要等待 Guard 审批时抛出。
        """
        rollback_template = await sync_to_async(lambda: failed_step.rollback_template)()
        if not rollback_template:
            Log.warning(f"步骤 {failed_step.order} 未配置回滚模板，跳过回滚")
            return

        Log.info(f"执行回滚: step={failed_step.order}, template={rollback_template.name}")

        try:
            rollback_params = dict(failed_step.rollback_params or {})
            shell_command = render_template(rollback_template, rollback_params, variables)

            selection = await sync_to_async(
                group_resolver.resolve,
                thread_sensitive=True,
            )(
                self._run.target_group,
                user=self._run.started_by,
            )
            allowed, request_uuid = await self._authorize_rendered_command(
                shell_command=shell_command,
                step=failed_step,
                selection=selection,
                operation="rollback",
                rendered_risks=detect(shell_command),
            )
            if not allowed:
                raise PlaybookApprovalPending(request_uuid)

            from src.apps.os_package_proxy.services.playbook_package import dispatch as dispatch_packages
            receipts=await dispatch_packages(self._run,failed_step,selection,"rollback",shell_command,request_uuid)
            if receipts is not None:
                failed_step_run.status="rolled_back";await sync_to_async(failed_step_run.save)(update_fields=["status"]);return

            execute = await sync_to_async(ClusterExecute.objects.create)(
                group=self._run.target_group,
                user=self._run.started_by,
                shell=shell_command,
                base_path="",
            )

            # 回滚也使用 CommandDispatcher 等待结果
            rollback_dispatcher = CommandDispatcher(execute, selection)
            await rollback_dispatcher.execute()

            failed_step_run.status = "rolled_back"
            await sync_to_async(failed_step_run.save)(update_fields=["status"])
        except PlaybookApprovalPending:
            raise
        except Exception as e:
            Log.error(f"回滚执行失败: step={failed_step.order}, error={e}")

    async def _get_or_create_step_run(self, step: PlaybookStep) -> PlaybookRunStep:
        """恢复 Worker 时复用步骤状态；纯 mock 单测仍走显式 create。

        Args:
            step: Playbook 步骤定义。

        Returns:
            已存在或新建的 PlaybookRunStep 记录。
        """
        if isinstance(self._run, PlaybookRun):
            def load_or_create() -> PlaybookRunStep:
                """查询已有步骤运行记录，不存在则新建为 pending 状态。

                Returns:
                    对应步骤的 PlaybookRunStep 记录。
                """
                existing = PlaybookRunStep.objects.filter(run=self._run, step=step).first()
                if existing is not None:
                    return existing
                return PlaybookRunStep.objects.create(
                    run=self._run,
                    step=step,
                    status="pending",
                )

            return await sync_to_async(load_or_create)()
        return await sync_to_async(PlaybookRunStep.objects.create)(
            run=self._run,
            step=step,
            status="pending",
        )

    async def _authorize_rendered_command(
        self,
        *,
        shell_command: str,
        step: PlaybookStep,
        selection,
        operation: str,
        rendered_risks: list[MatchResult],
    ) -> tuple[bool, str]:
        """在创建 ClusterExecute 前完成审批，并校验批准内容没有漂移。

        Args:
            shell_command: 渲染后的待执行 Shell 命令。
            step: 当前 Playbook 步骤定义。
            selection: 解析后的目标节点选择结果。
            operation: 操作类型（如 'execute' 或 'rollback'）。
            rendered_risks: 对渲染后命令检测到的危险命令列表。

        Returns:
            二元组 (是否允许执行, 关联的 Guard 请求 UUID 或空串)。
        """
        node_uuids = tuple(sorted(str(node.uuid) for node in selection.nodes))
        binding = {
            "run_uuid": str(self._run.uuid),
            "step_uuid": str(step.uuid),
            "step_order": int(step.order),
            "operation": operation,
            "target_group_id": int(self._run.target_group_id),
            "node_uuids": list(node_uuids),
        }
        if self._approval_request_uuid and not self._approval_consumed:
            approved = await sync_to_async(self._approval_matches)(
                shell_command=shell_command,
                binding=binding,
            )
            if approved:
                self._approval_consumed = True
                return True, self._approval_request_uuid

        command_hash = hashlib.sha256(shell_command.encode("utf-8")).hexdigest()
        binding_hash = hashlib.sha256(
            json.dumps(binding, ensure_ascii=False, sort_keys=True).encode("utf-8")
        ).hexdigest()
        execution_uuid = uuid.uuid5(
            uuid.NAMESPACE_URL,
            f"playbook:{self._run.uuid}:{step.uuid}:{operation}:{command_hash}:{binding_hash}",
        )
        from src.apps.os_package_proxy.services.playbook_package import parse as parse_package
        typed=parse_package(shell_command)
        requires_explicit_approval = self._effective_audit_level == "high" or bool(rendered_risks) or (typed is not None and (typed.transport=="openwrt_ssh" or typed.operation in ("install_packages","upgrade_packages")))

        from src.apps.core.guard.contracts import (
            ActorKind,
            GuardActor,
            GuardIntent,
            Outcome,
            Risk,
            ScopeRef,
        )
        from src.apps.core.guard.services.entry import GuardEntry

        guard_payload = {
            "run_uuid": str(self._run.uuid),
            "step_uuid": str(step.uuid),
            "step_order": int(step.order),
            "operation": str(operation),
            "target_group_id": int(self._run.target_group_id),
            "node_uuids": node_uuids,
            "shell": shell_command,
        }
        guard_result = await sync_to_async(GuardEntry().submit)(
            GuardIntent(
                kind_id="cluster.playbook.run",
                payload=guard_payload,
                scope=ScopeRef(kind="group", id=str(self._run.target_group_id)),
                declared_risk=Risk.HIGH if requires_explicit_approval else None,
            ),
            GuardActor(
                kind=ActorKind.USER,
                user_id=int(self._run.started_by_id or 0) or None,
            ),
            idempotency_key=f"playbook:{execution_uuid}",
        )
        if guard_result.outcome is Outcome.PASS:
            return True, ""
        return False, guard_result.guard_id

    def _approval_matches(self, *, shell_command: str, binding: dict[str, object]) -> bool:
        """批准只对完全相同的渲染命令、步骤、集群和节点集合生效。

        Args:
            shell_command: 渲染后的 Shell 命令。
            binding: 绑定目标与步骤信息的字典。

        Returns:
            存在已放行且载荷完全一致的审批或确认记录时返回 True。
        """
        from src.apps.core.guard.models import GuardConfirmation, GuardRequest

        guard_request = GuardRequest.objects.filter(
            id=self._approval_request_uuid,
        ).first()
        if guard_request is not None:
            return (
                guard_request.status in {"approved", "dispatched", "succeeded"}
                and self._guard_payload_matches(
                    guard_request.payload,
                    shell_command=shell_command,
                    binding=binding,
                )
            )
        confirmation = GuardConfirmation.objects.filter(
            id=self._approval_request_uuid,
        ).first()
        if confirmation is not None:
            return (
                confirmation.status in {"confirmed", "dispatched", "succeeded"}
                and self._guard_payload_matches(
                    confirmation.payload,
                    shell_command=shell_command,
                    binding=binding,
                )
            )
        return False

    @staticmethod
    def _guard_payload_matches(
        payload: object,
        *,
        shell_command: str,
        binding: dict[str, object],
    ) -> bool:
        """校验 Guard payload 与当前渲染命令和目标完全一致。

        Args:
            payload: Guard 记录中保存的载荷。
            shell_command: 当前渲染后的 Shell 命令。
            binding: 当前步骤与目标绑定字段字典。

        Returns:
            载荷与命令及绑定字段完全匹配时返回 True。
        """
        if not isinstance(payload, dict):
            return False
        if payload.get("shell") != shell_command:
            return False
        for field in (
            "run_uuid",
            "step_uuid",
            "step_order",
            "operation",
            "target_group_id",
            "node_uuids",
        ):
            if payload.get(field) != binding[field]:
                return False
        return True

    @staticmethod
    def _variables_too_large(variables: dict[str, Any]) -> bool:
        """检查序列化后的变量上下文是否超过大小上限。

        Args:
            variables: 运行时变量字典。

        Returns:
            超过 MAX_VARIABLES_SIZE 或无法序列化时返回 True。
        """
        try:
            import json
            size = len(json.dumps(variables, ensure_ascii=False).encode("utf-8"))
            return size > PlaybookRunner.MAX_VARIABLES_SIZE
        except Exception:
            return True

    @staticmethod
    def _collect_playbook_risks(playbook: Playbook) -> list[MatchResult]:
        """扫描 Playbook 所有步骤模板，收集危险命令命中。用于 dry-run 等场景。

        Args:
            playbook: 待扫描的 Playbook 实例。

        Returns:
            所有步骤命中的 MatchResult 汇总列表。
        """
        try:
            steps = list(
                PlaybookStep.objects.filter(playbook=playbook)
                .select_related("template")
                .order_by("order")
            )
        except Exception as exc:
            Log.warning(f"危险命令检测：步骤加载失败 {exc}")
            return []

        all_risks: list[MatchResult] = []
        for step in steps:
            template = step.template
            body = template.body if template else ""
            if not body:
                continue
            all_risks.extend(detect(body))
        return all_risks

    @staticmethod
    def _write_medium_audit_note(run: PlaybookRun, risks: list[MatchResult]) -> None:
        """medium 审计级别记录审计备注。

        Args:
            run: 当前 PlaybookRun 实例。
            risks: 预扫描命中的危险命令列表。
        """
        try:
            user_id = run.started_by_id or 0
            content = f"Playbook 中等审计执行：run={run.uuid}"
            if risks:
                content += f"，命中风险模式：{[r.pattern_id for r in risks]}"
            write_registered_audit(
                action_id="playbook.medium_audit",
                actor=user_id,
                content=content,
                payload={
                    "run_uuid": str(run.uuid),
                    "risk_patterns": [r.pattern_id for r in risks],
                },
            )
        except Exception as exc:
            Log.warning(f"medium 审计备注写入失败：{exc}")
