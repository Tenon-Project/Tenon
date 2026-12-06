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

from src.apps.core.approval.hooks import notify_approval_hook, trigger_approval_hook
from src.apps.core.approval.models import ApprovalRequest, ApprovalStatus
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
    """
    try:
        from src.apps.core.events.host_publish import host_publish_plugin_event

        host_publish_plugin_event(event_name, payload)
    except Exception as exc:
        Log.warning(f"{event_name} 插件事件发布失败: {exc}")


def _trigger_hook(hook_name: str, payload: dict) -> dict | None:
    """触发审批能力 Hook，具体实现由启用的审批插件提供。"""
    return trigger_approval_hook(hook_name, payload)


def _is_approval_allowed(hook_result: dict | None) -> bool:
    """判断审批 Hook 结果是否明确允许执行。fail-closed：仅当结果包含明确 allow 信号时返回 True。"""
    if not isinstance(hook_result, dict):
        return False
    if hook_result.get("action") == "allow":
        return True
    if hook_result.get("approved") is True:
        return True
    return False


def _compute_effective_audit_level(stored_level: str, risks: list[MatchResult]) -> str:
    """计算实际生效的审计级别。命中危险命令 → 自动升级为 'high'。"""
    if risks:
        return "high"
    if stored_level in ("low", "medium", "high"):
        return stored_level
    return "low"


class PlaybookApprovalPending(RuntimeError):
    """渲染后的命令尚未取得与当前目标绑定的审批。"""

    def __init__(self, request_uuid: str = ""):
        self.request_uuid = request_uuid
        super().__init__("Playbook 命令等待审批")


class PlaybookRunner:
    """Playbook运行器。"""

    MAX_VARIABLES_SIZE = 65536  # 变量上下文最大字节数
    MAX_VARIABLE_KEY_LENGTH = 64  # 变量名最大长度

    def __init__(self, run: PlaybookRun, *, approval_request_uuid: str = ""):
        self._run = run
        self._effective_audit_level = "low"
        self._approval_request_uuid = str(approval_request_uuid or "")
        self._approval_consumed = False

    async def execute(self) -> PlaybookRun:
        """异步执行Playbook的所有步骤。"""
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

        # 插件 before hook — 可拦截执行
        hook_result = await sync_to_async(_trigger_hook)("before_playbook_run", {
            "playbook_uuid": str(run.playbook_id),
            "target_group_id": run.target_group_id,
            "user_id": run.started_by_id,
            "audit_level": effective_audit_level,
            "stored_audit_level": stored_audit_level,
            "dangerous_patterns": [r.pattern_id for r in risks],
        })
        if hook_result and hook_result.get("action") == "block":
            run.status = "blocked"
            run.completed_at = None
            await sync_to_async(run.save)(update_fields=["status", "completed_at"])
            return run

        # 根据生效审计级别强制执行
        if effective_audit_level == "high":
            if not _is_approval_allowed(hook_result):
                Log.warning(
                    f"Playbook 高审计级别拦截：run={run.uuid} stored={stored_audit_level} "
                    f"risks={[r.pattern_id for r in risks]}"
                )
                run.status = "blocked"
                run.completed_at = None
                await sync_to_async(run.save)(update_fields=["status", "completed_at"])
                return run
        elif effective_audit_level == "medium":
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
                    return run
                else:
                    run.status = "failed"
                    run.completed_at = timezone.now()
                    await sync_to_async(run.save)(update_fields=["status", "completed_at"])
                    return run

        run.status = "completed"
        run.completed_at = timezone.now()
        await sync_to_async(run.save)(update_fields=["status", "completed_at"])

        # 审批能力 after hook — 通知 Playbook 执行完成
        await sync_to_async(notify_approval_hook)("on_playbook_complete", {
            "playbook_run_uuid": str(run.uuid),
            "status": run.status,
        })

        return run

    async def _execute_step(
        self,
        step: PlaybookStep,
        step_run: PlaybookRunStep,
        variables: dict[str, Any],
    ) -> None:
        """执行单个步骤。"""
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

        # 非门控步骤通知只在审批通过后触发，避免插件把待批操作误认为已执行。
        await sync_to_async(_trigger_hook)("before_playbook_step", {
            "playbook_run_uuid": str(self._run.uuid),
            "step_name": step.name,
            "step_order": step.order,
        })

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

        # 审批能力 after hook — 通知步骤完成
        await sync_to_async(notify_approval_hook)("on_playbook_step_complete", {
            "playbook_run_uuid": str(self._run.uuid),
            "step_name": step.name,
            "step_order": step.order,
            "status": step_run.status,
        })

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
        """执行回滚操作。"""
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
        """恢复 Worker 时复用步骤状态；纯 mock 单测仍走显式 create。"""
        if isinstance(self._run, PlaybookRun):
            def load_or_create() -> PlaybookRunStep:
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
        """在创建 ClusterExecute 前完成审批，并校验批准内容没有漂移。"""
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
        hook_result = await sync_to_async(_trigger_hook)("before_playbook_run", {
            "shell": shell_command,
            "playbook_uuid": str(self._run.playbook_id),
            "target_group_id": self._run.target_group_id,
            "group_id": self._run.target_group_id,
            "user_id": self._run.started_by_id,
            "requester_id": self._run.started_by_id,
            "subject_type": "playbook_run",
            "subject_id": str(self._run.uuid),
            "execution_task_uuid": str(execution_uuid),
            "pending_context": binding,
            "audit_level": self._effective_audit_level,
            "dangerous_patterns": [risk.pattern_id for risk in rendered_risks],
        })
        requires_explicit_approval = self._effective_audit_level == "high" or bool(rendered_risks)
        if isinstance(hook_result, dict) and hook_result.get("action") == "block":
            return False, str(hook_result.get("request_uuid") or "")
        if isinstance(hook_result, dict) and hook_result.get("requires_approval"):
            return False, str(hook_result.get("request_uuid") or "")
        if requires_explicit_approval and not _is_approval_allowed(hook_result):
            return False, str((hook_result or {}).get("request_uuid") or "")
        return True, ""

    def _approval_matches(self, *, shell_command: str, binding: dict[str, object]) -> bool:
        """批准只对完全相同的渲染命令、步骤、集群和节点集合生效。"""
        request = ApprovalRequest.objects.filter(
            uuid=self._approval_request_uuid,
            status=ApprovalStatus.APPROVED,
            subject_type="playbook_run",
            subject_id=str(self._run.uuid),
        ).first()
        if request is None:
            return False
        try:
            context = json.loads(request.pending_context or "{}")
        except (TypeError, json.JSONDecodeError):
            return False
        if not isinstance(context, dict):
            return False
        approval_command = context.get("approval_command")
        if not isinstance(approval_command, dict):
            return False
        expected_hash = hashlib.sha256(shell_command.encode("utf-8")).hexdigest()
        if approval_command.get("sha256") != expected_hash:
            return False
        for field in (
            "run_uuid",
            "step_uuid",
            "step_order",
            "operation",
            "target_group_id",
            "node_uuids",
        ):
            if context.get(field) != binding[field]:
                return False
        return True

    @staticmethod
    def _variables_too_large(variables: dict[str, Any]) -> bool:
        try:
            import json
            size = len(json.dumps(variables, ensure_ascii=False).encode("utf-8"))
            return size > PlaybookRunner.MAX_VARIABLES_SIZE
        except Exception:
            return True

    @staticmethod
    def _collect_playbook_risks(playbook: Playbook) -> list[MatchResult]:
        """扫描 Playbook 所有步骤模板，收集危险命令命中。用于 dry-run 等场景。"""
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
        """medium 审计级别记录审计备注。"""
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
