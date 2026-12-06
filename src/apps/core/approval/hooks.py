"""审批工作流 Hook 调度入口。

将原 plugins/approval-core/backend/services/hook_handlers.py 的逻辑迁移到核心。
对外保持原有接口签名 (trigger_approval_hook, notify_approval_hook) 兼容现有调用方。
内部直接调用 ApprovalService，不再通过 PluginRegistry.trigger_plugin_hook。
"""
from __future__ import annotations

import json
from typing import Any

from django.utils import timezone

from src.apps.core.approval.models import ApprovalRequest, ApprovalStatus, DangerLevel
from src.apps.core.approval.services.ai_assessor import AIAssessor
from src.apps.core.approval.services.approval_service import ApprovalService
from src.apps.core.approval.services.policy import get_approval_operating_mode
from src.apps.core.approval.services.rule_assessor import RuleAssessor
from src.apps.setting.entity.Config import config as server_config
from src.apps.workers.task_queue import TaskQueue
from src.util.logger import Log

AUTO_RESUME_SUBJECT_TYPES = (
    "cluster_command", "playbook_run", "node_maintenance", "node_maintenance_window",
    "node_maintenance_preview", "cluster_maintenance_run", "node_system_management",
    "node_storage_operation",
)


__all__ = [
    "trigger_approval_hook",
    "notify_approval_hook",
    "check_approval_required",
    "on_approval_granted",
    "on_approval_denied",
    "process_ai_assessment",
]


def _check_hook_payload(payload: dict | None) -> dict:
    """统一的检查类 Hook 入口（before_command_execute 等）。"""
    return check_approval_required(payload)


def _notify_log_only(hook_name: str):
    """生成 fire-and-forget 通知类 Hook 处理器。"""

    def handler(payload: dict | Any = None) -> dict:
        Log.info(f"[approval] {hook_name}: {str(payload)[:200]}")
        return {"success": True}

    return handler


_CHECK_HOOKS = {
    "before_command_execute",
    "before_playbook_run",
    "before_drift_run",
    "before_federation_execute",
    "before_file_deploy",
}


_NOTIFY_HOOKS = {
    "on_playbook_step_complete",
    "on_playbook_complete",
    "on_drift_finding",
    "on_drift_complete",
    "on_federation_step_complete",
    "on_file_deploy_complete",
    "on_command_complete",
}


def trigger_approval_hook(hook_name: str, payload: dict) -> dict | None:
    """运行审批门控 Hook，返回首个阻断决策。

    替代原 PluginRegistry.trigger_plugin_hook 调度。
    对外接口签名保持不变，便于现有调用方零改动。
    """
    try:
        if hook_name in _CHECK_HOOKS:
            return _check_hook_payload(payload)
        if hook_name == "on_approval_granted":
            return on_approval_granted(payload)
        if hook_name in _NOTIFY_HOOKS:
            return _notify_log_only(hook_name)(payload)
        # 未知 hook，记录但不阻断
        Log.debug(f"未知审批 Hook: {hook_name}")
        return None
    except Exception as exc:
        Log.warning(f"审批 Hook {hook_name} 执行异常: {exc}")
        return None


def notify_approval_hook(hook_name: str, payload: dict) -> list[dict]:
    """向所有审批通知端广播非门控审批事件。

    保持与原接口兼容（返回 list[dict]）。
    """
    try:
        result = _notify_log_only(hook_name)(payload)
        return [result] if isinstance(result, dict) else []
    except Exception as exc:
        Log.warning(f"审批通知 Hook {hook_name} 异常: {exc}")
        return []


def _get_config():
    """获取服务器配置（从 Settings 表加载，而非代码默认值）。

    必须走 ``Settings.load_config``：``Config()`` 裸构造只填充默认值、不读
    数据库。曾因此导致「管理员在设置页把 ``danger_command_mode`` 改为
    ``block``，但审批判定仍读到默认 ``off``，危险命令被直接放行」——
    数据库行已写入正确值，审批门控却形同不存在（2026-11-17 Docker 真实
    环境验收发现，tests/security/test_approval_mode_config_effective.py
    已固化该契约）。
    """
    from src.apps.setting.models import Settings

    return Settings.load_config(server_config())


def check_approval_required(payload: dict | Any = None) -> dict:
    """检查集群命令是否需要审批。

    两层检测：
    1. 规则匹配（快速、确定性）
    2. AI 语义评估（可选、异步）

    mode 必须从服务器配置读取（不从 payload 读取！）。
    """
    if not payload:
        return {"approved": True, "requires_approval": False}

    shell = payload.get("shell", "")
    requester_id = payload.get("requester_id") or payload.get("user_id")
    subject_type = payload.get("subject_type", "cluster_command")
    subject_id = payload.get("subject_id", payload.get("group_id", ""))
    pending_context = payload.get("pending_context", {})
    execution_task_uuid = payload.get("execution_task_uuid", "")

    if not shell:
        return {"approved": True, "requires_approval": False}

    config = _get_config()
    mode = config.terminal_audit.danger_command_mode

    if mode == "off":
        return {"approved": True, "requires_approval": False}

    # 第一层：规则匹配
    rule_assessor = RuleAssessor()
    danger_level, matched_pattern, risk_categories = rule_assessor.assess(shell)

    if danger_level > DangerLevel.NONE:
        if mode == "warn":
            return {
                "approved": True,
                "requires_approval": False,
                "warning": True,
                "danger_level": danger_level,
                "danger_level_name": DangerLevel.name(danger_level),
                "risk_categories": risk_categories,
                "msg": f"警告: 检测到{DangerLevel.name(danger_level)}风险命令",
            }

        result = _handle_match(
            shell=shell,
            requester_id=requester_id,
            subject_type=subject_type,
            subject_id=subject_id,
            danger_level=danger_level,
            detection_source="rule",
            matched_pattern=matched_pattern,
            risk_categories=risk_categories,
            pending_context=pending_context,
            execution_task_uuid=execution_task_uuid,
        )

        if mode == "block":
            return result

        if danger_level >= DangerLevel.HIGH:
            return result

    # 第二层：AI 语义评估（异步；个人所有者模式免去待审等待）
    if mode == "ai" and get_approval_operating_mode() != "solo_owner":
        ai_assessor = AIAssessor.from_config(config)
        if ai_assessor:
            try:
                timeout_s = config.terminal_audit.ai_safety_timeout_s
                threshold = config.terminal_audit.ai_safety_threshold

                task_id = TaskQueue.enqueue(
                    queue="approval",
                    task_type="ai_assess",
                    payload={
                        "shell": shell,
                        "requester_id": requester_id,
                        "subject_type": subject_type,
                        "subject_id": subject_id,
                        "danger_level": danger_level,
                        "risk_categories": risk_categories,
                        "pending_context": pending_context,
                        "execution_task_uuid": execution_task_uuid,
                        "threshold": threshold,
                        "timeout_s": timeout_s,
                    },
                )

                if danger_level == DangerLevel.NONE:
                    return {
                        "approved": False,
                        "requires_approval": True,
                        "pending_ai": True,
                        "task_id": task_id,
                        "msg": "正在通过 AI 评估命令风险...",
                    }

                return {
                    "approved": False,
                    "requires_approval": True,
                    "pending_ai": True,
                    "task_id": task_id,
                    "danger_level": danger_level,
                    "danger_level_name": DangerLevel.name(danger_level),
                    "risk_categories": risk_categories,
                    "msg": f"检测到{DangerLevel.name(danger_level)}风险，正在进行 AI 评估...",
                }

            except Exception as e:
                Log.warning(f"AI 评估任务创建失败: {e}")
                if danger_level > DangerLevel.NONE:
                    return _handle_match(
                        shell=shell,
                        requester_id=requester_id,
                        subject_type=subject_type,
                        subject_id=subject_id,
                        danger_level=danger_level,
                        detection_source="rule_fallback",
                        matched_pattern=matched_pattern,
                        risk_categories=risk_categories,
                        pending_context=pending_context,
                        execution_task_uuid=execution_task_uuid,
                    )

    return {"approved": True, "requires_approval": False}


def _handle_match(
    shell: str,
    requester_id: int,
    subject_type: str,
    subject_id: str,
    danger_level: int,
    detection_source: str,
    matched_pattern: str,
    risk_categories: list[str],
    ai_risk_score: float | None = None,
    ai_explanation: str = "",
    pending_context: dict | None = None,
    execution_task_uuid: str = "",
) -> dict:
    """统一处理匹配到危险命令的情况：创建审批请求。"""
    try:
        svc = ApprovalService()
        request_data = svc.create_request(
            requester_id=requester_id,
            subject_type=subject_type,
            subject_id=subject_id,
            shell=shell,
            reason=f"命令匹配规则: {matched_pattern}",
            danger_level=danger_level,
            detection_source=detection_source,
            ai_risk_score=ai_risk_score,
            ai_explanation=ai_explanation,
            ai_risk_categories=risk_categories,
            pending_context=pending_context,
            execution_task_uuid=execution_task_uuid,
        )

        if request_data.get("status") == ApprovalStatus.APPROVED:
            return {
                "approved": True,
                "requires_approval": False,
                "request_uuid": request_data["uuid"],
                "danger_level": danger_level,
                "danger_level_name": DangerLevel.name(danger_level),
                "detection_source": detection_source,
                "risk_categories": risk_categories,
                "msg": "个人所有者模式免审批直接执行",
            }

        return {
            "approved": False,
            "requires_approval": True,
            "request_uuid": request_data["uuid"],
            "danger_level": danger_level,
            "danger_level_name": DangerLevel.name(danger_level),
            "detection_source": detection_source,
            "risk_categories": risk_categories,
            "msg": f"命令需要审批 ({DangerLevel.name(danger_level)}风险)",
        }
    except Exception as e:
        Log.error(f"创建审批请求失败，危险操作已阻断: {e}")
        return {
            "approved": False,
            "requires_approval": True,
            "action": "block",
            "msg": f"审批系统异常，已阻断执行: {e}",
        }


def on_approval_granted(payload: dict | Any = None) -> dict:
    """审批通过后恢复命令执行。

    具有幂等性：通过 resumed_at 检查防止重复执行。
    """
    if not payload:
        return {"success": False, "msg": "无效的 payload"}

    request_uuid = payload.get("request_uuid", "")
    if not request_uuid:
        return {"success": False, "msg": "缺少 request_uuid"}

    try:
        request = ApprovalRequest.objects.filter(uuid=request_uuid).first()
        if not request:
            return {"success": False, "msg": f"审批请求不存在: {request_uuid}"}

        if request.status != ApprovalStatus.APPROVED:
            return {"success": False, "msg": f"审批请求未通过，当前状态: {request.status}"}

        if request.resumed_at:
            return {
                "success": True,
                "msg": "命令已恢复执行（幂等跳过）",
                "execution_task_uuid": request.execution_task_uuid,
            }

        if request.detection_source == "plugin_api":
            return {
                "success": True,
                "msg": "审批已通过，等待业务回调恢复执行",
                "request_uuid": request_uuid,
            }

        if request.subject_type == "plugin_delegated_operation":
            return {
                "success": True,
                "msg": "插件操作审批已通过，等待原调用继续执行",
                "execution_task_uuid": request.execution_task_uuid,
            }

        if request.subject_type == "node_maintenance":
            from src.apps.node_manager.services.system_maintenance import NodeMaintenanceService

            NodeMaintenanceService.resume_approved(str(request.subject_id), str(request.uuid))
            ApprovalRequest.objects.filter(uuid=request_uuid, resumed_at__isnull=True).update(resumed_at=timezone.now())
            return {
                "success": True,
                "msg": "节点维护任务已恢复执行",
                "execution_task_uuid": request.execution_task_uuid,
            }

        if request.subject_type == "node_maintenance_window":
            from src.apps.node_manager.services.maintenance_mode import NodeMaintenanceModeService

            NodeMaintenanceModeService.resume_approved(str(request.subject_id), str(request.uuid))
            ApprovalRequest.objects.filter(uuid=request_uuid, resumed_at__isnull=True).update(resumed_at=timezone.now())
            return {
                "success": True,
                "msg": "节点维护模式已生效",
                "execution_task_uuid": request.execution_task_uuid,
            }

        if request.subject_type == "node_maintenance_preview":
            from src.apps.node_manager.services.maintenance_preview import MaintenancePreviewService

            if not MaintenancePreviewService.resume_approved_execution(str(request.subject_id), str(request.uuid)):
                return {"success": False, "msg": "维护预览不存在、已过期或已处理"}
            ApprovalRequest.objects.filter(uuid=request_uuid, resumed_at__isnull=True).update(resumed_at=timezone.now())
            return {"success": True, "msg": "Docker 清理预览已获批", "execution_task_uuid": request.execution_task_uuid}

        if request.subject_type == "cluster_maintenance_run":
            from src.apps.node_manager.services.cluster_maintenance import ClusterMaintenanceService

            if not ClusterMaintenanceService.resume_approved(str(request.subject_id), str(request.uuid)):
                return {"success": False, "msg": "集群维护任务不存在或已处理"}
            ApprovalRequest.objects.filter(uuid=request_uuid, resumed_at__isnull=True).update(resumed_at=timezone.now())
            return {"success": True, "msg": "集群滚动维护已通过审批", "execution_task_uuid": request.execution_task_uuid}

        if request.subject_type == "node_system_management":
            from src.apps.node_manager.services.system_management import NodeSystemManagementService

            if not NodeSystemManagementService.on_approval_granted(str(request.uuid)):
                return {"success": False, "msg": "节点系统管理任务不存在或已处理"}
            ApprovalRequest.objects.filter(uuid=request_uuid, resumed_at__isnull=True).update(resumed_at=timezone.now())
            return {"success": True, "msg": "节点系统管理任务已恢复执行", "execution_task_uuid": request.execution_task_uuid}

        if request.subject_type == "node_storage_operation":
            from src.apps.node_manager.services.storage_approval import on_approval_granted as storage_approval_granted

            if not storage_approval_granted(str(request.uuid)):
                return {"success": False, "msg": "磁盘操作不存在或已处理"}
            ApprovalRequest.objects.filter(uuid=request_uuid, resumed_at__isnull=True).update(resumed_at=timezone.now())
            return {"success": True, "msg": "磁盘操作已恢复执行", "execution_task_uuid": request.execution_task_uuid}

        try:
            context = json.loads(request.pending_context) if request.pending_context else {}
        except json.JSONDecodeError:
            context = {}
        if not isinstance(context, dict):
            context = {}

        if request.subject_type == "playbook_run":
            run_uuid = str(context.get("run_uuid") or request.subject_id or "")
            if run_uuid != str(request.subject_id):
                return {"success": False, "msg": "Playbook 审批上下文与对象不一致"}

            lock_key = f"approval_resume_lock:{request_uuid}"
            from django.core.cache import cache
            if not cache.add(lock_key, "1", timeout=3600):
                return {
                    "success": True,
                    "msg": "Playbook 恢复已在处理中（幂等跳过）",
                    "execution_task_uuid": request.execution_task_uuid,
                }
            try:
                from src.apps.group.playbook.tasks import enqueue_playbook_run

                enqueue_playbook_run(
                    run_uuid,
                    approval_request_uuid=str(request.uuid),
                )
                ApprovalRequest.objects.filter(
                    uuid=request_uuid,
                    resumed_at__isnull=True,
                ).update(resumed_at=timezone.now())
            except Exception:
                cache.delete(lock_key)
                raise
            return {
                "success": True,
                "msg": "Playbook 已按审批绑定恢复执行",
                "execution_task_uuid": request.execution_task_uuid,
            }

        execution_task_uuid = request.execution_task_uuid
        if not execution_task_uuid or request.subject_type != "cluster_command" or request.detection_source == "plugin_api":
            return {
                "success": True,
                "msg": "审批已通过，等待业务回调恢复执行",
                "request_uuid": request_uuid,
            }

        lock_key = f"approval_resume_lock:{request_uuid}"
        from django.core.cache import cache
        if not cache.add(lock_key, "1", timeout=3600):
            return {
                "success": True,
                "msg": "命令恢复已在处理中（幂等跳过）",
                "execution_task_uuid": execution_task_uuid,
            }

        try:
            if execution_task_uuid:
                _resume_execution(execution_task_uuid, context)
                ApprovalRequest.objects.filter(uuid=request_uuid, resumed_at__isnull=True).update(resumed_at=timezone.now())
            ApprovalRequest.objects.filter(uuid=request_uuid, resumed_at__isnull=True).update(resumed_at=timezone.now())
        except Exception:
            cache.delete(lock_key)
            raise

        Log.info(f"审批通过，命令已恢复执行: request={request_uuid} task={execution_task_uuid}")

        return {
            "success": True,
            "msg": "命令已恢复执行",
            "execution_task_uuid": execution_task_uuid,
        }
    except Exception as e:
        Log.error(f"恢复命令执行失败: {e}")
        return {"success": False, "msg": f"恢复执行失败: {e}"}


def _on_approval_denied_by_subject(request: ApprovalRequest, reason: str) -> dict:
    """按 subject_type 分发审批拒绝/过期的业务收敛。

    只处理「业务对象卡在等待审批」的 subject_type：收敛后对象立即离开
    可阻断调度的状态，节点恢复可调度。审批通过前的对象通常还未产生
    节点侧副作用（preview 未下发、operation 未 dispatch、window 未进入
    排空），直接置为已取消/已拒绝终态即可，无需反向撤销节点操作。
    集群构建（cluster_maintenance_run）委派其 cancel() 复用完整的批次/
    窗口级联清理。
    """
    subject_type = request.subject_type
    subject_id = str(request.subject_id or "")
    if not subject_id:
        return {"success": False, "msg": "审批对象缺少 subject_id"}

    if subject_type == "node_maintenance_window":
        from src.apps.node_manager.services.maintenance_mode import NodeMaintenanceModeService

        window = NodeMaintenanceModeService.on_approval_denied(subject_id, reason=reason)
        return {"success": window is not None,
                "msg": "维护窗口已取消" if window else "维护窗口不存在、已收敛或已不处于等待审批"}

    if subject_type == "node_maintenance":
        from src.apps.core.audit.publisher import default_audit_publisher
        from django.db import transaction as dj_transaction
        from src.apps.node_manager.models import NodeMaintenanceOperation

        with dj_transaction.atomic():
            operation = NodeMaintenanceOperation.objects.select_for_update().filter(
                operation_id=subject_id,
                status=NodeMaintenanceOperation.Status.WAITING_APPROVAL,
            ).first()
            if operation is None:
                return {"success": False, "msg": "维护任务不存在、已收敛或已不处于等待审批"}
            operation.status = NodeMaintenanceOperation.Status.CANCELLED
            operation.error_code = "APPROVAL_REJECTED"
            operation.error_message = "审批被拒绝，维护任务已自动取消"
            operation.completed_at = timezone.now()
            operation.save(update_fields=["status", "error_code", "error_message", "completed_at"])
            default_audit_publisher.write(
                action_id="node_manager.system_maintenance",
                actor=request.resolved_by_id,
                node=operation.node,
                target_type="node_maintenance_operation",
                target_id=str(operation.operation_id),
                related_node_uuid=str(operation.node_id),
                content=f"节点系统维护审批{('已拒绝' if reason == 'rejected' else '已过期')}，任务已取消: {operation.operation}",
                payload={"operation": operation.operation, "status": operation.status,
                         "reason": reason, "approval_request_uuid": str(request.uuid)},
                idempotency_key=f"node-maintenance:{operation.operation_id}:approval_{reason}",
            )
        return {"success": True, "msg": "维护任务已取消"}

    if subject_type == "node_maintenance_preview":
        from src.apps.core.audit.publisher import default_audit_publisher
        from django.db import transaction as dj_transaction
        from src.apps.node_manager.models import NodeMaintenancePreview

        run_id = str(request.execution_task_uuid or "")
        with dj_transaction.atomic():
            preview = NodeMaintenancePreview.objects.select_for_update().filter(
                preview_id=subject_id,
                status=NodeMaintenancePreview.Status.WAITING_APPROVAL,
            ).first()
            if preview is None:
                return {"success": False, "msg": "维护预览不存在、已收敛或已不处于等待审批"}
            preview.status = NodeMaintenancePreview.Status.CANCELLED
            preview.cancellation_idempotency_key = f"approval-{reason}-{str(request.uuid)[:13]}"
            preview.executed_at = timezone.now()
            preview.save(update_fields=["status", "cancellation_idempotency_key", "executed_at"])
            default_audit_publisher.write(
                action_id="node_manager.maintenance_preview",
                actor=request.resolved_by_id,
                node=preview.node,
                target_type="node_maintenance_preview",
                target_id=str(preview.preview_id),
                related_node_uuid=str(preview.node_id or ""),
                content=f"维护预览审批{('已拒绝' if reason == 'rejected' else '已过期')}，已取消: {preview.kind}",
                payload={"kind": preview.kind, "status": preview.status,
                         "reason": reason, "run_id": run_id},
                idempotency_key=f"node-maintenance-preview:{preview.preview_id}:approval_{reason}",
            )
        return {"success": True, "msg": "维护预览已取消"}

    if subject_type == "cluster_maintenance_run":
        # 委派集群维护的 cancel()，复用其批次/节点 run/窗口级联清理与审计。
        from src.apps.node_manager.services.cluster_maintenance import (
            ClusterMaintenanceService,
        )
        try:
            ClusterMaintenanceService.cancel(subject_id)
        except Exception as e:
            return {"success": False, "msg": f"集群维护任务取消失败: {e}"}
        return {"success": True, "msg": "集群维护任务已取消"}

    if subject_type == "node_system_management":
        from src.apps.core.audit.publisher import default_audit_publisher
        from django.db import transaction as dj_transaction
        from src.apps.node_manager.models import NodeSystemManagementOperation

        with dj_transaction.atomic():
            item = NodeSystemManagementOperation.objects.select_for_update().filter(
                operation_id=subject_id,
                status=NodeSystemManagementOperation.Status.WAITING_APPROVAL,
            ).first()
            if item is None:
                return {"success": False, "msg": "系统管理操作不存在、已收敛或已不处于等待审批"}
            item.status = NodeSystemManagementOperation.Status.FAILED
            item.error_code = "APPROVAL_REJECTED"
            item.error_message = "审批被拒绝，系统管理操作已取消"
            item.completed_at = timezone.now()
            item.save(update_fields=["status", "error_code", "error_message", "completed_at"])
            default_audit_publisher.write(
                action_id="node_manager.system_management",
                actor=request.resolved_by_id,
                node=item.node,
                target_type="node_system_management",
                target_id=str(item.operation_id),
                related_node_uuid=str(item.node_id),
                content=f"系统管理操作审批{('已拒绝' if reason == 'rejected' else '已过期')}，已取消: {item.operation}",
                payload={"domain": item.domain, "operation": item.operation,
                         "status": item.status, "reason": reason},
                idempotency_key=f"node-system-management:{item.operation_id}:approval_{reason}",
            )
        return {"success": True, "msg": "系统管理操作已取消"}

    if subject_type == "node_storage_operation":
        from src.apps.node_manager.services.storage_approval import on_approval_denied as storage_approval_denied

        if storage_approval_denied(request.uuid):
            return {"success": True, "msg": "磁盘操作已取消"}
        return {"success": False, "msg": "磁盘操作不存在、已收敛或已不处于等待审批"}

    if request.subject_type == "cluster_command":
        # 危险命令审批被拒绝/取消：执行任务在门控拦截时已落 ``paused``
        # （create/retry 同一口径）。这里原子收敛为 ``failed``，防止任务
        # 长期滞留可派发态；``started_at isnull`` 守卫只作用于仍在审批
        # 等待的记录，已进入执行面的由 recover_stale 按阈值处置。
        from src.apps.group.commandExecution.models import ClusterExecute

        cancelled_count = int(
            ClusterExecute.objects.filter(
                uuid=request.execution_task_uuid,
                phase="paused",
                started_at__isnull=True,
            ).update(
                phase="failed",
                abort_reason=reason,
                completed_at=timezone.now(),
            )
        )
        if cancelled_count:
            Log.info(f"[approval] 集群命令审批{reason}，任务 {request.execution_task_uuid} 已收敛为失败")
            return {"success": True, "msg": "集群命令审批已终止，任务已收敛"}
        return {"success": True, "msg": "集群命令不存在或已不在审批等待态，无需收敛"}

    # 其余 subject_type（playbook_run / plugin 等）由各自
    # 业务回调或轮询自行收敛，窗口类不受其影响。
    return {"success": True, "msg": "审批已终止，无需额外业务收敛"}


def on_approval_denied(payload: dict | Any = None) -> dict:
    """审批被拒绝时，收敛依赖该审批的业务对象。

    与 ``on_approval_granted`` 对称：granted 恢复执行，denied 取消/终止。
    绝不允许一个仍处 WAITING_APPROVAL（属于可阻断调度状态）的业务对象
    在其审批终止后无限期滞留，否则节点会持续被阻断（维护窗口最长 7 天）。
    幂等：各业务收敛只作用于仍处等待审批的对象，二次调用返回 no-op。
    只写 DB 与审计，不在数据库事务内产生外部副作用。
    """
    if not payload:
        return {"success": False, "msg": "无效的 payload"}

    # 支持单条（request_uuid）或批量（request_uuids + reason 集）调用。
    request_uuids = list(payload.get("request_uuids") or ([payload["request_uuid"]] if payload.get("request_uuid") else []))
    if not request_uuids:
        return {"success": False, "msg": "缺少 request_uuid / request_uuids"}
    reason = payload.get("reason", "rejected")
    if reason != "rejected":
        reason = "rejected"

    applied = 0
    errors = []
    for request_uuid in request_uuids:
        request = ApprovalRequest.objects.filter(uuid=request_uuid).first()
        if request is None:
            errors.append(f"审批请求不存在: {request_uuid}")
            continue
        # 幂等：仅处理已终止且尚未收敛的请求，避免重复拒绝/清理重复触发。
        if request.status != ApprovalStatus.REJECTED:
            continue
        try:
            result = _on_approval_denied_by_subject(request, reason)
            if result.get("success"):
                applied += 1
                ApprovalRequest.objects.filter(uuid=request_uuid, resumed_at__isnull=True).exclude(
                    status=ApprovalStatus.APPROVED,
                ).update(resumed_at=timezone.now())
            else:
                errors.append(f"{request_uuid}: {result.get('msg')}")
        except Exception as e:  # noqa: BLE001 - 单条失败不阻断批量
            Log.error(f"审批终止收敛失败 request={request_uuid}: {e}")
            errors.append(f"{request_uuid}: {e}")
    return {"success": not errors or applied > 0, "applied": applied,
            "msg": "；".join(errors)[:512] or "业务收敛完成",
            "request_uuids": request_uuids}

def _resume_execution(execution_task_uuid: str, context: dict):
    """恢复被暂停的集群命令执行。

    审批通过时任务仍处 ``paused``（门控拦截态）。恢复必须先原子回落到
    ``pending`` 才可入队：worker 侧 ``handle_command_execute`` 的 claim 守卫
    只推进 ``phase='pending'``，直接在 ``paused`` 上派发会被守卫跳过而永不
    执行。``started_at isnull`` 守卫确保只恢复仍处于审批等待（未进入执行面）
    的任务；已在跑的实例由 ``resumed_at`` 幂等防重，不进此分支。
    """
    from src.apps.group.commandExecution.models import ClusterExecute

    reset_count = int(
        ClusterExecute.objects.filter(
            uuid=execution_task_uuid,
            phase="paused",
            started_at__isnull=True,
        ).update(phase="pending", completed_at=None)
    )
    if reset_count == 0:
        Log.warning(f"审批恢复命令时任务 {execution_task_uuid} 不在 paused，跳过入队")
        return
    try:
        TaskQueue.enqueue(
            queue="command_dispatch",
            task_type="command.execute",
            payload={"task_uuid": execution_task_uuid},
            idempotency_key=f"command:{execution_task_uuid}",
        )
        Log.info(f"已入队恢复执行任务: {execution_task_uuid}")
    except Exception as e:
        # 入队失败不能把任务留在 pending 无人管（会被 stale 恢复补投），
        # 回滚到 paused 由审批侧按 renewed_at 幂等重放。
        ClusterExecute.objects.filter(
            uuid=execution_task_uuid, phase="pending", started_at__isnull=True,
        ).update(phase="paused")
        Log.error(f"入队恢复执行任务失败: {e}")
        raise


def process_ai_assessment(payload: dict) -> dict:
    """处理 AI 评估结果（由 worker 调用）。"""
    shell = payload.get("shell", "")
    requester_id = payload.get("requester_id")
    subject_type = payload.get("subject_type", "cluster_command")
    subject_id = payload.get("subject_id", "")
    danger_level = payload.get("danger_level", DangerLevel.NONE)
    risk_categories = payload.get("risk_categories", [])
    pending_context = payload.get("pending_context", {})
    execution_task_uuid = payload.get("execution_task_uuid", "")
    threshold = payload.get("threshold", 0.6)
    timeout_s = payload.get("timeout_s", 10.0)

    try:
        config = _get_config()
        ai_assessor = AIAssessor.from_config(config)
        if not ai_assessor:
            return {"success": False, "msg": "AI 评估器未配置"}

        result = ai_assessor.assess(shell, timeout_s=timeout_s)

        if result.error:
            Log.warning(f"AI 评估失败: {result.error}")
            if danger_level > DangerLevel.NONE:
                match_result = _handle_match(
                    shell=shell,
                    requester_id=requester_id,
                    subject_type=subject_type,
                    subject_id=subject_id,
                    danger_level=danger_level,
                    detection_source="rule_ai_failed",
                    matched_pattern="",
                    risk_categories=risk_categories,
                    pending_context=pending_context,
                    execution_task_uuid=execution_task_uuid,
                )
                return {"success": True, "result": match_result}
            return {"success": False, "msg": f"AI 评估失败: {result.error}"}

        if result.risk_score >= threshold:
            ai_risk_level = max(danger_level, DangerLevel.MEDIUM)
            match_result = _handle_match(
                shell=shell,
                requester_id=requester_id,
                subject_type=subject_type,
                subject_id=subject_id,
                danger_level=ai_risk_level,
                detection_source="ai",
                matched_pattern=f"AI risk_score={result.risk_score:.2f}",
                risk_categories=list(set(risk_categories + result.risk_categories)),
                ai_risk_score=result.risk_score,
                ai_explanation=result.explanation,
                pending_context=pending_context,
                execution_task_uuid=execution_task_uuid,
            )
            return {"success": True, "result": match_result}
        else:
            return {
                "success": True,
                "result": {
                    "approved": True,
                    "requires_approval": False,
                    "ai_risk_score": result.risk_score,
                    "ai_explanation": result.explanation,
                    "msg": "AI 评估通过",
                },
            }

    except Exception as e:
        Log.error(f"AI 评估处理异常: {e}")
        return {"success": False, "msg": f"AI 评估处理异常: {e}"}
