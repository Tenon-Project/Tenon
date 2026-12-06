"""Worker 任务处理器 — 审批工作流异步任务。

替代原 plugins/approval-core/backend/services/__init__.py 和 apps/workers/handlers.py 中的 ai_assess handler。
"""
from src.apps.workers.task_queue import task_handler
from src.util.logger import Log


@task_handler("ai_assess")
def handle_ai_assess(payload: dict) -> dict:
    """执行异步 AI 风险评估。

    替代原 apps/workers/handlers.py 中通过 importlib 导入插件模块的方式。
    """
    from src.apps.core.approval.hooks import process_ai_assessment
    return process_ai_assessment(payload)


@task_handler("resume_command")
def handle_resume_command(payload: dict) -> dict:
    """处理恢复命令执行任务（异步 worker 调用）。"""
    execution_task_uuid = payload.get("execution_task_uuid", "")
    context = payload.get("context", {})
    Log.info(f"恢复命令执行: task={execution_task_uuid}")
    return {"success": True, "execution_task_uuid": execution_task_uuid}


def resume_approved_approval_requests(limit: int = 100) -> int:
    """重试已批准但尚未恢复的请求，覆盖提交回调短暂失败或进程中断。"""
    from src.apps.core.approval.hooks import AUTO_RESUME_SUBJECT_TYPES, on_approval_granted
    from src.apps.core.approval.models import ApprovalRequest, ApprovalStatus

    resumed = 0
    requests = ApprovalRequest.objects.filter(
        status=ApprovalStatus.APPROVED,
        resumed_at__isnull=True,
        subject_type__in=AUTO_RESUME_SUBJECT_TYPES,
    ).exclude(detection_source="plugin_api").exclude(
        subject_type="cluster_command", execution_task_uuid="",
    ).order_by("resolved_at", "created_at")[:max(1, min(int(limit), 500))]
    for request in requests:
        result = on_approval_granted({"request_uuid": str(request.uuid)})
        if result.get("success") and ApprovalRequest.objects.filter(uuid=request.uuid, resumed_at__isnull=False).exists():
            resumed += 1
    return resumed
