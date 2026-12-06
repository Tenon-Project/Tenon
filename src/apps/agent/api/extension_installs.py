"""个人扩展安装任务 API：创建、查询与取消。

只做校验、建任务、入队与状态投影；下载与落库在 worker 执行
（`extension_install_runner.execute_install`）。任务即状态：查询读
`AgentJob` 投影，重复提交按幂等键返回同一任务。
"""
from __future__ import annotations

from rest_framework.request import Request

from src.apps.agent import repositories as repo
from src.apps.agent.api.common import conflict, current_user, invalid, not_found
from src.apps.agent.services.extension_install import InstallValidationError, validate_install_request
from src.util.response_serializers import api_success

#: 安装任务在 worker 队列中的类型标识。
INSTALL_TASK_TYPE = "agent.extension.install"

#: 安装任务的队列名（与既有 agent 后台任务同队列）。
INSTALL_QUEUE = "default"


def _job_payload(job) -> dict[str, object]:
    """任务投影：阶段、结果与失败原因；不泄露来源以外的内部字段。"""
    return {
        "id": str(job.pk),
        "scope": job.scope,
        "status": job.status,
        "payload": {
            "kind": str(job.payload.get("kind") or ""),
            "source_url": str(job.payload.get("source_url") or ""),
            "key": str(job.payload.get("key") or ""),
            "display_name": str(job.payload.get("display_name") or ""),
        },
        "result": dict(job.result or {}),
        "error_message": job.error_message,
        "created_at": job.created_at.isoformat() if job.created_at else None,
        "updated_at": job.updated_at.isoformat() if job.updated_at else None,
        "version": int(job.version or 1),
    }


def installs(request: Request):
    """列出本人安装任务或提交新的安装。"""
    user = current_user(request)
    if request.method.upper() == "GET":
        jobs = repo.list_jobs(user, scope="extension_install", limit=100)
        return api_success({"list": [_job_payload(job) for job in jobs], "maxPage": 1, "currentPage": 1})

    data = request.validated_data
    try:
        validate_install_request(
            str(data.get("kind") or ""),
            str(data.get("source_url") or ""),
            str(data.get("key") or ""),
            str(data.get("display_name") or ""),
            str(data.get("idempotency_key") or ""),
        )
    except InstallValidationError as error:
        return invalid(str(error))
    from src.apps.agent.services.extension_install import request_digest
    from src.apps.workers.task_queue import TaskQueue

    kind = str(data["kind"])
    source_url = str(data["source_url"])
    key = str(data["key"])
    display_name = str(data.get("display_name") or "")
    try:
        job = repo.create_job(
            user,
            scope="extension_install",
            payload={
                "kind": kind,
                "source_url": source_url,
                "key": key,
                "display_name": display_name,
                "idempotency_key": str(data["idempotency_key"]),
            },
            timeout_seconds=600,
            idempotency_key=f"extension-install:{user.pk}:{request_digest(kind, source_url, key, display_name)}:{data['idempotency_key']}",
        )
        TaskQueue.enqueue(
            queue=INSTALL_QUEUE,
            task_type=INSTALL_TASK_TYPE,
            payload={"job_id": job.pk, "user_id": user.pk},
            idempotency_key=f"extension-install:{job.pk}",
        )
    except ValueError as error:
        return invalid(str(error))
    return api_success(_job_payload(job))


def install_detail(request: Request, job_id: str):
    """查询或取消单个安装任务（仅本人）。"""
    user = current_user(request)
    job = repo.get_job(user, job_id)
    if job is None:
        return not_found("安装任务不存在或无权访问")
    if request.method.upper() == "GET":
        return api_success(_job_payload(job))
    if request.method.upper() != "DELETE":
        return invalid("请求方法无效")
    if job.status not in ("queued", "running"):
        return conflict("任务已结束，无法取消")
    try:
        repo.cancel_job(user, job.pk)
    except repo.VersionConflict as error:
        return conflict(str(error))
    return api_success({"id": str(job.pk), "cancelled": True})


__all__ = ["INSTALL_TASK_TYPE", "install_detail", "installs"]
