"""节点诊断任务的 HTTP API 视图：列表、创建、详情与诊断包下载。"""
from __future__ import annotations

from django.http import HttpRequest, HttpResponse

from src.apps.node_manager.models import Node, NodeDiagnosticJob
from src.apps.node_manager.services.diagnostics import DiagnosticError, DiagnosticJobRequest, NodeDiagnosticService, job_to_dict
from src.apps.node_manager.utils.nodeUtil import is_node_available_for_user
from src.apps.user_manager.util.userUtils import get_user_by_id
from src.util.s3Utils import get_presigned_url
from src.util.permissions import PERM_DOWNLOAD_NODE_DIAGNOSTICS, PERM_EXECUTE_NODE_DIAGNOSTICS, PERM_VIEW_NODE_DIAGNOSTICS
from src.util.requestUtils import get_user_id_from_request
from src.util.response_serializers import api_fail, api_success


def _actor(request: HttpRequest):
    """从请求中解析当前登录用户。"""
    user = get_user_by_id(get_user_id_from_request(request))
    if user is None:
        raise DiagnosticError("TOKEN_MISSING", "账户未登录", 403)
    return user


def _node(user, node_uuid: str, permission_code: str) -> Node:
    """解析目标节点并按指定动作权限码裁决。"""
    node = Node.objects.filter(uuid=node_uuid).first()
    if node is None:
        raise DiagnosticError("NODE_NOT_FOUND", "节点不存在", 404)
    if not is_node_available_for_user(user, node, permission_code=permission_code):
        raise DiagnosticError("PERMISSION_DENIED", "当前无权限访问该节点", 403)
    return node


def list_jobs(request: HttpRequest, *, node_uuid: str) -> HttpResponse:
    """列出指定节点最近的诊断任务（最多 30 条）。"""
    try:
        user = _actor(request)
        node = _node(user, node_uuid, PERM_VIEW_NODE_DIAGNOSTICS)
        jobs = (
            NodeDiagnosticJob.objects.select_related("artifact")
            .filter(node=node)
            .order_by("-created_at")[:30]
        )
        return api_success(data={"items": [job_to_dict(job) for job in jobs]})
    except DiagnosticError as exc:
        return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)


def create(request: HttpRequest, *, node_uuid: str) -> HttpResponse:
    """在指定节点上创建诊断任务。"""
    try:
        user = _actor(request)
        node = _node(user, node_uuid, PERM_EXECUTE_NODE_DIAGNOSTICS)
        data = request.validated_data
        job = NodeDiagnosticService.create(DiagnosticJobRequest(str(node.uuid), data["template"], data["idempotency_key"]), actor=user)
        return api_success(data=job_to_dict(job), http_status=202)
    except DiagnosticError as exc:
        return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)


def detail(request: HttpRequest, *, node_uuid: str, job_id: str) -> HttpResponse:
    """返回指定诊断任务的详情。"""
    try:
        user = _actor(request)
        node = _node(user, node_uuid, PERM_VIEW_NODE_DIAGNOSTICS)
        job = NodeDiagnosticJob.objects.select_related("artifact").filter(job_id=job_id, node=node).first()
        if job is None: raise DiagnosticError("DIAGNOSTIC_NOT_FOUND", "诊断任务不存在", 404)
        return api_success(data=job_to_dict(job))
    except DiagnosticError as exc:
        return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)


def download(request: HttpRequest, *, node_uuid: str, job_id: str) -> HttpResponse:
    """为已成功的诊断任务签发诊断包预签名下载 URL 并记录审计。"""
    try:
        user = _actor(request)
        node = _node(user, node_uuid, PERM_DOWNLOAD_NODE_DIAGNOSTICS)
        job = NodeDiagnosticJob.objects.select_related("artifact").filter(job_id=job_id, node=node, status="succeeded").first()
        if job is None or not hasattr(job, "artifact"): raise DiagnosticError("DIAGNOSTIC_ARTIFACT_NOT_FOUND", "诊断制品不存在", 404)
        url = get_presigned_url(job.artifact.object_key, expires=600)
        if not url: raise DiagnosticError("DIAGNOSTIC_DOWNLOAD_FAILED", "诊断制品下载授权失败", 503)
        job.artifact.download_count += 1; job.artifact.save(update_fields=["download_count"])
        from src.apps.core.audit.publisher import default_audit_publisher
        default_audit_publisher.write(action_id="node_manager.diagnostic_package", actor=user.id, node=node, target_type="node_diagnostic_job", target_id=str(job.job_id), related_node_uuid=str(node.uuid), content="下载节点诊断包", payload={"phase": "download", "download_count": job.artifact.download_count}, idempotency_key=f"node-diagnostic:{job.job_id}:download:{job.artifact.download_count}")
        return api_success(data={"url": url, "expires": 600, "size_bytes": job.artifact.size_bytes})
    except DiagnosticError as exc:
        return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)
