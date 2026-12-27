"""节点受限系统日志的 REST 视图：日志查询、导出与跟随会话。"""
from __future__ import annotations
import json
from django.http import HttpRequest, HttpResponse
from django.utils import timezone
from src.apps.node_manager.models import Node, NodeLogExport
from src.apps.node_manager.services.system_logs import NodeSystemLogService, SystemLogError, SystemLogRequest, export_to_dict
from src.apps.node_manager.utils.nodeUtil import is_node_available_for_user
from src.apps.user_manager.util.userUtils import get_user_by_id
from src.util.permissions import PERM_EXPORT_NODE_LOGS, PERM_VIEW_NODE_LOGS
from src.util.requestUtils import get_user_id_from_request
from src.util.response_serializers import api_fail, api_success

def _user(request):
    """解析当前请求的操作者，未登录时抛出 SystemLogError。"""
    user = get_user_by_id(get_user_id_from_request(request))
    if user is None: raise SystemLogError("TOKEN_MISSING", "账户未登录", 403)
    return user
def _node(user, node_uuid, permission_code):
    """解析目标节点并按指定动作权限码裁决。"""
    node = Node.objects.filter(uuid=node_uuid).first()
    if node is None: raise SystemLogError("NODE_NOT_FOUND", "节点不存在", 404)
    if not is_node_available_for_user(user, node, permission_code=permission_code): raise SystemLogError("PERMISSION_DENIED", "当前无权限访问该节点", 403)
    return node
def create(request: HttpRequest, *, node_uuid: str) -> HttpResponse:
    """发起节点系统日志查询任务。"""
    try:
        user = _user(request); node = _node(user, node_uuid, PERM_VIEW_NODE_LOGS)
        data = request.validated_data; item = NodeSystemLogService.create(SystemLogRequest(str(node.uuid), data["source"], data["since_minutes"], data["limit"], data.get("service_id", ""), data.get("contains", ""), data["idempotency_key"], data.get("severity", "")), actor=user)
        return api_success(data=export_to_dict(item), http_status=202)
    except SystemLogError as exc: return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)
def detail(request: HttpRequest, *, node_uuid: str, export_id: str) -> HttpResponse:
    """查看日志查询任务详情与结果。"""
    try:
        user = _user(request); node = _node(user, node_uuid, PERM_VIEW_NODE_LOGS)
        item = NodeLogExport.objects.filter(export_id=export_id, node=node).first()
        if item is None: raise SystemLogError("SYSTEM_LOG_NOT_FOUND", "日志查询不存在", 404)
        return api_success(data=export_to_dict(item))
    except SystemLogError as exc: return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)


def download(request: HttpRequest, *, node_uuid: str, export_id: str) -> HttpResponse:
    """下载成功的日志查询结果（JSON 附件），并写入审计。"""
    try:
        user = _user(request); node = _node(user, node_uuid, PERM_EXPORT_NODE_LOGS)
        item = NodeLogExport.objects.filter(
            export_id=export_id,
            node=node,
            status=NodeLogExport.Status.SUCCEEDED,
        ).first()
        if item is None or item.expires_at <= timezone.now():
            raise SystemLogError("SYSTEM_LOG_EXPORT_NOT_FOUND", "可导出的日志不存在或已过期", 404)
        from src.apps.core.audit.publisher import default_audit_publisher
        default_audit_publisher.write(
            action_id="node_manager.system_log_export",
            actor=user.id,
            node=node,
            target_type="node_log_export",
            target_id=str(item.export_id),
            related_node_uuid=str(node.uuid),
            content="导出节点受限系统日志",
            payload={"source": item.source, "severity": item.severity, "entry_count": len(item.result.get("entries", []))},
            idempotency_key=f"node-system-log:{item.export_id}:download:{user.id}",
        )
        response = HttpResponse(
            json.dumps(export_to_dict(item), ensure_ascii=False, default=str),
            content_type="application/json; charset=utf-8",
        )
        response["Content-Disposition"] = f'attachment; filename="node-system-log-{item.export_id}.json"'
        response["Cache-Control"] = "no-store"
        return response
    except SystemLogError as exc:
        return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)


def start_follow(request: HttpRequest, *, node_uuid: str) -> HttpResponse:
    """发起日志跟随会话并返回 SSE 订阅路径。"""
    from src.apps.node_manager.services.system_log_follow import NodeSystemLogFollowService, SystemLogFollowError, SystemLogFollowRequest, follow_to_dict
    try:
        user = _user(request); node = _node(user, node_uuid, PERM_VIEW_NODE_LOGS)
        data = request.validated_data
        item = NodeSystemLogFollowService.create(SystemLogFollowRequest(str(node.uuid), data["source"], data.get("service_id", ""), data.get("contains", ""), data["max_seconds"], data["idempotency_key"]), actor=user)
        from src.apps.node_manager.services.system_log_follow_events import NODE_LOG_FOLLOW_STREAM_PURPOSE, stream_path
        result = follow_to_dict(item)
        result.update({"sse_path": stream_path(str(item.follow_id)), "sse_purpose": NODE_LOG_FOLLOW_STREAM_PURPOSE})
        return api_success(data=result, http_status=202)
    except (SystemLogFollowError, SystemLogError) as exc:
        return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)


def follow_detail(request: HttpRequest, *, node_uuid: str, follow_id: str) -> HttpResponse:
    """查看本人发起的日志跟随会话状态。"""
    from src.apps.node_manager.models import NodeLogFollowSession
    from src.apps.node_manager.services.system_log_follow import SystemLogFollowError, follow_to_dict
    try:
        user = _user(request); node = _node(user, node_uuid, PERM_VIEW_NODE_LOGS)
        item = NodeLogFollowSession.objects.filter(follow_id=follow_id, node=node, requested_by=user).first()
        if item is None:
            raise SystemLogFollowError("SYSTEM_LOG_FOLLOW_NOT_FOUND", "日志跟随会话不存在", 404)
        return api_success(data=follow_to_dict(item))
    except (SystemLogFollowError, SystemLogError) as exc:
        return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)


def stop_follow(request: HttpRequest, *, node_uuid: str, follow_id: str) -> HttpResponse:
    """停止本人发起的日志跟随会话。"""
    from src.apps.node_manager.models import NodeLogFollowSession
    from src.apps.node_manager.services.system_log_follow import NodeSystemLogFollowService, SystemLogFollowError, follow_to_dict
    try:
        user = _user(request); node = _node(user, node_uuid, PERM_VIEW_NODE_LOGS)
        item = NodeLogFollowSession.objects.filter(follow_id=follow_id, node=node, requested_by=user).first()
        if item is None:
            raise SystemLogFollowError("SYSTEM_LOG_FOLLOW_NOT_FOUND", "日志跟随会话不存在", 404)
        return api_success(data=follow_to_dict(NodeSystemLogFollowService.stop(follow_id=str(item.follow_id))), http_status=202)
    except (SystemLogFollowError, SystemLogError) as exc:
        return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)
