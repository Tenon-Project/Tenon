"""节点终端录像 API：节点/用户/会话列表检索、录像文件下载与会话回放、AI 审计端点。"""

import re
from django.http import HttpRequest, HttpResponse, FileResponse
from src.apps.node_manager.models import Node, Node_TerminalRecord
from src.apps.node_manager.utils.nodeUtil import (
    filter_user_available_nodes,
    get_node_by_uuid,
    node_uuid_exists,
)
from src.apps.permission_manager.util.api_permission import api_permission
from src.apps.user_manager.models import User
from src.apps.user_manager.util.userUtils import uid_exists, get_user_by_id
from src.util.permissions import PERM_VIEW_AUDIT
from src.util.requestUtils import get_user_id_from_request
from src.util.response_serializers import api_success, api_fail, api_error, i18n_text
from src.util.messages import (
    MSG_ILLEGAL_PATH,
    MSG_NODE_NOT_FOUND,
    MSG_NODE_PERMISSION_DENIED,
    MSG_NODE_SESSION_ID_INVALID,
    MSG_NODE_SESSION_NOT_FOUND,
    MSG_PARAMS_INCOMPLETE,
    MSG_USER_NOT_FOUND,
)
from src.apps.node_manager.services.terminal_record_io import open_local_recording,session_status
from src.util.logger import Log

UUID_RE = re.compile(r'^[a-fA-F0-9]{8}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{12}$')


def _resolve_accessible_node(req: HttpRequest, node_uuid: str) -> tuple[Node | None, HttpResponse | None]:
    """校验终端录像端点对节点的可见性。

    终端录像是只读审计数据，口径与「节点列表可见性」一致（超管、``all``、
    ``viewAllNode``、节点创建者、组负责人、组访问策略）——只读端点不要求
    操作通道权限，否则持 ``viewAudit`` 的审计角色能看到的节点树与实际可查
    范围会互相矛盾；写操作通道仍由 ``is_node_available_for_user`` 把关。
    """
    if not node_uuid_exists(node_uuid):
        return None, api_fail(message=i18n_text(MSG_NODE_NOT_FOUND, fallback="节点不存在"), http_status=404)
    node = get_node_by_uuid(node_uuid)
    user = get_user_by_id(get_user_id_from_request(req))
    if not user or not filter_user_available_nodes(user, base=Node.objects.filter(pk=node.pk)).exists():
        return None, api_fail(
            message=i18n_text(MSG_NODE_PERMISSION_DENIED, fallback="当前无权限访问该节点"),
            code="PERMISSION_DENIED",
            http_status=403,
        )
    return node, None


@api_permission(PERM_VIEW_AUDIT)
def load_node_list(req: HttpRequest) -> HttpResponse:
    """返回当前用户可见的节点列表（终端录像检索用）。"""
    user = get_user_by_id(get_user_id_from_request(req))
    nodes = filter_user_available_nodes(user) if user else Node.objects.none()
    temp = [{
        'name': item.name,
        'id': item.uuid,
        'node_type': "node_select",
        'children': []
    } for item in nodes]
    return api_success(data=temp)


@api_permission(PERM_VIEW_AUDIT)
def load_terminal_user_list(req: HttpRequest) -> HttpResponse:
    """返回指定节点上有终端录像的用户列表（用户选择器用）。

    Args:
        req: 请求对象（查询参数 node_uuid）。

    Returns:
        统一响应；data 为用户选择项列表。
    """
    node_uuid = req.query_params.get('node_uuid', None)
    if not node_uuid:
        return api_error(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))
    node, error = _resolve_accessible_node(req, node_uuid)
    if error:
        return error
    unique_users_with_records = Node_TerminalRecord.objects.filter(node=node).values('user').distinct()
    users = User.objects.filter(id__in=unique_users_with_records)
    temp = [{
        'name': user.userName,
        'id': {
            'node_uuid': node.uuid,
            'user_id': user.id
        },
        'node_type': 'user_select',
        'children': []
    } for user in users]
    return api_success(data=temp)


@api_permission(PERM_VIEW_AUDIT)
def load_terminal_session_list(req: HttpRequest) -> HttpResponse:
    """返回指定节点上某用户的终端会话列表（会话选择器用）。

    Args:
        req: 请求对象（查询参数 node_uuid、user_id）。

    Returns:
        统一响应；data 为会话选择项列表。
    """
    node_uuid = req.query_params.get('node_uuid', None)
    user_id = req.query_params.get('user_id', None)
    if not node_uuid or not user_id:
        return api_error(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))
    node, error = _resolve_accessible_node(req, node_uuid)
    if error:
        return error
    try:user_id=int(user_id)
    except (TypeError,ValueError):
        return api_error(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))
    if not uid_exists(user_id):
        return api_fail(message=i18n_text(MSG_USER_NOT_FOUND, fallback="用户不存在"))
    user = get_user_by_id(user_id)
    temp = [{
        'name': item.timestamp.isoformat(),
        'node_uuid': node_uuid,
        'id': {
            "node_uuid": node_uuid,
            "user_id": user_id,
            "session_uuid": item.session_id
        },
        'node_type': 'select_session',
        'status': session_status(item),
        'opened_at': item.opened_at.isoformat() if item.opened_at else None,
        'ended_at': item.ended_at.isoformat() if item.ended_at else None,
    } for item in Node_TerminalRecord.objects.filter(node=node, user=user).order_by('-timestamp','-id')]
    return api_success(data=temp)


def _load_recording_from_s3(node_uuid: str, session_id: str) -> bytes | None:
    """当本地终端录像副本已清理时，按对象存储键回退读取原始录像字节。"""
    from src.util.s3Utils import open_s3_read_stream
    for prefix in ("node_terminal_records","terminal_session_record"):
        try:
            stream=open_s3_read_stream(f"{prefix}/{node_uuid}/{session_id}.cast")
            if stream is None:continue
            try:return stream.read()
            finally:
                close=getattr(stream,"close",None)
                if callable(close):close()
        except Exception:
            continue
    return None


@api_permission(PERM_VIEW_AUDIT)
def load_terminal_session_record(req: HttpRequest) -> HttpResponse | FileResponse:
    """下载指定会话的终端录像文件（本地副本清理后回退至 S3 读取）。"""
    node_uuid: str = req.query_params.get('node_uuid', None)
    session_id: str = req.query_params.get('session_uuid', None)
    if not node_uuid or not session_id:
        return api_error(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))
    if not UUID_RE.match(str(session_id)):
        return api_error(message=i18n_text(MSG_NODE_SESSION_ID_INVALID, fallback="会话ID格式不正确"), http_status=400)
    node, error = _resolve_accessible_node(req, node_uuid)
    if error:
        return error
    if not Node_TerminalRecord.objects.filter(node=node, session_id=session_id).exists():
        return api_fail(message=i18n_text(MSG_NODE_SESSION_NOT_FOUND, fallback="会话不存在"), http_status=404)
    try:
        recording=open_local_recording(str(node.uuid),session_id)
    except OSError:
        return api_fail(message=i18n_text(MSG_ILLEGAL_PATH, fallback="非法路径"), http_status=403)
    if recording is not None:
        return FileResponse(recording,as_attachment=True,filename=f"{session_id}.cast",
                            content_type="application/octet-stream")
    s3_bytes = _load_recording_from_s3(str(node.uuid), session_id)
    if s3_bytes is None:
        return api_fail(message=i18n_text(MSG_NODE_SESSION_NOT_FOUND, fallback="会话不存在"), http_status=404)
    resp = HttpResponse(s3_bytes, content_type="application/octet-stream")
    resp["Content-Disposition"] = f'attachment; filename="{session_id}.cast"'
    return resp


# 单会话维度的终端回放与 AI 审计端点（AI 分析尚未启用）
@api_permission(PERM_VIEW_AUDIT)
def get_session_cast(req: HttpRequest, session_uuid: str) -> HttpResponse:
    """返回指定会话的 asciinema v2 cast 文件内容。"""
    node_uuid = req.query_params.get('node_uuid', '')
    if not node_uuid or not session_uuid:
        return api_error(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))
    if not UUID_RE.match(str(session_uuid)):
        return api_error(message=i18n_text(MSG_NODE_SESSION_ID_INVALID, fallback="会话ID格式不正确"), http_status=400)
    node, error = _resolve_accessible_node(req, node_uuid)
    if error:
        return error
    if not Node_TerminalRecord.objects.filter(node=node, session_id=session_uuid).exists():
        return api_fail(message=i18n_text(MSG_NODE_SESSION_NOT_FOUND, fallback="会话不存在"), http_status=404)
    try:
        recording=open_local_recording(str(node.uuid),session_uuid)
    except OSError:
        return api_fail(message=i18n_text(MSG_ILLEGAL_PATH, fallback="非法路径"), http_status=403)
    if recording is not None:
        with recording:
            cast_content=recording.read().decode("utf-8",errors="replace")
    else:
        s3_bytes = _load_recording_from_s3(str(node.uuid), session_uuid)
        if s3_bytes is None:
            return api_fail(message=i18n_text(MSG_NODE_SESSION_NOT_FOUND, fallback="会话不存在"), http_status=404)
        cast_content = s3_bytes.decode('utf-8', errors='replace')
    return api_success(data={"cast": cast_content, "session_uuid": session_uuid})


@api_permission(PERM_VIEW_AUDIT)
def get_session_commands(req: HttpRequest, session_uuid: str) -> HttpResponse:
    """返回指定会话的命令时间线（解析 asciinema cast 文件）。"""
    node_uuid = req.query_params.get('node_uuid', '')
    if not node_uuid or not session_uuid:
        return api_error(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))
    if not UUID_RE.match(str(session_uuid)):
        return api_error(message=i18n_text(MSG_NODE_SESSION_ID_INVALID, fallback="会话ID格式不正确"), http_status=400)
    node, error = _resolve_accessible_node(req, node_uuid)
    if error:
        return error
    if not Node_TerminalRecord.objects.filter(node=node, session_id=session_uuid).exists():
        return api_fail(message=i18n_text(MSG_NODE_SESSION_NOT_FOUND, fallback="会话不存在"), http_status=404)
    try:
        recording=open_local_recording(str(node.uuid),session_uuid)
    except OSError:
        return api_fail(message=i18n_text(MSG_ILLEGAL_PATH, fallback="非法路径"), http_status=403)

    items = []
    high_risk_count = 0
    duration_seconds = None
    try:
        import json
        if recording is not None:
            with recording:
                lines=recording.read().decode("utf-8",errors="replace").splitlines(keepends=True)
        else:
            s3_bytes = _load_recording_from_s3(str(node.uuid), session_uuid)
            if s3_bytes is None:
                return api_fail(message=i18n_text(MSG_NODE_SESSION_NOT_FOUND, fallback="会话不存在"), http_status=404)
            lines = s3_bytes.decode('utf-8', errors='replace').splitlines(keepends=True)
        if not lines:
            return api_success(data={"items": [], "command_count": 0, "high_risk_command_count": 0, "duration_seconds": None})

        # asciinema v2 cast：首行为头部 JSON，后续行为 [ts, "o", data] 或 [ts, "i", input]
        header = None
        for line in lines:
            line = line.strip()
            if not line:
                continue
            try:
                event = json.loads(line)
            except (json.JSONDecodeError, ValueError):
                continue
            if header is None:
                if isinstance(event, dict):
                    header = event
                    continue
                else:
                    break
            if isinstance(event, list) and len(event) >= 3:
                ts = event[0]
                stream_type = event[1]
                data = event[2]
                if stream_type == "i" and isinstance(data, str) and data.strip():
                    cmd = data.strip()
                    items.append({"timestamp": ts, "command": cmd})
                    if any(kw in cmd.lower() for kw in ["rm -rf", "chmod 777", "shutdown", "reboot", "mkfs", "dd if=", ":(){:|:&};:", "wget ", "curl "]):
                        high_risk_count += 1
        if header and "duration" in header:
            duration_seconds = header.get("duration")
        elif items:
            duration_seconds = items[-1]["timestamp"]
    except Exception as exc:
        Log.warning(f"Failed to parse terminal session commands: {exc}")
        return api_success(data={"items": [], "command_count": 0, "high_risk_command_count": 0, "duration_seconds": None})

    return api_success(data={
        "items": items,
        "command_count": len(items),
        "high_risk_command_count": high_risk_count,
        "duration_seconds": duration_seconds,
    })


@api_permission(PERM_VIEW_AUDIT)
def get_session_analysis(req: HttpRequest, session_uuid: str) -> HttpResponse:
    """返回某个会话的 AI 审计分析结果。

    AI 驱动的终端会话审计分析尚未接入，此端点固定返回
    ``analysis_status="feature_not_enabled"`` 与空的 ``analysis_result``，
    以便调用方区分「功能未启用」与「分析进行中」。接入 LLM 审计后改为
    返回真实分析结果。
    """
    node_uuid = req.query_params.get('node_uuid', '')
    if not node_uuid or not session_uuid:
        return api_error(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))
    if not UUID_RE.match(str(session_uuid)):
        return api_error(message=i18n_text(MSG_NODE_SESSION_ID_INVALID, fallback="会话ID格式不正确"), http_status=400)
    _node, error = _resolve_accessible_node(req, node_uuid)
    if error:
        return error
    return api_success(data={
        "analysis_result": None,
        "analysis_status": "feature_not_enabled",
        "analyzed_at": None,
    })


@api_permission(PERM_VIEW_AUDIT)
def trigger_session_analyze(req: HttpRequest, session_uuid: str) -> HttpResponse:
    """触发指定会话的 AI 审计分析。

    AI 驱动的终端会话审计分析功能尚未启用。当前返回明确的未启用状态。
    后续接入 LLM 审计分析后，此端点将投递异步分析任务。
    """
    node_uuid = req.query_params.get('node_uuid', '')
    if not node_uuid or not session_uuid:
        return api_error(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))
    if not UUID_RE.match(str(session_uuid)):
        return api_error(message=i18n_text(MSG_NODE_SESSION_ID_INVALID, fallback="会话ID格式不正确"), http_status=400)
    _node, error = _resolve_accessible_node(req, node_uuid)
    if error:
        return error
    return api_success(data={
        "message": "feature_not_enabled",
        "session_uuid": session_uuid,
    })


@api_permission(PERM_VIEW_AUDIT)
def ask_session_question(req: HttpRequest, session_uuid: str) -> HttpResponse:
    """管理员就某个终端会话提问。

    AI 追问功能尚未启用。当前返回明确的未启用状态，不误导用户。
    后续接入 LLM 后，此端点将基于会话内容回答管理员问题。
    """
    node_uuid = req.query_params.get('node_uuid', '')
    if not node_uuid or not session_uuid:
        return api_error(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))
    if not UUID_RE.match(str(session_uuid)):
        return api_error(message=i18n_text(MSG_NODE_SESSION_ID_INVALID, fallback="会话ID格式不正确"), http_status=400)
    _node, error = _resolve_accessible_node(req, node_uuid)
    if error:
        return error
    import json
    try:
        body = json.loads(req.body) if req.body else {}
    except (json.JSONDecodeError, ValueError):
        body = {}
    question = body.get('question', '')
    if not question:
        return api_error(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))
    return api_success(data={
        "answer": None,
        "answer_status": "feature_not_enabled",
        "question": question,
    })
