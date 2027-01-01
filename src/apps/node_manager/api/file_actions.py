"""节点文件管理同步 REST API（替代原 WS ``node_control`` 的 ``node_file:*`` 动作）。"""
from __future__ import annotations

import posixpath
import re
import uuid as _uuid

from django.http import HttpRequest, HttpResponse

from src.apps.core.audit.publisher import default_audit_publisher
from src.apps.core.realtime.gateway_client import GatewayRpcError
from src.apps.node_manager.models import Node, Node_BaseInfo
from src.apps.node_manager.rpc import default_node_rpc
from src.apps.node_manager.utils.nodeUtil import get_node_by_uuid, is_node_available_for_user, node_uuid_exists
from src.apps.node_manager.utils.node_cache import is_node_gateway_online
from src.apps.user_manager.util.userUtils import get_user_by_id
from src.util.logger import Log
from src.util.messages import (
    MSG_JSON_PARSE_FAILED,
    MSG_NODE_NOT_FOUND,
    MSG_NODE_PERMISSION_DENIED,
    MSG_NOT_LOGGED_IN,
)
from src.util.permissions import (
    PERM_MANAGE_NODE_FILE,
    PERM_MANAGE_NODE_FILE_CHMOD,
    PERM_MANAGE_NODE_FILE_DELETE,
    PERM_MANAGE_NODE_FILE_READ,
    PERM_MANAGE_NODE_FILE_UPLOAD,
    PERM_MANAGE_NODE_FILE_WRITE,
)
from src.util.requestUtils import get_user_id_from_request
from src.util.response_serializers import api_error, api_fail, api_success, i18n_text

SUPPORTED_FILE_ACTIONS = frozenset({
    "list", "read", "write", "mkdir", "delete", "rename", "chmod", "upload",
})
READ_FILE_ACTIONS = frozenset({"list", "read"})

ACTION_PERMISSION_MAP: dict[str, str] = {
    "list": PERM_MANAGE_NODE_FILE,
    "read": PERM_MANAGE_NODE_FILE_READ,
    "write": PERM_MANAGE_NODE_FILE_WRITE,
    "mkdir": PERM_MANAGE_NODE_FILE_WRITE,
    "delete": PERM_MANAGE_NODE_FILE_DELETE,
    "rename": PERM_MANAGE_NODE_FILE_WRITE,
    "chmod": PERM_MANAGE_NODE_FILE_CHMOD,
    "upload": PERM_MANAGE_NODE_FILE_UPLOAD,
}

ACTION_ALLOWED_FIELDS: dict[str, frozenset[str]] = {
    "list": frozenset({"request_id", "path", "show_hidden"}),
    "read": frozenset({"request_id", "path"}),
    "write": frozenset({"request_id", "path", "content", "encoding", "raw_bytes"}),
    "mkdir": frozenset({"request_id", "path", "parents"}),
    "delete": frozenset({"request_id", "path", "recursive"}),
    "rename": frozenset({"request_id", "path", "source_path", "target_path", "new_path"}),
    "chmod": frozenset({"request_id", "path", "mode"}),
    "upload": frozenset({
        "request_id", "target_dir", "path", "file_name", "download_url",
        "hash", "file_hash", "chunk_index", "total_chunks", "offset",
        "chunk_data", "is_last",
    }),
}

_MODE_RE = re.compile(r"^[0-7]{3,4}$")


def _validate_safe_path(raw: object, field_name: str = "path", *, required: bool = True) -> tuple[str, str | None]:
    """校验路径字符串的必填性、控制字符与 ``..`` 穿越；返回 (规范化路径, 错误信息)。"""
    if raw is None:
        if required:
            return "", f"缺少必填字段 {field_name}"
        return "", None
    if not isinstance(raw, str):
        return "", f"{field_name} 必须是字符串"
    text = raw.strip()
    if required and not text:
        return "", f"{field_name} 不能为空"
    if "\x00" in text or "\r" in text or "\n" in text:
        return "", f"{field_name} 包含非法控制字符"
    if ".." in text.replace("\\", "/").split("/"):
        return "", f"{field_name} 不允许包含 '..' 路径穿越段"
    return text, None


def _validate_action_payload(action: str, raw: dict) -> tuple[dict | None, str | None]:
    """按动作类型校验文件操作载荷的字段闭集与取值；返回 (载荷, 错误信息)。"""
    allowed = ACTION_ALLOWED_FIELDS[action]
    unknown = sorted(set(raw.keys()) - allowed)
    if unknown:
        return None, f"包含未知字段: {', '.join(unknown)}"

    payload = dict(raw)
    request_id = str(payload.get("request_id") or _uuid.uuid4())
    payload["request_id"] = request_id

    if action == "list":
        path_val = payload.get("path") if payload.get("path") not in (None, "") else "/"
        path, err = _validate_safe_path(path_val, "path", required=True)
        if err:
            return None, err
        payload["path"] = path
        if "show_hidden" in payload and not isinstance(payload["show_hidden"], bool):
            return None, "show_hidden 必须是布尔值"
        return payload, None

    if action == "read":
        path, err = _validate_safe_path(payload.get("path"), "path", required=True)
        if err:
            return None, err
        payload["path"] = path
        return payload, None

    if action == "write":
        path, err = _validate_safe_path(payload.get("path"), "path", required=True)
        if err:
            return None, err
        payload["path"] = path
        if "content" in payload and payload["content"] is not None and not isinstance(payload["content"], str):
            return None, "content 必须是字符串"
        return payload, None

    if action == "mkdir":
        path, err = _validate_safe_path(payload.get("path"), "path", required=True)
        if err:
            return None, err
        payload["path"] = path
        if "parents" in payload and not isinstance(payload["parents"], bool):
            return None, "parents 必须是布尔值"
        return payload, None

    if action == "delete":
        path, err = _validate_safe_path(payload.get("path"), "path", required=True)
        if err:
            return None, err
        if posixpath.normpath(path) == "/":
            return None, "禁止删除根目录"
        payload["path"] = path
        if "recursive" in payload and not isinstance(payload["recursive"], bool):
            return None, "recursive 必须是布尔值"
        return payload, None

    if action == "rename":
        src_raw = payload.get("path") if payload.get("path") is not None else payload.get("source_path")
        dst_raw = payload.get("target_path") if payload.get("target_path") is not None else payload.get("new_path")
        src, err = _validate_safe_path(src_raw, "path", required=True)
        if err:
            return None, err
        dst, err = _validate_safe_path(dst_raw, "target_path", required=True)
        if err:
            return None, err
        payload["path"] = src
        payload["target_path"] = dst
        return payload, None

    if action == "chmod":
        path, err = _validate_safe_path(payload.get("path"), "path", required=True)
        if err:
            return None, err
        mode = str(payload.get("mode") or "").strip()
        if not _MODE_RE.fullmatch(mode):
            return None, "mode 必须是 3~4 位八进制权限字符串（如 0755）"
        payload["path"] = path
        payload["mode"] = mode
        return payload, None

    if action == "upload":
        if payload.get("target_dir") not in (None, ""):
            tdir, err = _validate_safe_path(payload.get("target_dir"), "target_dir", required=False)
            if err:
                return None, err
            payload["target_dir"] = tdir
        if payload.get("path") not in (None, ""):
            p, err = _validate_safe_path(payload.get("path"), "path", required=False)
            if err:
                return None, err
            payload["path"] = p
        if not payload.get("path") and not payload.get("target_dir"):
            return None, "upload 操作必须提供 path 或 target_dir"
        return payload, None

    return None, "不支持的文件操作"


def _write_file_audit(request: HttpRequest, user_id: int, node: Node, action: str, payload: dict, *, succeeded: bool = True) -> None:
    """保留敏感文件读取、失败尝试和实际写操作；成功浏览目录不留操作审计。"""
    if succeeded and action == "list":
        return
    target = payload.get("path") or payload.get("target_dir") or "-"
    if action == "rename":
        target = f"{target} -> {payload.get('target_path', '-')}"
    content = f"节点: {node.name}({node.uuid}) 文件操作: {action} 目标: {target}"
    if action in READ_FILE_ACTIONS:
        default_audit_publisher.write_access_log(user_id, request, "节点文件管理", content)
    else:
        default_audit_publisher.write_audit(user_id, f"执行节点文件操作:{action}", "节点文件管理", content)


def execute_file_action(request: HttpRequest, *, node_uuid: str, action: str) -> HttpResponse:
    """执行节点文件管理同步操作（``POST /api/nodes/<node_uuid>/files/actions/<action>``）。"""
    normalized_action = str(action or "").strip().lower()
    if normalized_action not in SUPPORTED_FILE_ACTIONS:
        return api_fail(message=f"不支持的文件管理操作: {action}", code="UNSUPPORTED_ACTION", http_status=400)

    user_id = get_user_id_from_request(request)
    user = get_user_by_id(user_id) if user_id else None
    if user is None:
        return api_error(
            message=i18n_text(MSG_NOT_LOGGED_IN, fallback="账户未登录"),
            code="TOKEN_MISSING",
            http_status=403,
        )

    if not node_uuid or not node_uuid_exists(node_uuid):
        return api_fail(
            message=i18n_text(MSG_NODE_NOT_FOUND, fallback="节点不存在"),
            code="NODE_NOT_FOUND",
            http_status=404,
        )

    node: Node = get_node_by_uuid(node_uuid)
    required_perm = ACTION_PERMISSION_MAP[normalized_action]
    if not is_node_available_for_user(user, node, permission_code=required_perm):
        return api_fail(
            message=i18n_text(MSG_NODE_PERMISSION_DENIED, fallback="当前无权限执行该文件操作"),
            code="PERMISSION_DENIED",
            http_status=403,
        )

    try:
        raw_body = request.validated_data
    except Exception:
        return api_error(message=i18n_text(MSG_JSON_PARSE_FAILED, fallback="JSON解析失败"), http_status=400)
    if raw_body in (None, ""):
        raw_body = {}
    if not isinstance(raw_body, dict):
        return api_fail(message="请求体必须是对象", code="INVALID_PARAMS", http_status=400)

    validated_payload, err = _validate_action_payload(normalized_action, raw_body)
    if err or validated_payload is None:
        return api_fail(message=err or "参数校验失败", code="INVALID_PARAMS", http_status=400)

    base_info = Node_BaseInfo.objects.filter(node=node).first()
    if not is_node_gateway_online(str(node.uuid), persisted_online=bool(base_info and base_info.online)):
        return api_fail(
            message="节点未在线，无法执行文件操作",
            code="NODE_OFFLINE",
            http_status=503,
        )

    try:
        result = default_node_rpc.files.dispatch_file_action(
            str(node.uuid),
            normalized_action,
            validated_payload,
            actor_user_id=user.pk,
        )
    except GatewayRpcError as exc:
        status_code = 503 if exc.code == "NODE_OFFLINE" else (429 if exc.code == "NODE_BACKPRESSURE_LIMIT_EXCEEDED" else 502)
        return api_fail(
            message=exc.message or "节点文件操作调用失败",
            code=exc.code,
            http_status=status_code,
        )
    except Exception as exc:
        Log.error(f"节点文件管理 RPC 异常 node={node.uuid} action={normalized_action}: {exc}")
        return api_fail(message="节点文件操作执行失败", code="FILE_RPC_ERROR", http_status=502)

    _write_file_audit(request, user_id, node, normalized_action, validated_payload, succeeded=bool(result.get("ok")))
    if not result.get("ok"):
        return api_fail(
            message=str(result.get("error") or "节点文件操作失败"),
            code="FILE_ACTION_FAILED",
            data=result,
        )
    return api_success(data=result)
