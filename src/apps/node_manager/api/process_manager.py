"""节点进程管理同步 REST API（替代原 WS ``node_control`` 的 ``process_list:*``）。"""
from __future__ import annotations

from django.core.cache import cache
from django.http import HttpRequest, HttpResponse

from src.apps.core.audit.publisher import default_audit_publisher
from src.apps.core.realtime.gateway_client import GatewayRpcError
from src.apps.node_manager.models import Node, Node_BaseInfo
from src.apps.node_manager.rpc import default_node_rpc
from src.apps.node_manager.utils.nodeUtil import get_node_by_uuid, is_node_available_for_user, node_uuid_exists
from src.apps.node_manager.utils.node_cache import is_node_gateway_online
from src.apps.user_manager.util.userUtils import get_user_by_id
from src.util.cache_keys import CACHE_KEY_NODE_PROCESS_LIST
from src.util.logger import Log
from src.util.messages import MSG_NODE_NOT_FOUND, MSG_NODE_PERMISSION_DENIED, MSG_NOT_LOGGED_IN
from src.util.permissions import PERM_NODE_PROCESS_KILL, PERM_NODE_PROCESS_READ
from src.util.requestUtils import get_user_id_from_request
from src.util.response_serializers import api_error, api_fail, api_success, i18n_text


def _authorize_process_node(
    request: HttpRequest,
    node_uuid: str,
    permission_code: str,
) -> tuple[object | None, Node | None, HttpResponse | None]:
    user_id = get_user_id_from_request(request)
    user = get_user_by_id(user_id) if user_id else None
    if user is None:
        return None, None, api_error(
            message=i18n_text(MSG_NOT_LOGGED_IN, fallback="账户未登录"),
            code="TOKEN_MISSING",
            http_status=403,
        )
    if not node_uuid or not node_uuid_exists(node_uuid):
        return None, None, api_fail(
            message=i18n_text(MSG_NODE_NOT_FOUND, fallback="节点不存在"),
            code="NODE_NOT_FOUND",
            http_status=404,
        )
    node = get_node_by_uuid(node_uuid)
    if not is_node_available_for_user(user, node, permission_code=permission_code):
        return None, None, api_fail(
            message=i18n_text(MSG_NODE_PERMISSION_DENIED, fallback="当前无权限访问该节点进程"),
            code="PERMISSION_DENIED",
            http_status=403,
        )
    return user, node, None


def list_processes(request: HttpRequest, *, node_uuid: str) -> HttpResponse:
    """GET /api/nodes/<node_uuid>/processes — 通过 gRPC 拉取实时进程快照。"""
    user, node, error = _authorize_process_node(request, node_uuid, PERM_NODE_PROCESS_READ)
    if error is not None or user is None or node is None:
        return error

    base_info = Node_BaseInfo.objects.filter(node=node).first()
    if not is_node_gateway_online(str(node.uuid), persisted_online=bool(base_info and base_info.online)):
        return api_fail(message="节点未在线，无法获取进程列表", code="NODE_OFFLINE", http_status=503)

    cache_key = f"{CACHE_KEY_NODE_PROCESS_LIST}:{node.uuid}"
    try:
        processes = default_node_rpc.process.get_process_snapshot(
            str(node.uuid),
            actor_user_id=user.pk,
        )
        if processes:
            cache.set(cache_key, processes, timeout=5)
        else:
            cached = cache.get(cache_key)
            if isinstance(cached, list):
                processes = cached
    except GatewayRpcError as exc:
        if exc.code == "NODE_OFFLINE":
            return api_fail(message=exc.message or "节点当前离线", code="NODE_OFFLINE", http_status=503)
        cached = cache.get(cache_key)
        if isinstance(cached, list):
            processes = cached
        else:
            return api_fail(message=exc.message or "获取进程列表失败", code=exc.code, http_status=502)
    except Exception as exc:
        Log.error(f"拉取节点进程列表失败 node={node.uuid}: {exc}")
        return api_fail(message="获取进程列表失败", code="PROCESS_RPC_ERROR", http_status=502)

    default_audit_publisher.write_access_log(
        user.pk,
        request,
        "节点进程管理",
        f"查看节点 {node.name}({node.uuid}) 进程列表",
    )
    return api_success(data={"process_list": processes})


def kill_process(request: HttpRequest, *, node_uuid: str) -> HttpResponse:
    """POST /api/nodes/<node_uuid>/processes/kill — 同步终止目标进程或进程树。"""
    user, node, error = _authorize_process_node(request, node_uuid, PERM_NODE_PROCESS_KILL)
    if error is not None or user is None or node is None:
        return error

    data = request.validated_data if isinstance(getattr(request, "validated_data", None), dict) else None
    if data is None:
        return api_fail(message="请求体必须是对象", code="INVALID_PARAMS", http_status=400)

    pid = int(data["pid"])
    tree_mode = bool(data.get("tree_mode") if "tree_mode" in data else data.get("tree", False))

    base_info = Node_BaseInfo.objects.filter(node=node).first()
    if not is_node_gateway_online(str(node.uuid), persisted_online=bool(base_info and base_info.online)):
        return api_fail(message="节点未在线，无法终止进程", code="NODE_OFFLINE", http_status=503)

    try:
        ack = default_node_rpc.process.kill_process(
            str(node.uuid),
            pid=pid,
            tree_mode=tree_mode,
            actor_user_id=user.pk,
        )
    except GatewayRpcError as exc:
        status_code = 503 if exc.code == "NODE_OFFLINE" else 502
        return api_fail(message=exc.message or "终止进程失败", code=exc.code, http_status=status_code)
    except Exception as exc:
        Log.error(f"终止节点进程失败 node={node.uuid} pid={pid}: {exc}")
        return api_fail(message="终止进程失败", code="PROCESS_RPC_ERROR", http_status=502)

    default_audit_publisher.write_audit(
        user.pk,
        "终止节点进程",
        "节点进程管理",
        f"节点: {node.name}({node.uuid}) PID: {pid} 进程树: {tree_mode}",
    )
    if not ack.ok:
        return api_fail(
            message=ack.message or "终止进程失败",
            code=ack.code or "PROCESS_KILL_FAILED",
            data={"ok": False, "pid": pid, "tree_mode": tree_mode},
        )
    return api_success(data={
        "ok": True,
        "pid": pid,
        "tree_mode": tree_mode,
        "message": ack.message,
    })
