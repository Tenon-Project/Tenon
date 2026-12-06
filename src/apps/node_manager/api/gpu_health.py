"""节点 GPU 健康接口：只做权限、参数与响应组装，业务逻辑在服务层。"""
from __future__ import annotations

from django.http import HttpRequest, HttpResponse

from src.apps.node_manager.models import Node, NodeGpuHealthSnapshot
from src.apps.node_manager.services.gpu_health import (
    GpuHealthCollectionError,
    build_api_response,
    current_snapshot,
    previous_snapshot,
    request_gpu_health,
)
from src.apps.node_manager.utils.nodeUtil import is_node_available_for_user
from src.apps.user_manager.util.userUtils import get_user_by_id
from src.util.permissions import PERM_COLLECT_NODE_INVENTORY, PERM_VIEW_NODE_INVENTORY
from src.util.requestUtils import get_user_id_from_request
from src.util.response_serializers import api_fail, api_success

MAX_HISTORY_RESPONSE = 100


def _user(request: HttpRequest):
    """解析当前登录用户，未登录视为权限错误。"""
    user = get_user_by_id(get_user_id_from_request(request))
    if user is None:
        raise PermissionError("账户未登录")
    return user


def _node(user, node_uuid: str, permission_code: str) -> Node:
    """解析目标节点并按指定动作权限码裁决。"""
    node = Node.objects.filter(uuid=node_uuid).first()
    if node is None:
        raise LookupError("节点不存在")
    if not is_node_available_for_user(user, node, permission_code=permission_code):
        raise PermissionError("当前无权限访问该节点")
    return node


def collect(request: HttpRequest, *, node_uuid: str) -> HttpResponse:
    """向节点下发一次 GPU 健康采集。"""
    try:
        user = _user(request)
        node = _node(user, node_uuid, PERM_COLLECT_NODE_INVENTORY)
        request_id = request_gpu_health(
            node=node, actor=user, request=request,
            idempotency_key=request.validated_data["idempotency_key"],
        )
        return api_success(data={"request_id": request_id}, http_status=202)
    except LookupError as exc:
        return api_fail(message=str(exc), code="NODE_NOT_FOUND", http_status=404)
    except PermissionError as exc:
        return api_fail(message=str(exc), code="PERMISSION_DENIED", http_status=403)
    except GpuHealthCollectionError as exc:
        return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)


def current(request: HttpRequest, *, node_uuid: str) -> HttpResponse:
    """返回当前 GPU 健康报告及与上一份快照的 ECC 增量。"""
    try:
        user = _user(request)
        node = _node(user, node_uuid, PERM_VIEW_NODE_INVENTORY)
        snapshot = current_snapshot(node)
        if snapshot is None:
            return api_success(data={"status": "none"})
        return api_success(data=build_api_response(snapshot, previous_snapshot(node, snapshot)))
    except LookupError as exc:
        return api_fail(message=str(exc), code="NODE_NOT_FOUND", http_status=404)
    except PermissionError as exc:
        return api_fail(message=str(exc), code="PERMISSION_DENIED", http_status=403)


def history(request: HttpRequest, *, node_uuid: str) -> HttpResponse:
    """返回节点最近的 GPU 健康快照摘要，供判断异常是否持续。"""
    try:
        user = _user(request)
        node = _node(user, node_uuid, PERM_VIEW_NODE_INVENTORY)
        snapshots = NodeGpuHealthSnapshot.objects.filter(node=node).order_by("-collected_at")[:MAX_HISTORY_RESPONSE]
        return api_success(data={"items": [
            {
                "snapshot_id": str(item.snapshot_id),
                "collected_at": item.collected_at,
                "is_current": item.is_current,
                "supported": bool(item.report.get("supported")),
                "device_count": len(item.report.get("devices") or []),
            }
            for item in snapshots
        ]})
    except LookupError as exc:
        return api_fail(message=str(exc), code="NODE_NOT_FOUND", http_status=404)
    except PermissionError as exc:
        return api_fail(message=str(exc), code="PERMISSION_DENIED", http_status=403)