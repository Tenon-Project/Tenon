"""节点网络诊断的 HTTP API：诊断任务列表、创建与详情查询。"""
from __future__ import annotations

from django.http import HttpRequest, HttpResponse

from src.apps.node_manager.models import NetworkDiagnosticRun, Node
from src.apps.node_manager.services.network_diagnostics import (
    NetworkDiagnosticError,
    NetworkDiagnosticRequest,
    NodeNetworkDiagnosticService,
    run_to_dict,
)
from src.apps.node_manager.utils.nodeUtil import is_node_available_for_user
from src.apps.user_manager.util.userUtils import get_user_by_id
from src.util.permissions import PERM_EXECUTE_NODE_DIAGNOSTICS, PERM_VIEW_NODE_DIAGNOSTICS
from src.util.requestUtils import get_user_id_from_request
from src.util.response_serializers import api_fail, api_success


def _actor(request: HttpRequest):
    """从请求解析操作用户；未登录时抛 NetworkDiagnosticError。"""
    user_id = get_user_id_from_request(request)
    user = get_user_by_id(user_id) if user_id else None
    if user is None:
        raise NetworkDiagnosticError("TOKEN_MISSING", "账户未登录", 403)
    return user


def _node(user, node_uuid: str, permission_code: str) -> Node:
    """解析目标节点并按指定动作权限码裁决。"""
    node = Node.objects.filter(uuid=node_uuid).first()
    if node is None:
        raise NetworkDiagnosticError("NODE_NOT_FOUND", "节点不存在", 404)
    if not is_node_available_for_user(user, node, permission_code=permission_code):
        raise NetworkDiagnosticError("PERMISSION_DENIED", "当前无权限访问该节点", 403)
    return node


def list_runs(request: HttpRequest, *, node_uuid: str) -> HttpResponse:
    """列出指定节点最近的网络诊断任务（按查看权限裁决）。"""
    try:
        user = _actor(request)
        node = _node(user, node_uuid, PERM_VIEW_NODE_DIAGNOSTICS)
        runs = NetworkDiagnosticRun.objects.filter(node=node).order_by("-created_at")[:30]
        return api_success(data={"items": [run_to_dict(run) for run in runs]})
    except NetworkDiagnosticError as exc:
        return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)


def create(request: HttpRequest, *, node_uuid: str) -> HttpResponse:
    """为指定节点创建网络诊断任务（按执行权限裁决），成功返回 202。"""
    try:
        user = _actor(request)
        node = _node(user, node_uuid, PERM_EXECUTE_NODE_DIAGNOSTICS)
        data = request.validated_data
        run = NodeNetworkDiagnosticService.create(NetworkDiagnosticRequest(
            node_uuid=str(node.uuid), kind=data["kind"], target="panel" if data["kind"] == "time" else data["target"].strip(), port=data["port"],
            timeout_seconds=data["timeout_seconds"], idempotency_key=data["idempotency_key"],
        ), actor=user)
        return api_success(data=run_to_dict(run), http_status=202)
    except NetworkDiagnosticError as exc:
        return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)


def detail(request: HttpRequest, *, node_uuid: str, run_id: str) -> HttpResponse:
    """查询指定网络诊断任务的详情（按查看权限裁决）。"""
    try:
        user = _actor(request)
        node = _node(user, node_uuid, PERM_VIEW_NODE_DIAGNOSTICS)
        run = NetworkDiagnosticRun.objects.filter(run_id=run_id, node=node).first()
        if run is None:
            raise NetworkDiagnosticError("NETWORK_DIAGNOSE_NOT_FOUND", "网络诊断任务不存在", 404)
        return api_success(data=run_to_dict(run))
    except NetworkDiagnosticError as exc:
        return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)
