"""磁盘与存储治理 API。

每个端点只做 serializer / permission / service / response，业务逻辑在
``services/storage.py``。权限按操作 tier 分档：只读、可逆、破坏性、配置、预留。
"""
from __future__ import annotations

from django.http import HttpRequest, HttpResponse

from src.apps.node_manager.models import Node
from src.apps.node_manager.services import storage as storage_service
from src.apps.node_manager.services.storage import (
    StorageError,
    StorageOperationRequest,
)
from src.apps.node_manager.utils.nodeUtil import is_node_available_for_user
from src.apps.user_manager.util.userUtils import get_user_by_id
from src.util.requestUtils import get_user_id_from_request
from src.util.response_serializers import api_fail, api_success


PERMISSION_READ = "node.storage.read"
PERMISSION_MANAGE = "node.storage.manage"
PERMISSION_DESTRUCTIVE = "node.storage.destructive"
PERMISSION_CONFIGURE = "node.storage.configure"
PERMISSION_RESERVE = "node.storage.reserve"


def _actor(request: HttpRequest):
    """取当前用户，未登录直接拒绝。"""
    user = get_user_by_id(get_user_id_from_request(request))
    if user is None:
        raise StorageError("PERMISSION_DENIED", "账户未登录", 403)
    return user


def _node(user, node_uuid: str) -> Node:
    """解析目标节点并校验节点级访问范围，防跨节点 IDOR。"""
    node = Node.objects.filter(uuid=node_uuid).first()
    if node is None:
        raise StorageError("NODE_NOT_FOUND", "节点不存在", 404)
    if not is_node_available_for_user(user, node, permission_code=PERMISSION_READ):
        raise StorageError("PERMISSION_DENIED", "当前无权限访问该节点存储信息", 403)
    return node


def _require(user, node: Node, permission_code: str) -> None:
    """按目标节点裁决具体动作权限。"""
    if not is_node_available_for_user(user, node, permission_code=permission_code):
        raise StorageError("PERMISSION_DENIED", "没有该节点存储管理权限", 403)


def _require_tier(user, node: Node, tier: str) -> None:
    """按风险档要求对应权限；破坏性操作额外需要 destructive 权限。"""
    if tier == "c_destructive":
        _require(user, node, PERMISSION_DESTRUCTIVE)
        return
    if tier == "b_reversible":
        _require(user, node, PERMISSION_MANAGE)
        return
    _require(user, node, PERMISSION_READ)


def inventory(request: HttpRequest, *, node_uuid: str) -> HttpResponse:
    """读取最新存储快照。"""
    try:
        user = _actor(request)
        node = _node(user, node_uuid)
        data = storage_service.latest_inventory(node)
        return api_success(data={
            "inventory": data,
            "has_inventory": data is not None,
            "stale": _is_stale(data),
        })
    except StorageError as exc:
        return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)


def _is_stale(data: dict | None) -> bool:
    """采集结果超过 30 分钟视为过期，前端应提示刷新。"""
    if not data:
        return True
    from django.utils import timezone

    collected_at = data.get("collected_at")
    if collected_at is None:
        return True
    return (timezone.now() - collected_at).total_seconds() > 1800


def collect_inventory(request: HttpRequest, *, node_uuid: str) -> HttpResponse:
    """下发一次采集请求。"""
    try:
        user = _actor(request)
        node = _node(user, node_uuid)
        _require(user, node, PERMISSION_READ)
        data = request.validated_data
        request_id = storage_service.request_storage_inventory(
            node=node,
            actor=user,
            request=request,
            idempotency_key=data["idempotency_key"],
        )
        return api_success(data={"request_id": request_id}, http_status=202)
    except StorageError as exc:
        return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)


def health(request: HttpRequest, *, node_uuid: str) -> HttpResponse:
    """读取健康采样（可按设备过滤）。"""
    try:
        user = _actor(request)
        node = _node(user, node_uuid)
        fingerprint = str(request.GET.get("device_fingerprint") or "").strip()
        limit_raw = request.GET.get("limit") or "200"
        try:
            limit = int(limit_raw)
        except (TypeError, ValueError):
            return api_fail(message="limit 必须是整数", code="INVALID_PARAMETER", http_status=400)
        return api_success(data={
            "samples": storage_service.health_samples(node, device_fingerprint=fingerprint, limit=limit),
        })
    except StorageError as exc:
        return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)


def overview(request: HttpRequest) -> HttpResponse:
    """跨节点存储总览；只统计调用方有权访问的节点。"""
    try:
        user = _actor(request)
        accessible = [
            node for node in Node.objects.all()
            if is_node_available_for_user(user, node, permission_code=PERMISSION_READ)
        ]
        data = storage_service.storage_overview(Node.objects.filter(uuid__in=[node.uuid for node in accessible]))
        return api_success(data=data)
    except StorageError as exc:
        return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)


def operations(request: HttpRequest, *, node_uuid: str) -> HttpResponse:
    """列出或提交磁盘操作。"""
    try:
        user = _actor(request)
        node = _node(user, node_uuid)
        if request.method.lower() == "get":
            rows = storage_service.NodeStorageOperation.objects.filter(node=node).order_by("-submitted_at")[:100]
            return api_success(data=[storage_service.operation_to_dict(row) for row in rows])
        data = request.validated_data
        spec = StorageOperationRequest(
            operation=data["operation"],
            target_fingerprint=str(data.get("target_fingerprint") or ""),
            payload=dict(data.get("payload") or {}),
            idempotency_key=data["idempotency_key"],
            confirmation=str(data.get("confirmation") or ""),
        )
        tier = spec.tier
        _require_tier(user, node, tier)
        from src.apps.node_manager.services.storage_approval import ensure_operation_approval

        item, approval_request_id = ensure_operation_approval(
            node=node, actor=user, request=request, spec=spec,
        )
        response = storage_service.operation_to_dict(item)
        response["approval_required"] = bool(approval_request_id)
        response["approval_request_id"] = str(approval_request_id or "")
        return api_success(data=response, http_status=202)
    except StorageError as exc:
        return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)


def operation_detail(request: HttpRequest, *, node_uuid: str, operation_id: str) -> HttpResponse:
    """读取单个操作状态。"""
    try:
        user = _actor(request)
        node = _node(user, node_uuid)
        item = storage_service.NodeStorageOperation.objects.filter(
            node=node, operation_id=operation_id,
        ).first()
        if item is None:
            raise StorageError("OPERATION_NOT_FOUND", "磁盘操作不存在", 404)
        _require_tier(user, node, item.tier)
        return api_success(data=storage_service.operation_to_dict(item))
    except StorageError as exc:
        return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)


def cancel_operation(request: HttpRequest, *, node_uuid: str, operation_id: str) -> HttpResponse:
    """取消尚未下发的操作。"""
    try:
        user = _actor(request)
        node = _node(user, node_uuid)
        item = storage_service.NodeStorageOperation.objects.filter(
            node=node, operation_id=operation_id,
        ).first()
        if item is None:
            raise StorageError("OPERATION_NOT_FOUND", "磁盘操作不存在", 404)
        _require_tier(user, node, item.tier)
        item = storage_service.cancel_storage_operation(node=node, operation_id=operation_id, actor=user)
        return api_success(data=storage_service.operation_to_dict(item))
    except StorageError as exc:
        return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)


def storage_config(request: HttpRequest, *, node_uuid: str) -> HttpResponse:
    """读取或提交节点数据根目录变更。"""
    try:
        user = _actor(request)
        node = _node(user, node_uuid)
        if request.method.lower() == "get":
            return api_success(data=storage_service.storage_config_data(node))
        _require(user, node, PERMISSION_CONFIGURE)
        data = request.validated_data
        change = storage_service.submit_data_root_change(
            node=node,
            actor=user,
            request=request,
            data_root=data["data_root"],
            migrate_existing=bool(data.get("migrate_existing")),
            idempotency_key=data["idempotency_key"],
        )
        return api_success(data={
            "change_id": str(change.change_id),
            "target_root": change.target_root,
            "migrate_existing": change.migrate_existing,
            "status": change.status,
        }, http_status=202)
    except StorageError as exc:
        return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)


def credentials(request: HttpRequest, *, node_uuid: str) -> HttpResponse:
    """把网络存储凭据下发到节点加密存储。

    响应只返回请求号：真正的凭据引用由节点通过 WS 回执给出，面板不落盘
    任何凭据内容。
    """
    try:
        user = _actor(request)
        node = _node(user, node_uuid)
        _require(user, node, PERMISSION_MANAGE)
        data = request.validated_data
        record = storage_service.submit_credential(
            node=node,
            actor=user,
            request=request,
            kind=data["kind"],
            username=str(data.get("username") or ""),
            password=data["password"],
            domain=str(data.get("domain") or ""),
            idempotency_key=data["idempotency_key"],
        )
        return api_success(data={
            "credential_id": str(record.credential_id),
            "status": record.status,
        }, http_status=202)
    except StorageError as exc:
        return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)


def reservations(request: HttpRequest, *, node_uuid: str) -> HttpResponse:
    """列出或创建空间预留。"""
    try:
        user = _actor(request)
        node = _node(user, node_uuid)
        if request.method.lower() == "get":
            return api_success(data={
                "reservations": storage_service.list_reservations(node),
                "summary": storage_service.reservation_summary(node),
            })
        _require(user, node, PERMISSION_RESERVE)
        data = request.validated_data
        row = storage_service.create_reservation(
            node=node,
            actor=user,
            mount_point=data["mount_point"],
            owner_plugin=data["owner_plugin"],
            owner_ref=str(data.get("owner_ref") or ""),
            reserved_bytes=int(data["reserved_bytes"]),
            note=str(data.get("note") or ""),
        )
        storage_service.audit_reservation(row=row, actor=user, request=request, event="created")
        return api_success(data={
            "reservation_id": str(row.reservation_id),
            "mount_point": row.mount_point,
            "reserved_bytes": row.reserved_bytes,
        }, http_status=201)
    except StorageError as exc:
        return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)


def release_reservation(request: HttpRequest, *, node_uuid: str, reservation_id: str) -> HttpResponse:
    """释放一条空间预留。"""
    try:
        user = _actor(request)
        node = _node(user, node_uuid)
        _require(user, node, PERMISSION_RESERVE)
        row = storage_service.release_reservation(node=node, reservation_id=reservation_id)
        storage_service.audit_reservation(row=row, actor=user, request=request, event="released")
        return api_success(data={"reservation_id": str(row.reservation_id), "state": row.state})
    except StorageError as exc:
        return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)
