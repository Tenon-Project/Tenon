from __future__ import annotations

from datetime import timedelta

from django.db import models
from django.http import HttpRequest, HttpResponse
from django.utils import timezone

from src.apps.node_manager.models import Node, NodeMaintenancePreview, NodeMaintenanceWindow
from src.apps.node_manager.services.maintenance_mode import HOOK_FAILURE_BLOCKING_CODES, MaintenanceModeError, MaintenanceModeRequest, NodeMaintenanceModeService
from src.apps.node_manager.services.maintenance_preview import MaintenancePreviewError, MaintenancePreviewService
from src.apps.node_manager.utils.nodeUtil import is_node_available_for_user
from src.apps.user_manager.util.userUtils import get_user_by_id
from src.util.permissions import PERM_MANAGE_NODE_SYSTEM_MAINTENANCE, PERM_VIEW_NODE_SYSTEM_MAINTENANCE
from src.util.requestUtils import get_user_id_from_request
from src.util.response_serializers import api_fail, api_success


def _actor(request: HttpRequest):
    user_id = get_user_id_from_request(request)
    user = get_user_by_id(user_id) if user_id else None
    if user is None:
        raise MaintenanceModeError("TOKEN_MISSING", "账户未登录", 403)
    return user


def _node(user, node_uuid: str, permission_code: str) -> Node:
    """解析目标节点并按指定动作权限码裁决。"""
    node = Node.objects.filter(uuid=node_uuid).first()
    if node is None:
        raise MaintenanceModeError("NODE_NOT_FOUND", "节点不存在", 404)
    if not is_node_available_for_user(user, node, permission_code=permission_code):
        raise MaintenanceModeError("PERMISSION_DENIED", "当前无权限访问该节点", 403)
    return node


def _data(item: NodeMaintenanceWindow) -> dict[str, object]:
    return {"window_id": str(item.window_id), "node_uuid": str(item.node_id), "status": item.status,
            "reason": item.reason, "task_strategy": item.task_strategy, "drain_status": item.drain_status,
            "requested_at": item.requested_at, "started_at": item.started_at, "expires_at": item.expires_at,
            "completed_at": item.completed_at, "approval_request_id": str(item.approval_request_id or "")}


def current(request: HttpRequest, *, node_uuid: str) -> HttpResponse:
    try:
        user = _actor(request)
        node = _node(user, node_uuid, PERM_VIEW_NODE_SYSTEM_MAINTENANCE)
        item = NodeMaintenanceWindow.objects.filter(node=node).filter(
            models.Q(status__in=(*NodeMaintenanceWindow.ACTIVE_STATUSES, NodeMaintenanceWindow.Status.EXPIRED))
            | models.Q(status=NodeMaintenanceWindow.Status.FAILED, error_code__in=HOOK_FAILURE_BLOCKING_CODES),
        ).order_by("-requested_at").first()
        return api_success(data=_data(item) if item else {"status": "none", "node_uuid": node_uuid})
    except (MaintenanceModeError, MaintenancePreviewError) as exc:
        return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)


def enter(request: HttpRequest, *, node_uuid: str) -> HttpResponse:
    try:
        user = _actor(request)
        node = _node(user, node_uuid, PERM_MANAGE_NODE_SYSTEM_MAINTENANCE)
        item = NodeMaintenanceModeService.enter(MaintenanceModeRequest(
            node_uuid=node_uuid, reason=request.validated_data["reason"],
            idempotency_key=request.validated_data["idempotency_key"],
            task_strategy=request.validated_data.get("task_strategy", "block_only"),
            expires_at=timezone.now() + timedelta(minutes=request.validated_data["duration_minutes"]),
        ), actor=user)
        return api_success(data=_data(item), http_status=202)
    except (MaintenanceModeError, MaintenancePreviewError) as exc:
        return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)


def exit_mode(request: HttpRequest, *, node_uuid: str, window_id: str) -> HttpResponse:
    try:
        user = _actor(request)
        item = NodeMaintenanceWindow.objects.select_related("node").filter(window_id=window_id, node_id=node_uuid).first()
        if item is None:
            raise MaintenanceModeError("MAINTENANCE_NOT_FOUND", "维护窗口不存在", 404)
        if not is_node_available_for_user(user, item.node, permission_code=PERM_MANAGE_NODE_SYSTEM_MAINTENANCE):
            raise MaintenanceModeError("PERMISSION_DENIED", "没有退出维护模式的权限", 403)
        return api_success(data=_data(NodeMaintenanceModeService.exit(window_id)), http_status=202)
    except MaintenanceModeError as exc:
        return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)


def extend(request: HttpRequest, *, node_uuid: str, window_id: str) -> HttpResponse:
    try:
        user = _actor(request)
        item = NodeMaintenanceWindow.objects.select_related("node").filter(window_id=window_id, node_id=node_uuid).first()
        if item is None:
            raise MaintenanceModeError("MAINTENANCE_NOT_FOUND", "维护窗口不存在", 404)
        if not is_node_available_for_user(user, item.node, permission_code=PERM_MANAGE_NODE_SYSTEM_MAINTENANCE):
            raise MaintenanceModeError("PERMISSION_DENIED", "没有延长维护模式的权限", 403)
        updated = NodeMaintenanceModeService.extend(
            window_id, timezone.now() + timedelta(minutes=request.validated_data["duration_minutes"]),
        )
        return api_success(data=_data(updated), http_status=202)
    except MaintenanceModeError as exc:
        return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)


def docker_preview(request: HttpRequest, *, node_uuid: str) -> HttpResponse:
    try:
        user = _actor(request)
        node = _node(user, node_uuid, PERM_MANAGE_NODE_SYSTEM_MAINTENANCE)
        preview = MaintenancePreviewService.request_docker_preview(
            node_uuid=str(node.uuid), actor=user, idempotency_key=request.validated_data["idempotency_key"],
        )
        return api_success(data={"preview_id": str(preview.preview_id), "request_id": str(preview.request_id), "status": preview.status}, http_status=202)
    except (MaintenanceModeError, MaintenancePreviewError) as exc:
        return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)


def package_cache_preview(request: HttpRequest, *, node_uuid: str) -> HttpResponse:
    try:
        user = _actor(request)
        node = _node(user, node_uuid, PERM_MANAGE_NODE_SYSTEM_MAINTENANCE)
        preview = MaintenancePreviewService.request_package_cache_preview(
            node_uuid=str(node.uuid), actor=user, idempotency_key=request.validated_data["idempotency_key"],
        )
        return api_success(data={"preview_id": str(preview.preview_id), "request_id": str(preview.request_id), "status": preview.status}, http_status=202)
    except (MaintenanceModeError, MaintenancePreviewError) as exc:
        return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)


def package_cache_preview_detail(request: HttpRequest, *, node_uuid: str, preview_id: str) -> HttpResponse:
    try:
        user = _actor(request)
        preview = NodeMaintenancePreview.objects.filter(preview_id=preview_id, node_id=node_uuid, kind="package_cache").prefetch_related("items").first()
        if preview is None:
            raise MaintenanceModeError("PREVIEW_NOT_FOUND", "包缓存预览不存在", 404)
        if not is_node_available_for_user(user, preview.node, permission_code=PERM_VIEW_NODE_SYSTEM_MAINTENANCE):
            raise MaintenanceModeError("PERMISSION_DENIED", "没有查看包缓存预览的权限", 403)
        return api_success(data={
            "preview_id": str(preview.preview_id), "node_uuid": str(preview.node_id), "kind": "package-cache",
            "status": preview.status, "snapshot": preview.snapshot, "snapshot_sha256": preview.snapshot_sha256,
            "expires_at": preview.expires_at, "error_message": preview.error_message,
            "approval_request_id": str(preview.approval_request_id or ""), "selected_resource_ids": preview.selected_resource_ids,
            "execution_result": preview.execution_result, "executed_at": preview.executed_at,
            "items": [{"resource_type": item.resource_type, "resource_id": item.resource_id,
                       "size_bytes": item.size_bytes, "reclaimable_bytes": item.reclaimable_bytes,
                       "protected": item.protected, "protection_reason": item.protection_reason,
                       "selectable": item.selectable} for item in preview.items.all()],
        })
    except MaintenanceModeError as exc:
        return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)


def package_cache_preview_execute(request: HttpRequest, *, node_uuid: str, preview_id: str) -> HttpResponse:
    try:
        user = _actor(request)
        preview = NodeMaintenancePreview.objects.select_related("node").filter(preview_id=preview_id, node_id=node_uuid, kind="package_cache").first()
        if preview is None:
            raise MaintenanceModeError("PREVIEW_NOT_FOUND", "包缓存预览不存在", 404)
        if not is_node_available_for_user(user, preview.node, permission_code=PERM_MANAGE_NODE_SYSTEM_MAINTENANCE):
            raise MaintenanceModeError("PERMISSION_DENIED", "没有执行包缓存预览的权限", 403)
        frozen = MaintenancePreviewService.freeze_execution_selection(
            preview_id=str(preview.preview_id), snapshot_sha256=request.validated_data["snapshot_sha256"],
            resource_ids=tuple(request.validated_data["resource_ids"]),
            allow_volume_deletion=request.validated_data["allow_volume_deletion"],
            idempotency_key=request.validated_data["idempotency_key"],
        )
        approved = MaintenancePreviewService.request_execution_approval(str(frozen.preview_id), actor=user)
        return api_success(data={"preview_id": str(approved.preview_id), "status": approved.status, "approval_request_id": str(approved.approval_request_id or "")}, http_status=202)
    except (MaintenanceModeError, MaintenancePreviewError, ValueError) as exc:
        return api_fail(message=exc.message if isinstance(exc, (MaintenanceModeError, MaintenancePreviewError)) else str(exc), code=exc.code if isinstance(exc, (MaintenanceModeError, MaintenancePreviewError)) else "PACKAGE_CACHE_EXECUTION_INVALID", http_status=exc.http_status if isinstance(exc, (MaintenanceModeError, MaintenancePreviewError)) else 409)


def cancel_preview(request: HttpRequest, *, node_uuid: str, preview_id: str, kind: str) -> HttpResponse:
    try:
        user = _actor(request)
        internal_kind = "docker_space" if kind == "docker" else "package_cache" if kind == "package-cache" else ""
        preview = NodeMaintenancePreview.objects.select_related("node").filter(
            preview_id=preview_id,
            node_id=node_uuid,
            kind=internal_kind,
        ).first()
        if preview is None:
            raise MaintenanceModeError("PREVIEW_NOT_FOUND", "维护预览不存在", 404)
        if not is_node_available_for_user(user, preview.node, permission_code=PERM_MANAGE_NODE_SYSTEM_MAINTENANCE):
            raise MaintenanceModeError("PERMISSION_DENIED", "没有取消维护预览的权限", 403)
        cancelled = MaintenancePreviewService.cancel(
            preview_id=str(preview.preview_id), actor=user, idempotency_key=request.validated_data["idempotency_key"],
        )
        return api_success(data={"preview_id": str(cancelled.preview_id), "status": cancelled.status}, http_status=202)
    except (MaintenanceModeError, ValueError) as exc:
        code = exc.code if isinstance(exc, MaintenanceModeError) else "MAINTENANCE_PREVIEW_CANCEL_INVALID"
        message = exc.message if isinstance(exc, MaintenanceModeError) else str(exc)
        status = exc.http_status if isinstance(exc, MaintenanceModeError) else 409
        return api_fail(message=message, code=code, http_status=status)


def docker_preview_detail(request: HttpRequest, *, node_uuid: str, preview_id: str) -> HttpResponse:
    try:
        user = _actor(request)
        preview = NodeMaintenancePreview.objects.filter(
            preview_id=preview_id,
            node_id=node_uuid,
            kind="docker_space",
        ).prefetch_related("items").first()
        if preview is None:
            raise MaintenanceModeError("PREVIEW_NOT_FOUND", "维护预览不存在", 404)
        if not is_node_available_for_user(user, preview.node, permission_code=PERM_VIEW_NODE_SYSTEM_MAINTENANCE):
            raise MaintenanceModeError("PERMISSION_DENIED", "没有查看维护预览的权限", 403)
        return api_success(data={
            "preview_id": str(preview.preview_id), "node_uuid": str(preview.node_id), "kind": "docker", "status": preview.status,
            "snapshot": preview.snapshot, "snapshot_sha256": preview.snapshot_sha256, "expires_at": preview.expires_at,
            "error_message": preview.error_message, "approval_request_id": str(preview.approval_request_id or ""),
            "selected_resource_ids": preview.selected_resource_ids, "execution_result": preview.execution_result,
            "executed_at": preview.executed_at,
            "items": [{
                "resource_type": item.resource_type, "resource_id": item.resource_id,
                "size_bytes": item.size_bytes, "reclaimable_bytes": item.reclaimable_bytes,
                "protected": item.protected, "protection_reason": item.protection_reason, "selectable": item.selectable,
            } for item in preview.items.all()],
        })
    except MaintenanceModeError as exc:
        return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)


def docker_preview_execute(request: HttpRequest, *, node_uuid: str, preview_id: str) -> HttpResponse:
    try:
        user = _actor(request)
        preview = NodeMaintenancePreview.objects.select_related("node").filter(
            preview_id=preview_id,
            node_id=node_uuid,
            kind="docker_space",
        ).first()
        if preview is None:
            raise MaintenanceModeError("PREVIEW_NOT_FOUND", "维护预览不存在", 404)
        if not is_node_available_for_user(user, preview.node, permission_code=PERM_MANAGE_NODE_SYSTEM_MAINTENANCE):
            raise MaintenanceModeError("PERMISSION_DENIED", "没有执行维护预览的权限", 403)
        frozen = MaintenancePreviewService.freeze_execution_selection(
            preview_id=str(preview.preview_id),
            snapshot_sha256=request.validated_data["snapshot_sha256"],
            resource_ids=tuple(request.validated_data["resource_ids"]),
            allow_volume_deletion=request.validated_data["allow_volume_deletion"],
            idempotency_key=request.validated_data["idempotency_key"],
        )
        approved = MaintenancePreviewService.request_execution_approval(str(frozen.preview_id), actor=user)
        return api_success(data={"preview_id": str(approved.preview_id), "status": approved.status, "approval_request_id": str(approved.approval_request_id or "")}, http_status=202)
    except (MaintenanceModeError, MaintenancePreviewError, ValueError) as exc:
        code = exc.code if isinstance(exc, (MaintenanceModeError, MaintenancePreviewError)) else "MAINTENANCE_PREVIEW_EXECUTION_INVALID"
        message = exc.message if isinstance(exc, (MaintenanceModeError, MaintenancePreviewError)) else str(exc)
        status = exc.http_status if isinstance(exc, (MaintenanceModeError, MaintenancePreviewError)) else 409
        return api_fail(message=message, code=code, http_status=status)
