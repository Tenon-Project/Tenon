from __future__ import annotations
from django.http import HttpRequest, HttpResponse
from django.db.models import Count, Q
from src.apps.node_manager.models import Node, NodeInventorySnapshot, NodePackageSnapshot
from src.apps.node_manager.services.inventory import InventoryCollectionError, request_inventory, request_package_inventory
from src.apps.node_manager.utils.nodeUtil import is_node_available_for_user
from src.apps.user_manager.util.userUtils import get_user_by_id
from src.util.permissions import PERM_COLLECT_NODE_INVENTORY, PERM_VIEW_NODE_INVENTORY
from src.util.requestUtils import get_user_id_from_request
from src.util.response_serializers import api_fail, api_success

MAX_PACKAGE_CHANGE_RESPONSE = 1000

def _user(request):
    user = get_user_by_id(get_user_id_from_request(request))
    if user is None: raise PermissionError("账户未登录")
    return user
def _node(user, node_uuid, permission_code):
    """解析目标节点并按指定动作权限码裁决。"""
    node = Node.objects.filter(uuid=node_uuid).first()
    if node is None: raise LookupError("节点不存在")
    if not is_node_available_for_user(user, node, permission_code=permission_code): raise PermissionError("当前无权限访问该节点")
    return node
def collect(request: HttpRequest, *, node_uuid: str) -> HttpResponse:
    try:
        user = _user(request); node = _node(user, node_uuid, PERM_COLLECT_NODE_INVENTORY)
        return api_success(data={"request_id": request_inventory(node=node, actor=user, request=request, idempotency_key=request.validated_data["idempotency_key"])}, http_status=202)
    except LookupError as exc: return api_fail(message=str(exc), code="NODE_NOT_FOUND", http_status=404)
    except PermissionError as exc: return api_fail(message=str(exc), code="PERMISSION_DENIED", http_status=403)
    except InventoryCollectionError as exc: return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)
def current(request: HttpRequest, *, node_uuid: str) -> HttpResponse:
    try:
        user = _user(request); node = _node(user, node_uuid, PERM_VIEW_NODE_INVENTORY)
        snapshot = NodeInventorySnapshot.objects.filter(node=node, is_current=True).first()
        return api_success(data={"snapshot_id": str(snapshot.snapshot_id), "inventory": snapshot.inventory, "collected_at": snapshot.collected_at, "changes": [{"field": item.field, "before": item.before, "after": item.after, "severity": item.severity, "maintenance_context": item.maintenance_context} for item in snapshot.changes.all()]} if snapshot else {"status": "none"})
    except LookupError as exc: return api_fail(message=str(exc), code="NODE_NOT_FOUND", http_status=404)
    except PermissionError as exc: return api_fail(message=str(exc), code="PERMISSION_DENIED", http_status=403)


def history(request: HttpRequest, *, node_uuid: str) -> HttpResponse:
    try:
        user = _user(request); node = _node(user, node_uuid, PERM_VIEW_NODE_INVENTORY)
        snapshots = (
            NodeInventorySnapshot.objects.filter(node=node)
            .annotate(
                change_count=Count("changes"),
                maintenance_related_change_count=Count("changes", filter=~Q(changes__maintenance_context={})),
            )
            .order_by("-collected_at")[:100]
        )
        return api_success(data={"items": [
            {"snapshot_id": str(item.snapshot_id), "content_sha256": item.content_sha256, "collected_at": item.collected_at,
             "is_current": item.is_current, "change_count": item.change_count,
             "maintenance_related_changes": item.maintenance_related_change_count}
            for item in snapshots
        ]})
    except LookupError as exc: return api_fail(message=str(exc), code="NODE_NOT_FOUND", http_status=404)
    except PermissionError as exc: return api_fail(message=str(exc), code="PERMISSION_DENIED", http_status=403)


def history_detail(request: HttpRequest, *, node_uuid: str, snapshot_id: str) -> HttpResponse:
    try:
        user = _user(request); node = _node(user, node_uuid, PERM_VIEW_NODE_INVENTORY)
        snapshot = NodeInventorySnapshot.objects.filter(node=node, snapshot_id=snapshot_id).prefetch_related("changes").first()
        if snapshot is None: raise LookupError("资产快照不存在")
        return api_success(data={"snapshot_id": str(snapshot.snapshot_id), "content_sha256": snapshot.content_sha256,
            "inventory": snapshot.inventory, "collected_at": snapshot.collected_at, "is_current": snapshot.is_current,
            "changes": [{"field": item.field, "before": item.before, "after": item.after, "severity": item.severity, "maintenance_context": item.maintenance_context} for item in snapshot.changes.all()]})
    except LookupError as exc: return api_fail(message=str(exc), code="INVENTORY_SNAPSHOT_NOT_FOUND", http_status=404)
    except PermissionError as exc: return api_fail(message=str(exc), code="PERMISSION_DENIED", http_status=403)


def collect_packages(request: HttpRequest, *, node_uuid: str) -> HttpResponse:
    try:
        user = _user(request); node = _node(user, node_uuid, PERM_COLLECT_NODE_INVENTORY)
        return api_success(data={"request_id": request_package_inventory(node=node, actor=user, request=request, idempotency_key=request.validated_data["idempotency_key"])}, http_status=202)
    except LookupError as exc: return api_fail(message=str(exc), code="NODE_NOT_FOUND", http_status=404)
    except PermissionError as exc: return api_fail(message=str(exc), code="PERMISSION_DENIED", http_status=403)
    except InventoryCollectionError as exc: return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)


def current_packages(request: HttpRequest, *, node_uuid: str) -> HttpResponse:
    try:
        user = _user(request); node = _node(user, node_uuid, PERM_VIEW_NODE_INVENTORY)
        snapshot = NodePackageSnapshot.objects.filter(node=node, is_current=True).first()
        if snapshot is None:
            return api_success(data={"status": "none"})
        change_count = snapshot.changes.count()
        changes = _package_changes(snapshot)
        return api_success(data={
            "snapshot_id": str(snapshot.snapshot_id),
            "platform": snapshot.platform,
            "package_manager": snapshot.package_manager,
            "agent_version": snapshot.agent_version,
            "content_sha256": snapshot.content_sha256,
            "packages": snapshot.packages,
            "truncated": snapshot.truncated,
            "reboot_required": snapshot.reboot_required,
            "collected_at": snapshot.collected_at,
            "change_count": change_count,
            "changes": changes,
            "changes_truncated": change_count > len(changes),
        })
    except LookupError as exc: return api_fail(message=str(exc), code="NODE_NOT_FOUND", http_status=404)
    except PermissionError as exc: return api_fail(message=str(exc), code="PERMISSION_DENIED", http_status=403)


def _package_change_to_dict(item) -> dict[str, object]:
    return {
        "kind": item.kind,
        "package_name": item.package_name,
        "source": item.source,
        "before_version": item.before_version,
        "after_version": item.after_version,
        "maintenance_context": item.maintenance_context,
    }


def _package_changes(snapshot: NodePackageSnapshot) -> list[dict[str, object]]:
    return [_package_change_to_dict(item) for item in snapshot.changes.order_by("package_name", "source")[:MAX_PACKAGE_CHANGE_RESPONSE]]


def package_history(request: HttpRequest, *, node_uuid: str) -> HttpResponse:
    try:
        user = _user(request); node = _node(user, node_uuid, PERM_VIEW_NODE_INVENTORY)
        snapshots = (
            NodePackageSnapshot.objects.filter(node=node)
            .annotate(
                change_count=Count("changes"),
                maintenance_related_change_count=Count("changes", filter=~Q(changes__maintenance_context={})),
            )
            .order_by("-collected_at")[:100]
        )
        return api_success(data={"items": [
            {
                "snapshot_id": str(item.snapshot_id), "content_sha256": item.content_sha256,
                "collected_at": item.collected_at, "is_current": item.is_current,
                "package_count": len(item.packages), "change_count": item.change_count,
                "maintenance_related_changes": item.maintenance_related_change_count,
                "truncated": item.truncated,
            }
            for item in snapshots
        ]})
    except LookupError as exc: return api_fail(message=str(exc), code="NODE_NOT_FOUND", http_status=404)
    except PermissionError as exc: return api_fail(message=str(exc), code="PERMISSION_DENIED", http_status=403)


def package_history_detail(request: HttpRequest, *, node_uuid: str, snapshot_id: str) -> HttpResponse:
    try:
        user = _user(request); node = _node(user, node_uuid, PERM_VIEW_NODE_INVENTORY)
        snapshot = NodePackageSnapshot.objects.filter(node=node, snapshot_id=snapshot_id).prefetch_related("changes").first()
        if snapshot is None: raise LookupError("软件包快照不存在")
        change_count = snapshot.changes.count()
        changes = _package_changes(snapshot)
        return api_success(data={
            "snapshot_id": str(snapshot.snapshot_id), "platform": snapshot.platform,
            "package_manager": snapshot.package_manager, "agent_version": snapshot.agent_version,
            "content_sha256": snapshot.content_sha256, "packages": snapshot.packages,
            "truncated": snapshot.truncated, "reboot_required": snapshot.reboot_required,
            "collected_at": snapshot.collected_at, "is_current": snapshot.is_current,
            "change_count": change_count, "changes": changes,
            "changes_truncated": change_count > len(changes),
        })
    except LookupError as exc: return api_fail(message=str(exc), code="PACKAGE_SNAPSHOT_NOT_FOUND", http_status=404)
    except PermissionError as exc: return api_fail(message=str(exc), code="PERMISSION_DENIED", http_status=403)
