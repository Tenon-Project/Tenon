"""不可变维护预览的结构化归一化与回包持久化。"""
from __future__ import annotations

import hashlib
import json
import re
import uuid
from datetime import timedelta
from typing import Any

from django.utils import timezone
from django.db import transaction

from src.apps.node_manager.models import MaintenancePreviewItem, Node, NodeMaintenancePreview, Node_BaseInfo
from src.apps.node_manager.rpc import default_docker_rpc, default_system_operation_rpc, json_fallback_to_obj
from src.gen.tenon_proto.tenon.common.v1 import common_pb2
from src.apps.node_manager.services.maintenance_protection import is_protected, plugin_protected_resources


def _total(rows: object, key: str) -> int:
    """累加行列表中指定键的非负整数值（排除布尔与非法类型）。"""
    if not isinstance(rows, list):
        return 0
    return sum(
        row.get(key)
        for row in rows
        if isinstance(row, dict)
        and isinstance(row.get(key), int)
        and not isinstance(row.get(key), bool)
        and row.get(key) >= 0
    )


def _nonnegative_int(row: dict[str, object], key: str) -> int:
    """读取行字典中的非负整数值，非法或缺失时返回 0。"""
    value = row.get(key)
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else 0


def _labels(row: dict[str, object]) -> dict[str, str]:
    """提取行中的 Labels 字典并统一转为字符串键值。"""
    value = row.get("Labels") or row.get("labels")
    return {str(key): str(item) for key, item in value.items()} if isinstance(value, dict) else {}


def _resource_id(row: dict[str, object], index: int) -> str:
    """按常见键名顺序提取资源 id，截断到 256 字符；均缺失时用序号占位。"""
    for key in ("ID", "Id", "id", "Name", "name"):
        value = row.get(key)
        if isinstance(value, str) and value:
            return value[:256]
    return f"unidentified-{index}"


def _explicit_nonnegative_int(row: dict[str, object], key: str) -> int | None:
    """键存在且值为非负整数时返回该值，否则返回 None。"""
    if key not in row:
        return None
    value = row.get(key)
    if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
        return value
    return None


def _docker_row_bytes(row_type: str, row: dict[str, object], *, running_container: bool, referenced_image: bool) -> tuple[int, int]:
    """从 Docker Engine `/system/df` 条目计算 (size_bytes, reclaimable_bytes)。

    真实 Docker Engine `/system/df` 的 `Images` / `Containers` / `Volumes` / `BuildCache`
    并不返回 `Reclaimable` 字段，仅返回 `Size` / `SharedSize` / `SizeRw` / `UsageData` / `InUse`。
    若输入已显式提供 `Reclaimable`（如测试桩或新版聚合输出）则优先采用。
    """
    explicit_reclaimable = _explicit_nonnegative_int(row, "Reclaimable")
    if row_type == "image":
        size_bytes = _nonnegative_int(row, "Size")
        if explicit_reclaimable is not None:
            return size_bytes, explicit_reclaimable
        if referenced_image:
            return size_bytes, 0
        shared = _nonnegative_int(row, "SharedSize")
        reclaimable = max(0, size_bytes - shared) if 0 < shared < size_bytes else size_bytes
        return size_bytes, reclaimable
    if row_type == "container":
        size_bytes = _nonnegative_int(row, "Size") or _nonnegative_int(row, "SizeRw")
        if explicit_reclaimable is not None:
            return size_bytes, explicit_reclaimable
        return size_bytes, 0 if running_container else size_bytes
    if row_type == "volume":
        usage = row.get("UsageData") if isinstance(row.get("UsageData"), dict) else {}
        size_bytes = _nonnegative_int(row, "Size") or _nonnegative_int(usage, "Size")
        if explicit_reclaimable is not None:
            return size_bytes, explicit_reclaimable
        ref_count = _nonnegative_int(usage, "RefCount")
        return size_bytes, size_bytes if ref_count == 0 else 0
    if row_type == "build_cache":
        size_bytes = _nonnegative_int(row, "Size")
        if explicit_reclaimable is not None:
            return size_bytes, explicit_reclaimable
        return size_bytes, 0 if bool(row.get("InUse")) else size_bytes
    size_bytes = _nonnegative_int(row, "Size")
    return size_bytes, explicit_reclaimable if explicit_reclaimable is not None else 0


def normalize_docker_df(data: object, *, node_uuid: str | None = None) -> dict[str, object]:
    """把 Docker `/system/df` 原始输出归一化为分类汇总与逐条资源明细。

    Args:
        data: 节点返回的原始 df 数据（dict 或非法值）。
        node_uuid: 节点 UUID，提供时叠加保护规则与插件 Hook 判定。

    Returns:
        含 categories（各分类大小与可回收字节）、estimated_reclaimable_bytes
        与 items（逐条资源明细，含保护标记与可选标记）的字典。
    """
    payload = data if isinstance(data, dict) else {}
    mapping = (("images", "Images"), ("containers", "Containers"), ("volumes", "Volumes"), ("build_cache", "BuildCache"))
    category_key_by_type = {name.rstrip("s"): name for name, _source in mapping}
    categories = {
        name: {"size_bytes": 0, "reclaimable_bytes": 0}
        for name, _source in mapping
    }
    candidates: list[tuple[str, dict[str, object], str, dict[str, str]]] = []
    for resource_type, source in mapping:
        rows = payload.get(source)
        if not isinstance(rows, list):
            continue
        for index, row in enumerate(rows):
            if not isinstance(row, dict):
                continue
            resource_id, labels = _resource_id(row, index), _labels(row)
            candidates.append((resource_type.rstrip("s"), row, resource_id, labels))
    hook_decisions = plugin_protected_resources(
        node_uuid,
        ((resource_type, resource_id, labels) for resource_type, _row, resource_id, labels in candidates),
    ) if node_uuid else {}
    items: list[dict[str, object]] = []
    for row_type, row, resource_id, labels in candidates:
        decision = is_protected(node_uuid, row_type, resource_id, labels) if node_uuid else None
        hook_decision = hook_decisions.get((row_type, resource_id))
        running_container = row_type == "container" and (
            str(row.get("State") or "").lower() == "running"
            or str(row.get("Status") or "").lower().startswith("up ")
        )
        referenced_image = row_type == "image" and _nonnegative_int(row, "Containers") > 0
        # Build-cache 清理在 Docker API 中是整类操作，没有安全的单项执行路径。
        protected = (
            row_type in {"volume", "build_cache"}
            or running_container
            or referenced_image
            or bool(decision and decision.protected)
            or bool(hook_decision and hook_decision.protected)
        )
        if row_type == "volume":
            protection_reason = "volume_default"
        elif row_type == "build_cache":
            protection_reason = "build_cache_no_exact_target"
        elif running_container:
            protection_reason = "container_running"
        elif referenced_image:
            protection_reason = "image_referenced_by_container"
        elif hook_decision and hook_decision.protected:
            protection_reason = hook_decision.reason
        else:
            protection_reason = decision.reason if decision and decision.protected else ""
        size_bytes, reclaimable_bytes = _docker_row_bytes(
            row_type,
            row,
            running_container=running_container,
            referenced_image=referenced_image,
        )
        cat_name = category_key_by_type.get(row_type)
        if cat_name is not None:
            categories[cat_name]["size_bytes"] += size_bytes
            categories[cat_name]["reclaimable_bytes"] += reclaimable_bytes
        items.append({
            "resource_type": row_type, "resource_id": resource_id,
            "size_bytes": size_bytes, "reclaimable_bytes": reclaimable_bytes,
            "labels": labels, "resource_snapshot": row, "protected": protected,
            "protection_reason": protection_reason,
            "selectable": not protected,
        })
    return {"categories": categories, "estimated_reclaimable_bytes": sum(item["reclaimable_bytes"] for item in categories.values()), "items": items}


def _pkg_cache_preview_result_to_dict(msg: Any) -> dict[str, Any]:
    """把包缓存预览结果（dict / JsonFallback / protobuf）统一转为字典。"""
    if msg is None:
        return {}
    if isinstance(msg, dict):
        return msg
    if isinstance(msg, common_pb2.JsonFallback):
        return json_fallback_to_obj(msg, default={})
    return {
        "platform": str(msg.platform or ""),
        "estimated_reclaimable_bytes": int(msg.estimated_reclaimable_bytes or 0),
        "sources": [
            {
                "source_id": str(s.source_id or ""),
                "package_manager": str(s.package_manager or ""),
                "category": str(s.category or ""),
                "size_bytes": int(s.size_bytes or 0),
                "truncated": bool(s.truncated),
            }
            for s in msg.sources
        ],
    }


def _pkg_cache_exec_result_to_dict(msg: Any) -> dict[str, Any]:
    """把包缓存执行结果（dict / JsonFallback / protobuf）统一转为字典。"""
    if msg is None:
        return {}
    if isinstance(msg, dict):
        return msg
    if isinstance(msg, common_pb2.JsonFallback):
        return json_fallback_to_obj(msg, default={})
    return {
        "actual_freed_bytes": int(msg.actual_freed_bytes or 0),
        "before_reclaimable_bytes": int(msg.before_reclaimable_bytes or 0),
        "after_reclaimable_bytes": int(msg.after_reclaimable_bytes or 0),
        "package_manager": str(msg.package_manager or ""),
    }


def _docker_exec_result_to_dict(msg: Any) -> dict[str, Any]:
    """把 Docker 维护执行结果（dict / JsonFallback / protobuf）统一转为字典。"""
    if msg is None:
        return {}
    if isinstance(msg, dict):
        return msg
    if isinstance(msg, common_pb2.JsonFallback):
        return json_fallback_to_obj(msg, default={})
    return {
        "items": [
            {
                "resource_type": str(item.resource_type or ""),
                "resource_id": str(item.resource_id or ""),
                "status": str(item.status or ""),
                "reason": str(item.reason or ""),
            }
            for item in msg.items
        ],
        "actual_freed_bytes": int(msg.actual_freed_bytes or 0),
        "before_disk": {str(k): int(v) for k, v in msg.before_disk.items()},
        "after_disk": {str(k): int(v) for k, v in msg.after_disk.items()},
    }


def snapshot_sha256(snapshot: dict[str, object]) -> str:
    """对快照字典做稳定排序序列化后计算 SHA-256 摘要。"""
    return hashlib.sha256(json.dumps(snapshot, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


class MaintenancePreviewError(ValueError):
    """维护预览在派发新版 Node action 前的可恢复前置条件错误。"""

    def __init__(self, code: str, message: str, http_status: int = 409):
        """记录错误码、消息与建议 HTTP 状态。"""
        super().__init__(message)
        self.code, self.message, self.http_status = code, message, http_status


class MaintenancePreviewService:
    """维护预览服务：预览采集、冻结执行选择、审批流转与执行结果落库。"""

    _EXECUTION_PROTOCOLS = {"docker_space": 22, "package_cache": 20}

    @staticmethod
    def _require_node_action_support(node_uuid: str, *, minimum_protocol: int, action_label: str) -> Node:
        """校验节点存在、在线且 Agent 协议版本满足最低要求。

        Raises:
            MaintenancePreviewError: 节点不存在、离线或协议版本不足。
        """
        node = Node.objects.filter(uuid=node_uuid).first()
        if node is None:
            raise MaintenancePreviewError("NODE_NOT_FOUND", "节点不存在", 404)
        if not Node_BaseInfo.objects.filter(node=node, online=True).exists():
            raise MaintenancePreviewError("NODE_OFFLINE", f"节点当前离线，无法{action_label}")
        if node.protocol_version < minimum_protocol:
            raise MaintenancePreviewError(
                "NODE_PROTOCOL_UNSUPPORTED",
                f"节点 Agent 不支持当前{action_label}协议",
            )
        return node

    @classmethod
    def _require_execution_support(cls, preview: NodeMaintenancePreview) -> None:
        """校验预览类型合法且节点支持对应执行协议。

        Raises:
            MaintenancePreviewError: 预览类型非法或节点不满足执行前置条件。
        """
        minimum_protocol = cls._EXECUTION_PROTOCOLS.get(preview.kind)
        if minimum_protocol is None:
            raise MaintenancePreviewError("PREVIEW_KIND_INVALID", "维护预览类型非法")
        cls._require_node_action_support(
            str(preview.node_id),
            minimum_protocol=minimum_protocol,
            action_label="维护预览执行",
        )

    @staticmethod
    def freeze_execution_selection(
        *, preview_id: str, snapshot_sha256: str, resource_ids: tuple[str, ...], allow_volume_deletion: bool = False,
        idempotency_key: str = "",
    ) -> NodeMaintenancePreview:
        """冻结执行资源选择：校验快照、幂等与受保护资源后把预览转入待审批。

        Raises:
            ValueError: 选择非法、预览过期/哈希不符、含受保护资源或包缓存
                选择不满足同管理器全集约束。
        """
        if not resource_ids or len(resource_ids) > 500 or len(set(resource_ids)) != len(resource_ids):
            raise ValueError("维护执行资源选择非法")
        with transaction.atomic():
            preview = NodeMaintenancePreview.objects.select_for_update().filter(preview_id=preview_id).first()
            if preview is None or preview.snapshot_sha256 != snapshot_sha256 or preview.expires_at <= timezone.now():
                raise ValueError("维护预览不存在、已过期或哈希不匹配")
            if preview.status == NodeMaintenancePreview.Status.WAITING_APPROVAL:
                if (
                    idempotency_key
                    and preview.execution_idempotency_key == idempotency_key
                    and set(preview.selected_resource_ids) == set(resource_ids)
                ):
                    return preview
                raise ValueError("维护预览已由其他执行请求冻结")
            if preview.status != NodeMaintenancePreview.Status.READY:
                raise ValueError("维护预览不在可冻结状态")
            # 在改变冻结预览状态前校验实际执行 action 的 Node 能力，避免旧 Agent
            # 遗留一个永远无法审批恢复的 WAITING_APPROVAL 记录。
            MaintenancePreviewService._require_execution_support(preview)
            if preview.kind == "package_cache" and allow_volume_deletion:
                raise ValueError("包缓存预览不支持数据卷删除")
            permitted_types = ("package_cache",) if preview.kind == "package_cache" else ("image", "container", "volume")
            selectable_items = [
                (item.resource_type, item.resource_id)
                for item in preview.items.filter(resource_type__in=permitted_types)
                if (
                    (item.selectable and not item.protected)
                    or (
                        allow_volume_deletion
                        and item.resource_type == "volume"
                        and item.protected
                        and item.protection_reason == "volume_default"
                    )
                )
            ]
            selectable_ids = [resource_id for _resource_type, resource_id in selectable_items]
            if len(selectable_ids) != len(set(selectable_ids)) or set(resource_ids) != set(selectable_ids).intersection(resource_ids):
                raise ValueError("维护执行包含受保护或预览外资源")
            if preview.kind == "package_cache":
                requested = set(resource_ids)
                selected_items = list(preview.items.filter(resource_type="package_cache", resource_id__in=requested, selectable=True, protected=False))
                managers = {str(item.labels.get("package_manager") or "") for item in selected_items if isinstance(item.labels, dict)}
                if len(managers) != 1 or not all(managers):
                    raise ValueError("包缓存执行只能选择同一包管理器")
                manager = next(iter(managers))
                manager_ids = {
                    item.resource_id for item in preview.items.filter(resource_type="package_cache", selectable=True, protected=False)
                    if isinstance(item.labels, dict) and item.labels.get("package_manager") == manager
                }
                if requested != manager_ids:
                    raise ValueError("包缓存执行必须选择该管理器的全部冻结缓存类别")
            preview.selected_resource_ids = list(resource_ids)
            preview.execution_request_id = uuid.uuid4()
            preview.execution_idempotency_key = idempotency_key
            preview.status = NodeMaintenancePreview.Status.WAITING_APPROVAL
            preview.save(update_fields=["selected_resource_ids", "execution_request_id", "execution_idempotency_key", "status"])
            return preview

    @staticmethod
    def request_execution_approval(preview_id: str, *, actor) -> NodeMaintenancePreview:
        """为已冻结的预览提交 guard 审批；直接放行时转入执行中。

        Raises:
            ValueError: 预览不在等待审批状态。
        """
        preview = NodeMaintenancePreview.objects.select_related("node").filter(
            preview_id=preview_id,
            status=NodeMaintenancePreview.Status.WAITING_APPROVAL,
        ).first()
        if preview is None:
            raise ValueError("维护预览不在等待审批状态")
        if preview.approval_request_id is not None:
            return preview
        MaintenancePreviewService._require_execution_support(preview)
        includes_volume = preview.kind == "docker_space" and preview.items.filter(
            resource_type="volume", resource_id__in=preview.selected_resource_ids,
        ).exists()
        from src.apps.core.guard.contracts import (
            ActorKind,
            GuardActor,
            GuardIntent,
            Outcome,
            ScopeRef,
        )
        from src.apps.core.guard.services.entry import GuardEntry

        guard_result = GuardEntry().submit(
            GuardIntent(
                kind_id="node.maintenance.preview_apply",
                payload={
                    "preview_id": str(preview.preview_id),
                    "node_uuid": str(preview.node_id),
                    "snapshot_sha256": preview.snapshot_sha256,
                    "volume_deletion": includes_volume,
                    "execution_request_id": str(preview.execution_request_id),
                },
                scope=ScopeRef(kind="node", id=str(preview.node_id)),
            ),
            GuardActor(kind=ActorKind.USER, user_id=actor.id),
            idempotency_key=f"maintenance-preview:{preview.preview_id}",
        )
        with transaction.atomic():
            locked = NodeMaintenancePreview.objects.select_for_update().filter(
                preview_id=preview_id,
                status=NodeMaintenancePreview.Status.WAITING_APPROVAL,
            ).first()
            if locked is None:
                return preview
            if guard_result.outcome is Outcome.PASS:
                locked.status = NodeMaintenancePreview.Status.EXECUTING
                locked.save(update_fields=["status"])
                transaction.on_commit(
                    lambda pid=str(locked.preview_id): (
                        MaintenancePreviewService.dispatch_approved_execution(pid)
                    )
                )
            else:
                locked.approval_request_id = uuid.UUID(guard_result.guard_id)
                locked.save(update_fields=["approval_request_id"])
            return locked

    @staticmethod
    def cancel(*, preview_id: str, actor, idempotency_key: str = "") -> NodeMaintenancePreview:
        """只取消尚未向 Node 下发破坏性执行的预览。"""
        cancellable = (
            NodeMaintenancePreview.Status.REQUESTED,
            NodeMaintenancePreview.Status.READY,
            NodeMaintenancePreview.Status.WAITING_APPROVAL,
        )
        with transaction.atomic():
            preview = NodeMaintenancePreview.objects.select_for_update().filter(preview_id=preview_id).first()
            if preview is None:
                raise ValueError("维护预览不存在")
            if preview.status == NodeMaintenancePreview.Status.CANCELLED:
                if not idempotency_key or preview.cancellation_idempotency_key == idempotency_key:
                    return preview
                raise ValueError("取消幂等键与已有取消请求不一致")
            if preview.status not in cancellable:
                raise ValueError("维护预览已下发执行或已结束，不能取消")
            preview.status = NodeMaintenancePreview.Status.CANCELLED
            preview.executed_at = timezone.now()
            preview.cancellation_idempotency_key = idempotency_key
            preview.save(update_fields=["status", "executed_at", "cancellation_idempotency_key"])
            transaction.on_commit(lambda: MaintenancePreviewService._audit(str(preview.preview_id), actor.id, "cancelled"))
            return preview

    @staticmethod
    def _audit(preview_id: str, actor_id: int | None, phase: str) -> None:
        """写入维护预览阶段审计记录（幂等键按预览与阶段组合）。"""
        preview = NodeMaintenancePreview.objects.select_related("node").filter(preview_id=preview_id).first()
        if preview is None:
            return
        from src.apps.core.audit.publisher import default_audit_publisher
        default_audit_publisher.write(
            action_id="node_manager.maintenance_preview",
            actor=actor_id,
            node=preview.node,
            target_type="node_maintenance_preview",
            target_id=str(preview.preview_id),
            related_node_uuid=str(preview.node_id),
            content=f"节点维护预览 {phase}: {preview.kind}",
            payload={"phase": phase, "kind": preview.kind, "status": preview.status},
            idempotency_key=f"node-maintenance-preview:{preview.preview_id}:{phase}",
        )

    @staticmethod
    def resume_approved_execution(preview_id: str, approval_request_id: str) -> bool:
        """审批通过后恢复执行：校验审批单匹配且未过期，转入执行中并派发。

        Returns:
            是否成功转入执行中（预览不存在、状态不符或已过期返回 False）。
        """
        with transaction.atomic():
            preview = NodeMaintenancePreview.objects.select_for_update().filter(preview_id=preview_id).first()
            if preview is None or preview.status != NodeMaintenancePreview.Status.WAITING_APPROVAL:
                return False
            if str(preview.approval_request_id or "") != approval_request_id:
                raise ValueError("审批请求与维护预览不匹配")
            if preview.expires_at <= timezone.now():
                preview.status = NodeMaintenancePreview.Status.EXPIRED
                preview.save(update_fields=["status"])
                return False
            preview.status = NodeMaintenancePreview.Status.EXECUTING
            preview.save(update_fields=["status"])
            transaction.on_commit(lambda: MaintenancePreviewService.dispatch_approved_execution(str(preview.preview_id)))
            return True

    @staticmethod
    def resume_parent_approved_execution(preview_id: str) -> NodeMaintenancePreview:
        """由已绑定冻结快照的集群审批恢复执行，不创建节点级并行审批。"""
        with transaction.atomic():
            preview = NodeMaintenancePreview.objects.select_for_update().filter(preview_id=preview_id).first()
            if preview is None or preview.status != NodeMaintenancePreview.Status.WAITING_APPROVAL:
                raise ValueError("维护预览不在等待集群审批状态")
            if preview.approval_request_id is not None or preview.expires_at <= timezone.now():
                if preview.expires_at <= timezone.now():
                    preview.status = NodeMaintenancePreview.Status.EXPIRED
                    preview.save(update_fields=["status"])
                raise ValueError("维护预览不能继承集群审批")
            preview.status = NodeMaintenancePreview.Status.EXECUTING
            preview.save(update_fields=["status"])
            transaction.on_commit(lambda: MaintenancePreviewService.dispatch_approved_execution(str(preview.preview_id)))
            return preview

    @staticmethod
    def dispatch_approved_execution(preview_id: str) -> None:
        """向 Node 派发已审批通过的维护执行；能力不满足或无可用资源时标记失败。"""
        preview = NodeMaintenancePreview.objects.prefetch_related("items").filter(
            preview_id=preview_id,
            status=NodeMaintenancePreview.Status.EXECUTING,
        ).first()
        if preview is None:
            return
        try:
            MaintenancePreviewService._require_execution_support(preview)
        except MaintenancePreviewError as exc:
            NodeMaintenancePreview.objects.filter(
                preview_id=preview.preview_id,
                status=NodeMaintenancePreview.Status.EXECUTING,
            ).update(status=NodeMaintenancePreview.Status.FAILED, error_message=exc.message, executed_at=timezone.now())
            MaintenancePreviewService._audit(str(preview.preview_id), preview.requested_by_id, "dispatch_rejected")
            return
        if preview.kind == "package_cache":
            items = list(preview.items.filter(resource_id__in=preview.selected_resource_ids, resource_type="package_cache", selectable=True, protected=False))
            managers = {str(item.labels.get("package_manager") or "") for item in items if isinstance(item.labels, dict)}
            if not items or len(managers) != 1 or not all(managers):
                NodeMaintenancePreview.objects.filter(preview_id=preview.preview_id, status=NodeMaintenancePreview.Status.EXECUTING).update(status=NodeMaintenancePreview.Status.FAILED, error_message="包缓存执行必须选择同一包管理器的冻结缓存", executed_at=timezone.now())
                return
            resp = default_system_operation_rpc.execute_package_cache(
                str(preview.node_id),
                request_id=str(preview.execution_request_id),
                preview_id=str(preview.preview_id),
                snapshot_sha256=preview.snapshot_sha256,
                package_manager=managers.pop(),
                actor_user_id=preview.requested_by_id,
            )
            MaintenancePreviewService.handle_package_cache_execution_result(
                str(preview.node_id),
                {
                    "request_id": resp.request_id,
                    "preview_id": resp.preview_id,
                    "snapshot_sha256": resp.snapshot_sha256,
                    "ok": bool(resp.ok),
                    "result": _pkg_cache_exec_result_to_dict(resp.result),
                    "error_code": resp.error_code,
                    "error": resp.error,
                },
            )
            return
        allowed_items = {
            item.resource_id: item
            for item in preview.items.filter(resource_id__in=preview.selected_resource_ids, resource_type__in=("image", "container", "volume"))
            if (
                item.selectable and not item.protected
                or (
                    item.resource_type == "volume"
                    and item.protected
                    and item.protection_reason == "volume_default"
                )
            )
        }
        targets = [
            {
                "resource_type": allowed_items[resource_id].resource_type,
                "resource_id": resource_id,
                "labels": allowed_items[resource_id].labels if isinstance(allowed_items[resource_id].labels, dict) else {},
            }
            for resource_id in preview.selected_resource_ids
            if resource_id in allowed_items
        ]
        if not targets:
            NodeMaintenancePreview.objects.filter(
                preview_id=preview.preview_id,
                status=NodeMaintenancePreview.Status.EXECUTING,
            ).update(
                status=NodeMaintenancePreview.Status.FAILED,
                error_message="冻结的维护预览不包含可执行资源",
                executed_at=timezone.now(),
            )
            return
        resp_exec = default_system_operation_rpc.preview_maintenance_execute(
            str(preview.node_id),
            request_id=str(preview.execution_request_id),
            preview_id=str(preview.preview_id),
            snapshot_sha256=preview.snapshot_sha256,
            targets=targets,
            actor_user_id=preview.requested_by_id,
        )
        MaintenancePreviewService.handle_execution_result(
            str(preview.node_id),
            {
                "request_id": resp_exec.request_id,
                "preview_id": resp_exec.preview_id,
                "snapshot_sha256": resp_exec.snapshot_sha256,
                "ok": bool(resp_exec.ok),
                "result": _docker_exec_result_to_dict(resp_exec.result),
                "error_code": resp_exec.error_code,
                "error": resp_exec.error,
            },
        )
    @staticmethod
    def request_docker_preview(*, node_uuid: str, actor, idempotency_key: str = "") -> NodeMaintenancePreview:
        """创建 Docker 空间维护预览并向节点派发采集请求。

        Raises:
            MaintenancePreviewError: 节点不存在或离线。
        """
        request_id = uuid.uuid4()
        with transaction.atomic():
            node = Node.objects.select_for_update().filter(uuid=node_uuid).first()
            if node is None:
                raise MaintenancePreviewError("NODE_NOT_FOUND", "节点不存在", 404)
            if not Node_BaseInfo.objects.filter(node=node, online=True).exists():
                raise MaintenancePreviewError("NODE_OFFLINE", "节点当前离线，无法采集 Docker 维护预览")
            if idempotency_key:
                existing = NodeMaintenancePreview.objects.filter(
                    node=node, requested_by=actor, kind="docker_space", idempotency_key=idempotency_key,
                ).first()
                if existing is not None:
                    return existing
            preview = NodeMaintenancePreview.objects.create(
                node=node, requested_by=actor, request_id=request_id, idempotency_key=idempotency_key,
                expires_at=timezone.now() + timedelta(minutes=15),
            )
            actor_id = getattr(actor, "pk", None)

            def _fetch_docker_preview() -> None:
                """事务提交后向节点派发 Docker df 采集并处理回包。"""
                res = default_docker_rpc.dispatch_action(
                    node_uuid, "system", "df", {"request_id": str(request_id)}, actor_user_id=actor_id,
                )
                MaintenancePreviewService.handle_docker_result(node_uuid, res)

            transaction.on_commit(_fetch_docker_preview)
        return preview

    @staticmethod
    def request_package_cache_preview(*, node_uuid: str, actor, idempotency_key: str = "") -> NodeMaintenancePreview:
        """创建包缓存维护预览并向节点派发采集请求。

        Raises:
            MaintenancePreviewError: 节点不存在、离线或协议版本不足。
        """
        request_id = uuid.uuid4()
        with transaction.atomic():
            node = Node.objects.select_for_update().filter(uuid=node_uuid).first()
            if node is None:
                raise MaintenancePreviewError("NODE_NOT_FOUND", "节点不存在", 404)
            if idempotency_key:
                existing = NodeMaintenancePreview.objects.filter(
                    node=node, requested_by=actor, kind="package_cache", idempotency_key=idempotency_key,
                ).first()
                if existing is not None:
                    return existing
            MaintenancePreviewService._require_node_action_support(
                node_uuid,
                minimum_protocol=19,
                action_label="包缓存预览",
            )
            preview = NodeMaintenancePreview.objects.create(
                node=node,
                requested_by=actor,
                request_id=request_id,
                idempotency_key=idempotency_key,
                kind="package_cache",
                expires_at=timezone.now() + timedelta(minutes=15),
            )
            actor_id = getattr(actor, "pk", None)

            def _fetch_pkg_cache_preview() -> None:
                """事务提交后向节点派发包缓存预览采集并处理回包。"""
                resp = default_system_operation_rpc.preview_package_cache(
                    node_uuid, request_id=str(request_id), actor_user_id=actor_id,
                )
                MaintenancePreviewService.handle_package_cache_preview_result(
                    node_uuid,
                    {
                        "request_id": resp.request_id,
                        "ok": bool(resp.ok),
                        "result": _pkg_cache_preview_result_to_dict(resp.result),
                        "error_code": resp.error_code,
                        "error": resp.error,
                    },
                )

            transaction.on_commit(_fetch_pkg_cache_preview)
        return preview

    @staticmethod
    def handle_package_cache_preview_result(node_uuid: str, data: dict[str, Any]) -> None:
        """校验包缓存预览回包结构并把条目落库；非法回包静默忽略。"""
        preview = NodeMaintenancePreview.objects.filter(
            node_id=node_uuid,
            request_id=data.get("request_id"),
            kind="package_cache",
            status=NodeMaintenancePreview.Status.REQUESTED,
        ).first()
        if preview is None:
            return
        if not data.get("ok"):
            preview.status = NodeMaintenancePreview.Status.FAILED
            preview.error_message = str(data.get("error") or data.get("error_code") or "包缓存预览采集失败")[:1024]
            preview.save(update_fields=["status", "error_message"])
            return
        result = data.get("result")
        if not isinstance(result, dict) or set(result) != {"platform", "sources", "estimated_reclaimable_bytes"}:
            return
        raw_sources = result.get("sources")
        estimated = result.get("estimated_reclaimable_bytes")
        if not isinstance(raw_sources, list) or len(raw_sources) > 32 or isinstance(estimated, bool) or not isinstance(estimated, int) or estimated < 0:
            return
        items: list[dict[str, object]] = []
        source_ids: set[str] = set()
        for source in raw_sources:
            if not isinstance(source, dict) or set(source) != {"source_id", "package_manager", "category", "size_bytes", "truncated"}:
                return
            source_id = str(source.get("source_id") or "")
            manager = str(source.get("package_manager") or "")
            category = str(source.get("category") or "")
            size_bytes = source.get("size_bytes")
            truncated = source.get("truncated")
            if (not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", source_id) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,32}", manager)
                    or category not in {"download", "metadata"} or isinstance(size_bytes, bool) or not isinstance(size_bytes, int)
                    or size_bytes < 0 or not isinstance(truncated, bool) or source_id in source_ids):
                return
            source_ids.add(source_id)
            items.append({
                "resource_type": "package_cache",
                "resource_id": source_id,
                "size_bytes": size_bytes,
                "reclaimable_bytes": size_bytes,
                "labels": {"package_manager": manager, "category": category},
                "resource_snapshot": {"truncated": truncated},
                "protected": False,
                "protection_reason": "",
                "selectable": True,
            })
        snapshot = {
            "platform": str(result.get("platform") or "")[:32],
            "estimated_reclaimable_bytes": estimated,
            "sources": [{
                "source_id": item["resource_id"],
                "package_manager": item["labels"]["package_manager"],
                "category": item["labels"]["category"],
                "size_bytes": item["size_bytes"],
                "truncated": bool(item["resource_snapshot"]["truncated"]),
            } for item in items],
        }
        if sum(int(item["reclaimable_bytes"]) for item in items) != estimated:
            return
        preview.status = NodeMaintenancePreview.Status.READY
        preview.snapshot = snapshot
        preview.snapshot_sha256 = snapshot_sha256(snapshot)
        preview.save(update_fields=["status", "snapshot", "snapshot_sha256"])
        MaintenancePreviewItem.objects.bulk_create([MaintenancePreviewItem(preview=preview, **item) for item in items], ignore_conflicts=True)

    @staticmethod
    def handle_package_cache_execution_result(node_uuid: str, data: dict[str, Any]) -> None:
        """校验包缓存执行回包与冻结快照一致后落库执行结果。"""
        with transaction.atomic():
            preview = NodeMaintenancePreview.objects.select_for_update().prefetch_related("items").filter(
                node_id=node_uuid,
                preview_id=data.get("preview_id"),
                execution_request_id=data.get("request_id"),
                snapshot_sha256=data.get("snapshot_sha256"),
                kind="package_cache",
                status=NodeMaintenancePreview.Status.EXECUTING,
            ).first()
            if preview is None:
                return
            if not data.get("ok"):
                preview.status = NodeMaintenancePreview.Status.FAILED
                preview.error_message = str(data.get("error") or data.get("error_code") or "包缓存执行失败")[:1024]
            else:
                result = data.get("result")
                expected_fields = {
                    "actual_freed_bytes", "before_reclaimable_bytes", "after_reclaimable_bytes", "package_manager",
                }
                selected_managers = {
                    str(item.labels.get("package_manager") or "")
                    for item in preview.items.all()
                    if item.resource_type == "package_cache"
                    and item.resource_id in preview.selected_resource_ids
                    and item.selectable
                    and not item.protected
                    and isinstance(item.labels, dict)
                }
                snapshot_total = preview.snapshot.get("estimated_reclaimable_bytes") if isinstance(preview.snapshot, dict) else None
                valid = (
                    isinstance(result, dict)
                    and set(result) == expected_fields
                    and len(selected_managers) == 1
                    and isinstance(snapshot_total, int)
                    and not isinstance(snapshot_total, bool)
                )
                if valid:
                    freed = result.get("actual_freed_bytes")
                    before = result.get("before_reclaimable_bytes")
                    after = result.get("after_reclaimable_bytes")
                    manager = result.get("package_manager")
                    valid = (
                        all(isinstance(value, int) and not isinstance(value, bool) and value >= 0 for value in (freed, before, after))
                        and isinstance(manager, str)
                        and manager == next(iter(selected_managers))
                        and before == snapshot_total
                        and after <= before
                        and freed == before - after
                    )
                if valid:
                    preview.status = NodeMaintenancePreview.Status.EXECUTED
                    preview.execution_result = {
                        "actual_freed_bytes": freed,
                        "before_reclaimable_bytes": before,
                        "after_reclaimable_bytes": after,
                        "package_manager": manager,
                    }
                else:
                    preview.status = NodeMaintenancePreview.Status.FAILED
                    preview.error_message = "包缓存执行结果非法或与冻结预览不一致"
            preview.executed_at = timezone.now()
            preview.save(update_fields=["status", "error_message", "execution_result", "executed_at"])

    @staticmethod
    def handle_docker_result(node_uuid: str, data: dict[str, Any]) -> None:
        """处理 Docker df 采集回包：成功时归一化落库，失败时标记预览失败。"""
        try:
            request_id = uuid.UUID(str(data.get("request_id") or ""))
        except (TypeError, ValueError, AttributeError):
            return
        preview = NodeMaintenancePreview.objects.filter(node_id=node_uuid, request_id=request_id, status=NodeMaintenancePreview.Status.REQUESTED).first()
        if preview is None:
            return
        if not data.get("ok"):
            preview.status = NodeMaintenancePreview.Status.FAILED
            preview.error_message = str(data.get("error") or "Docker 预览采集失败")[:1024]
        else:
            snapshot = normalize_docker_df(data.get("data"), node_uuid=node_uuid)
            preview.status = NodeMaintenancePreview.Status.READY
            preview.snapshot = snapshot
            preview.snapshot_sha256 = snapshot_sha256(snapshot)
        preview.save(update_fields=["status", "snapshot", "snapshot_sha256", "error_message"])
        if preview.status == NodeMaintenancePreview.Status.READY:
            MaintenancePreviewItem.objects.bulk_create([
                MaintenancePreviewItem(preview=preview, **item) for item in snapshot["items"]
            ], ignore_conflicts=True)

    @staticmethod
    def handle_execution_result(node_uuid: str, data: dict[str, Any]) -> None:
        """仅接受专用 action 的有界执行摘要，按冻结请求精确落库。"""
        request_id = str(data.get("request_id") or "")
        preview_id = str(data.get("preview_id") or "")
        snapshot_hash = str(data.get("snapshot_sha256") or "")
        if not all((request_id, preview_id, snapshot_hash)):
            return
        with transaction.atomic():
            preview = NodeMaintenancePreview.objects.select_for_update().filter(
                node_id=node_uuid,
                preview_id=preview_id,
                execution_request_id=request_id,
                snapshot_sha256=snapshot_hash,
                status=NodeMaintenancePreview.Status.EXECUTING,
            ).prefetch_related("items").first()
            if preview is None:
                return

            def fail_invalid_result(message: str) -> None:
                """把预览标记为失败并记录截断后的错误消息。"""
                preview.status = NodeMaintenancePreview.Status.FAILED
                preview.error_message = message[:1024]
                preview.executed_at = timezone.now()
                preview.save(update_fields=["status", "error_message", "executed_at"])

            if not data.get("ok"):
                preview.status = NodeMaintenancePreview.Status.FAILED
                preview.error_message = str(data.get("error") or data.get("error_code") or "节点维护执行失败")[:1024]
                preview.execution_result = {"items": [], "actual_freed_bytes": 0}
                preview.executed_at = timezone.now()
                preview.save(update_fields=["status", "error_message", "execution_result", "executed_at"])
                return
            result = data.get("result")
            if not isinstance(result, dict) or set(result) - {"items", "actual_freed_bytes", "before_disk", "after_disk"}:
                fail_invalid_result("节点维护执行结果格式非法")
                return
            items = result.get("items")
            freed = result.get("actual_freed_bytes")
            if not isinstance(items, list) or len(items) > 500 or isinstance(freed, bool) or not isinstance(freed, int) or freed < 0:
                fail_invalid_result("节点维护执行结果超出限制")
                return
            selected = {
                (item.resource_type, item.resource_id)
                for item in preview.items.all()
                if item.resource_id in preview.selected_resource_ids
                and item.resource_type in {"image", "container", "volume"}
                and (
                    item.selectable and not item.protected
                    or item.resource_type == "volume" and item.protected and item.protection_reason == "volume_default"
                )
            }
            normalized: list[dict[str, object]] = []
            returned: set[tuple[str, str]] = set()
            for item in items:
                if not isinstance(item, dict) or set(item) - {"resource_type", "resource_id", "status", "reason"}:
                    fail_invalid_result("节点维护执行条目格式非法")
                    return
                resource_type, resource_id, status = item.get("resource_type"), item.get("resource_id"), item.get("status")
                if resource_type not in {"image", "container", "volume"} or not isinstance(resource_id, str) or len(resource_id) > 256 or status not in {"removed", "skipped", "failed"}:
                    fail_invalid_result("节点维护执行条目非法")
                    return
                key = (resource_type, resource_id)
                if key not in selected or key in returned:
                    fail_invalid_result("节点维护执行条目不属于冻结预览")
                    return
                returned.add(key)
                normalized.append({
                    "resource_type": resource_type,
                    "resource_id": resource_id,
                    "status": status,
                    "reason": str(item.get("reason") or "")[:512],
                })
            if returned != selected:
                fail_invalid_result("节点维护执行结果未覆盖冻结预览")
                return
            failed = any(item["status"] == "failed" for item in normalized)
            preview.status = NodeMaintenancePreview.Status.FAILED if failed else NodeMaintenancePreview.Status.EXECUTED
            def disk_summary(value: object) -> dict[str, int]:
                """提取磁盘摘要中的白名单非负整数字段。"""
                if not isinstance(value, dict):
                    return {}
                return {
                    key: item
                    for key, item in value.items()
                    if key in {"layers_size", "images_size", "containers_size", "volumes_size"}
                    and isinstance(item, int)
                    and not isinstance(item, bool)
                    and item >= 0
                }

            preview.execution_result = {
                "items": normalized,
                "actual_freed_bytes": freed,
                "before_disk": disk_summary(result.get("before_disk")),
                "after_disk": disk_summary(result.get("after_disk")),
            }
            preview.executed_at = timezone.now()
            preview.save(update_fields=["status", "execution_result", "executed_at"])

    @staticmethod
    def expire_due() -> int:
        """把已到期且仍在请求/就绪状态的预览批量标记为过期，返回影响行数。"""
        return NodeMaintenancePreview.objects.filter(
            status__in=(NodeMaintenancePreview.Status.REQUESTED, NodeMaintenancePreview.Status.READY),
            expires_at__lte=timezone.now(),
        ).update(status=NodeMaintenancePreview.Status.EXPIRED)
