"""节点系统日志查询的落库、RPC 派发、回执处理与过期回收。"""
from __future__ import annotations

import re
import uuid
from dataclasses import dataclass
from datetime import timedelta

from django.db import transaction
from django.utils import timezone

from src.apps.node_manager.models import Node, Node_BaseInfo, NodeLogExport
from src.apps.node_manager.rpc import default_diagnostics_rpc
from src.apps.node_manager.services.node_retention import system_log_retention_hours


IDEMPOTENCY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{7,95}$")
SERVICE_RE = re.compile(r"^[A-Za-z0-9_.@-]{1,128}$")


class SystemLogError(Exception):
    """系统日志查询失败时抛出，携带错误码、消息与 HTTP 状态码。"""

    def __init__(self, code: str, message: str, http_status: int = 400):
        """初始化错误码、消息与 HTTP 状态码。"""
        super().__init__(message); self.code, self.message, self.http_status = code, message, http_status


@dataclass(frozen=True)
class SystemLogRequest:
    """一次系统日志查询的冻结请求参数。"""

    node_uuid: str; source: str; since_minutes: int; limit: int; service_id: str; contains: str; idempotency_key: str; severity: str = ""


def export_to_dict(item: NodeLogExport) -> dict[str, object]:
    """将日志导出记录模型转换为响应 dict。"""
    return {"export_id": str(item.export_id), "node_uuid": str(item.node_id), "status": item.status, "source": item.source, "service_id": item.service_id, "contains": item.contains, "severity": item.severity, "since_minutes": item.since_minutes, "limit": item.limit, "result": item.result, "error_code": item.error_code, "error_message": item.error_message, "expires_at": item.expires_at, "completed_at": item.completed_at}


class NodeSystemLogService:
    """节点系统日志查询的编排服务。"""

    @classmethod
    def create(cls, request: SystemLogRequest, *, actor) -> NodeLogExport:
        """校验并创建日志查询记录，按幂等键去重，事务提交后派发。

        Args:
            request: 日志查询请求参数。
            actor: 操作者用户。

        Returns:
            创建或复用的 NodeLogExport 实例。

        Raises:
            SystemLogError: 请求非法、节点不存在、离线或协议不支持时抛出。
        """
        if request.source not in {"system", "kernel", "agent", "service"} or request.severity not in {"", "debug", "info", "warning", "error", "critical"} or not 1 <= request.since_minutes <= 1440 or not 1 <= request.limit <= 1000 or not IDEMPOTENCY_RE.fullmatch(request.idempotency_key) or len(request.contains) > 128 or (request.source == "service" and not SERVICE_RE.fullmatch(request.service_id)):
            raise SystemLogError("SYSTEM_LOG_REQUEST_INVALID", "日志查询请求非法")
        with transaction.atomic():
            node = Node.objects.select_for_update().filter(uuid=request.node_uuid).first()
            if node is None: raise SystemLogError("NODE_NOT_FOUND", "节点不存在", 404)
            if not Node_BaseInfo.objects.filter(node=node, online=True).exists(): raise SystemLogError("NODE_OFFLINE", "节点当前离线，无法查询日志", 409)
            if node.protocol_version < 24:
                raise SystemLogError("NODE_PROTOCOL_UNSUPPORTED", "节点 Agent 不支持当前结构化日志等级协议", 409)
            existing = NodeLogExport.objects.filter(
                node=node, requested_by=actor, idempotency_key=request.idempotency_key,
            ).first()
            if existing is not None:
                existing_snapshot = (
                    existing.source, existing.since_minutes, existing.limit,
                    existing.service_id, existing.contains, existing.severity,
                )
                request_snapshot = (
                    request.source, request.since_minutes, request.limit,
                    request.service_id, request.contains, request.severity,
                )
                if existing_snapshot != request_snapshot:
                    raise SystemLogError("IDEMPOTENCY_KEY_CONFLICT", "幂等键已用于不同的日志查询请求", 409)
                return existing
            item = NodeLogExport.objects.create(node=node, requested_by=actor, request_id=uuid.uuid4(), idempotency_key=request.idempotency_key, source=request.source, service_id=request.service_id, contains=request.contains, severity=request.severity, since_minutes=request.since_minutes, limit=request.limit, expires_at=timezone.now() + timedelta(hours=system_log_retention_hours()))
            transaction.on_commit(lambda: cls.dispatch(str(item.export_id)))
            transaction.on_commit(lambda: cls._audit(str(item.export_id), "submitted"))
        return item

    @staticmethod
    def _audit(export_id: str, phase: str) -> None:
        """写入日志查询的审计记录（事务提交后调用）。"""
        item = NodeLogExport.objects.select_related("node").filter(export_id=export_id).first()
        if item is None: return
        from src.apps.core.audit.publisher import default_audit_publisher
        default_audit_publisher.write(action_id="node_manager.system_log_query", actor=item.requested_by_id, node=item.node, target_type="node_log_export", target_id=str(item.export_id), related_node_uuid=str(item.node_id), content=f"节点系统日志 {phase}: {item.source}; 结果: {item.status}", payload={"source": item.source, "severity": item.severity, "status": item.status, "truncated": bool(item.result.get("truncated"))}, idempotency_key=f"node-system-log:{item.export_id}:{phase}:{item.status}")

    @classmethod
    def dispatch(cls, export_id: str) -> None:
        """派发日志查询到节点；下发失败时置 failed 而不是留在 running。"""
        with transaction.atomic():
            item = NodeLogExport.objects.select_for_update().filter(export_id=export_id, status="pending").first()
            if item is None: return
            item.status = "running"; item.save(update_fields=["status"])
        try:
            res = default_diagnostics_rpc.query_system_logs(
                str(item.node_id),
                request_id=str(item.request_id),
                source=item.source,
                since_minutes=item.since_minutes,
                limit=item.limit,
                service_id=item.service_id,
                contains=item.contains,
                severity=item.severity,
                actor_user_id=item.requested_by_id,
            )
            cls.handle_result(str(item.node_id), res)
        except Exception:
            NodeLogExport.objects.filter(export_id=export_id, status="running").update(status="failed", completed_at=timezone.now(), error_code="DISPATCH_FAILED", error_message="日志查询下发失败")

    @classmethod
    def handle_result(cls, node_uuid: str, data: dict) -> None:
        """接收节点回执并校验结果格式，推进日志导出状态机。"""
        with transaction.atomic():
            item = NodeLogExport.objects.select_for_update().filter(node_id=node_uuid, request_id=data.get("request_id"), status="running").first()
            if item is None: return
            item.completed_at = timezone.now()
            if data.get("ok") and isinstance(data.get("result"), dict):
                result = data["result"]
                entries = result.get("entries")
                valid_entries = (
                    isinstance(entries, list)
                    and len(entries) <= item.limit
                    and all(isinstance(line, str) and len(line) <= 4096 for line in entries)
                    and sum(len(line.encode("utf-8", errors="replace")) for line in entries) <= 256 * 1024
                )
                if (
                    set(result) != {"source", "entries", "truncated"}
                    or result.get("source") != item.source
                    or not valid_entries
                    or not isinstance(result.get("truncated"), bool)
                ):
                    item.status, item.error_code, item.error_message = "failed", "INVALID_NODE_RESULT", "节点日志结果格式非法"
                else:
                    item.status, item.result = "succeeded", {"source": result["source"], "entries": entries, "truncated": result["truncated"]}
            else:
                item.status, item.error_code, item.error_message = "failed", str(data.get("error_code") or "SYSTEM_LOG_QUERY_FAILED")[:64], str(data.get("error") or "日志查询失败")[:512]
            item.save(update_fields=["status", "result", "error_code", "error_message", "completed_at"])
            transaction.on_commit(lambda: cls._audit(str(item.export_id), "completed"))

    @classmethod
    def expire_due(cls) -> int:
        """受限日志只保留 24 小时；过期时移除返回内容，保留最小审计事实。"""
        return NodeLogExport.objects.filter(
            status=NodeLogExport.Status.SUCCEEDED,
            expires_at__lte=timezone.now(),
        ).update(
            status=NodeLogExport.Status.EXPIRED,
            result={},
            error_code="",
            error_message="",
        )
