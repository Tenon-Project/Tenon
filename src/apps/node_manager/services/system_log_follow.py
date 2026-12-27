"""受限系统日志跟随会话：状态持久化，日志正文仅转发到会话 SSE。"""
from __future__ import annotations

import re
import uuid
from dataclasses import dataclass
from datetime import timedelta

from django.db import transaction
from django.utils import timezone

from src.apps.node_manager.models import Node, NodeLogFollowSession, Node_BaseInfo
from src.apps.workers.task_queue import TaskQueue


_IDEMPOTENCY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{7,95}$")
_SERVICE_RE = re.compile(r"^[A-Za-z0-9_.@-]{1,128}$")
_MAX_ENTRIES = 1000
_MAX_OUTPUT_BYTES = 256 * 1024
_PUBLIC_FOLLOW_ERRORS = {
    "OUTPUT_LIMIT_EXCEEDED": "日志跟随输出超过限制",
    "DISPATCH_FAILED": "日志跟随下发失败",
    "STOP_DISPATCH_FAILED": "日志跟随停止下发失败",
    "FOLLOW_EXPIRED": "日志跟随会话已过期",
}


def _public_follow_error(error_code: object, error_message: object) -> tuple[str, str]:
    """将 Node 可控的错误文本隔离在持久化/审计边界之外。

    Node 返回的 ``error`` 可能包含服务名、路径或上游诊断；用户 API/SSE
    仅提供稳定错误码和白名单文案。原始文本仍留在受限的会话记录中供运维审计。
    """

    code = error_code if isinstance(error_code, str) else ""
    if not code and not error_message:
        return "", ""
    message = _PUBLIC_FOLLOW_ERRORS.get(code)
    if message is not None:
        return code, message
    return "SYSTEM_LOG_FOLLOW_FAILED", "日志跟随失败，请稍后重试"


class SystemLogFollowError(Exception):
    """日志跟随会话的可恢复错误，携带错误码、文案与建议 HTTP 状态。"""

    def __init__(self, code: str, message: str, http_status: int = 400):
        """记录错误码、消息与建议 HTTP 状态。"""
        super().__init__(message)
        self.code, self.message, self.http_status = code, message, http_status


@dataclass(frozen=True)
class SystemLogFollowRequest:
    """系统日志跟随请求的不可变输入。"""

    node_uuid: str
    source: str
    service_id: str
    contains: str
    max_seconds: int
    idempotency_key: str


def follow_to_dict(item: NodeLogFollowSession) -> dict[str, object]:
    """把日志跟随会话序列化为响应字典，错误信息经白名单脱敏。"""
    error_code, error_message = _public_follow_error(item.error_code, item.error_message)
    return {
        "follow_id": str(item.follow_id), "node_uuid": str(item.node_id), "status": item.status,
        "source": item.source, "service_id": item.service_id, "contains": item.contains,
        "max_seconds": item.max_seconds, "entry_count": item.entry_count, "output_bytes": item.output_bytes,
        "last_sequence": item.last_sequence, "error_code": error_code, "error_message": error_message,
        "created_at": item.created_at, "started_at": item.started_at, "completed_at": item.completed_at,
        "expires_at": item.expires_at,
    }


class NodeSystemLogFollowService:
    """节点系统日志实时跟随服务：会话创建、下发、回包处理与过期回收。"""

    @classmethod
    def create(cls, request: SystemLogFollowRequest, *, actor) -> NodeLogFollowSession:
        """校验请求合法性并创建日志跟随会话（幂等键复用已有会话）。

        Raises:
            SystemLogFollowError: 请求非法、节点不存在、离线、协议不支持或幂等键冲突。
        """
        if (
            request.source not in {"system", "kernel", "agent", "service"}
            or not 30 <= request.max_seconds <= 600
            or not _IDEMPOTENCY_RE.fullmatch(request.idempotency_key)
            or len(request.contains) > 128
            or any(ord(char) < 32 and char not in "\t" for char in request.contains)
            or (request.source == "service" and not _SERVICE_RE.fullmatch(request.service_id))
            or (request.source != "service" and request.service_id)
        ):
            raise SystemLogFollowError("SYSTEM_LOG_FOLLOW_REQUEST_INVALID", "日志跟随请求非法")
        with transaction.atomic():
            node = Node.objects.select_for_update().filter(uuid=request.node_uuid).first()
            if node is None:
                raise SystemLogFollowError("NODE_NOT_FOUND", "节点不存在", 404)
            if not Node_BaseInfo.objects.filter(node=node, online=True).exists():
                raise SystemLogFollowError("NODE_OFFLINE", "节点当前离线，无法跟随日志", 409)
            if node.protocol_version < 21:
                raise SystemLogFollowError("NODE_PROTOCOL_UNSUPPORTED", "节点 Agent 不支持当前系统日志跟随协议", 409)
            existing = NodeLogFollowSession.objects.filter(node=node, requested_by=actor, idempotency_key=request.idempotency_key).first()
            if existing is not None:
                existing_snapshot = (
                    existing.source, existing.service_id, existing.contains, existing.max_seconds,
                )
                request_snapshot = (
                    request.source, request.service_id, request.contains, request.max_seconds,
                )
                if existing_snapshot != request_snapshot:
                    raise SystemLogFollowError("IDEMPOTENCY_KEY_CONFLICT", "幂等键已用于不同的日志跟随请求", 409)
                return existing
            item = NodeLogFollowSession.objects.create(
                node=node, requested_by=actor, request_id=uuid.uuid4(), idempotency_key=request.idempotency_key,
                source=request.source, service_id=request.service_id, contains=request.contains,
                max_seconds=request.max_seconds, expires_at=timezone.now() + timedelta(seconds=request.max_seconds + 60),
            )
            transaction.on_commit(lambda: cls.dispatch_start(str(item.follow_id)))
            transaction.on_commit(lambda: cls._audit(str(item.follow_id), "submitted"))
            return item

    @classmethod
    def dispatch_start(cls, follow_id: str) -> None:
        """把已提交会话的流式下发任务入队；入队失败时标记会话失败。"""
        with transaction.atomic():
            item = NodeLogFollowSession.objects.select_for_update().filter(follow_id=follow_id, status=NodeLogFollowSession.Status.REQUESTED).first()
            if item is None:
                return
        try:
            TaskQueue.enqueue("default", "node_manager.system_log_follow_stream", {"follow_id": str(follow_id)})
        except Exception:
            cls._complete(follow_id, status=NodeLogFollowSession.Status.FAILED, error_code="DISPATCH_FAILED", error_message="日志跟随下发失败")

    @classmethod
    def stop(cls, *, follow_id: str) -> NodeLogFollowSession:
        """请求停止日志跟随：转入 STOPPING 并在提交后派发停止。

        Raises:
            SystemLogFollowError: 会话不存在。
        """
        with transaction.atomic():
            item = NodeLogFollowSession.objects.select_for_update().filter(follow_id=follow_id).first()
            if item is None:
                raise SystemLogFollowError("SYSTEM_LOG_FOLLOW_NOT_FOUND", "日志跟随会话不存在", 404)
            if item.status in {NodeLogFollowSession.Status.STOPPED, NodeLogFollowSession.Status.COMPLETED, NodeLogFollowSession.Status.FAILED, NodeLogFollowSession.Status.EXPIRED}:
                return item
            item.status = NodeLogFollowSession.Status.STOPPING
            item.save(update_fields=["status"])
            transaction.on_commit(lambda: cls.dispatch_stop(str(item.follow_id)))
            transaction.on_commit(lambda: cls._audit(str(item.follow_id), "stop_requested"))
            return item

    @classmethod
    def dispatch_stop(cls, follow_id: str) -> None:
        """停止派发入口：实际终止由 Worker 消费端按 STOPPING 状态逐帧判定。"""
        item = NodeLogFollowSession.objects.filter(follow_id=follow_id, status=NodeLogFollowSession.Status.STOPPING).first()
        if item is None:
            return
        # gRPC Server-Stream Worker 消费端每帧检查数据库状态（status=STOPPING 即优雅终止流）。
        return

    @classmethod
    def handle_started(cls, node_uuid: str, data: dict) -> None:
        """处理节点「跟随已开始」回包：置为 RUNNING 并推送状态事件。"""
        request_id = data.get("request_id")
        with transaction.atomic():
            item = NodeLogFollowSession.objects.select_for_update().filter(node_id=node_uuid, request_id=request_id, status=NodeLogFollowSession.Status.REQUESTED).first()
            if item is None:
                return
            item.status, item.started_at = NodeLogFollowSession.Status.RUNNING, timezone.now()
            item.save(update_fields=["status", "started_at"])
            transaction.on_commit(lambda: cls._publish_status(str(item.follow_id), "started"))
            transaction.on_commit(lambda: cls._audit(str(item.follow_id), "started"))

    @classmethod
    def handle_entry(cls, node_uuid: str, data: dict) -> None:
        """处理单条日志回包：按序号去重计数，超限自动停止并推送条目事件。"""
        request_id, sequence, entry = data.get("request_id"), data.get("sequence"), data.get("entry")
        if not isinstance(sequence, int) or isinstance(sequence, bool) or not isinstance(entry, str) or len(entry) > 4096:
            return
        size = len(entry.encode("utf-8", errors="replace"))
        with transaction.atomic():
            item = NodeLogFollowSession.objects.select_for_update().filter(node_id=node_uuid, request_id=request_id, status=NodeLogFollowSession.Status.RUNNING).first()
            if item is None or sequence != item.last_sequence + 1:
                return
            if item.entry_count >= _MAX_ENTRIES or item.output_bytes + size > _MAX_OUTPUT_BYTES:
                item.status, item.error_code, item.error_message = NodeLogFollowSession.Status.STOPPING, "OUTPUT_LIMIT_EXCEEDED", "日志跟随输出超过限制"
                item.save(update_fields=["status", "error_code", "error_message"])
                transaction.on_commit(lambda: cls.dispatch_stop(str(item.follow_id)))
                transaction.on_commit(lambda: cls._publish_status(str(item.follow_id), "stopping"))
                return
            item.last_sequence, item.entry_count, item.output_bytes = sequence, item.entry_count + 1, item.output_bytes + size
            item.save(update_fields=["last_sequence", "entry_count", "output_bytes"])
            transaction.on_commit(lambda: cls._publish_entry(str(item.follow_id), sequence, entry))

    @classmethod
    def handle_result(cls, node_uuid: str, data: dict) -> None:
        """处理节点跟随终态回包（stopped/completed/failed），超限会话强制记失败。"""
        request_id, status = data.get("request_id"), data.get("status")
        if status not in {"stopped", "completed", "failed"}:
            return
        item = NodeLogFollowSession.objects.filter(node_id=node_uuid, request_id=request_id).first()
        if item is None:
            return
        final_status = {"stopped": NodeLogFollowSession.Status.STOPPED, "completed": NodeLogFollowSession.Status.COMPLETED, "failed": NodeLogFollowSession.Status.FAILED}[status]
        error_code = str(data.get("error_code") or "")[:64]
        error_message = str(data.get("error") or "")[:512]
        if item.error_code == "OUTPUT_LIMIT_EXCEEDED":
            final_status = NodeLogFollowSession.Status.FAILED
            error_code, error_message = item.error_code, item.error_message
        cls._complete(str(item.follow_id), status=final_status, error_code=error_code, error_message=error_message)

    @classmethod
    def _complete(cls, follow_id: str, *, status: str, error_code: str = "", error_message: str = "") -> None:
        """把会话收口到终态并推送状态事件、写审计；已是终态则忽略。"""
        with transaction.atomic():
            item = NodeLogFollowSession.objects.select_for_update().filter(follow_id=follow_id).first()
            if item is None or item.status in {NodeLogFollowSession.Status.STOPPED, NodeLogFollowSession.Status.COMPLETED, NodeLogFollowSession.Status.FAILED, NodeLogFollowSession.Status.EXPIRED}:
                return
            item.status, item.error_code, item.error_message, item.completed_at = status, error_code, error_message, timezone.now()
            item.save(update_fields=["status", "error_code", "error_message", "completed_at"])
            transaction.on_commit(lambda: cls._publish_status(str(item.follow_id), status))
            transaction.on_commit(lambda: cls._audit(str(item.follow_id), status))

    @classmethod
    def expire_due(cls) -> int:
        """把到期的活动会话批量标记为过期并推送事件。

        Returns:
            本次过期的会话数量。
        """
        expired_ids: list[str] = []
        with transaction.atomic():
            rows = list(
                NodeLogFollowSession.objects.select_for_update()
                .filter(
                    expires_at__lte=timezone.now(),
                    status__in=(
                        NodeLogFollowSession.Status.REQUESTED,
                        NodeLogFollowSession.Status.RUNNING,
                        NodeLogFollowSession.Status.STOPPING,
                    ),
                )
            )
            for item in rows:
                item.status, item.error_code, item.error_message, item.completed_at = NodeLogFollowSession.Status.EXPIRED, "FOLLOW_EXPIRED", "日志跟随会话已过期", timezone.now()
                item.save(update_fields=["status", "error_code", "error_message", "completed_at"])
                expired_ids.append(str(item.follow_id))
                transaction.on_commit(lambda follow_id=str(item.follow_id): cls._publish_status(follow_id, "expired"))
                transaction.on_commit(lambda follow_id=str(item.follow_id): cls._audit(follow_id, "expired"))
        return len(expired_ids)

    @staticmethod
    def _publish_entry(follow_id: str, sequence: int, entry: str) -> None:
        """经事件总线推送单条日志条目到会话 SSE。"""
        from src.apps.node_manager.services.system_log_follow_events import publish_follow_event
        publish_follow_event(follow_id, "node.system_log.follow.entry", {"sequence": sequence, "entry": entry})

    @staticmethod
    def _publish_status(follow_id: str, phase: str) -> None:
        """推送会话状态变更事件（错误信息经白名单脱敏）。"""
        item = NodeLogFollowSession.objects.filter(follow_id=follow_id).first()
        if item is None:
            return
        error_code, error_message = _public_follow_error(item.error_code, item.error_message)
        from src.apps.node_manager.services.system_log_follow_events import publish_follow_event
        publish_follow_event(follow_id, "node.system_log.follow.status", {"phase": phase, "status": item.status, "entry_count": item.entry_count, "error_code": error_code, "error_message": error_message})

    @staticmethod
    def _audit(follow_id: str, phase: str) -> None:
        """写入日志跟随阶段审计记录（幂等键按会话、阶段与状态组合）。"""
        item = NodeLogFollowSession.objects.select_related("node").filter(follow_id=follow_id).first()
        if item is None:
            return
        from src.apps.core.audit.publisher import default_audit_publisher
        default_audit_publisher.write(action_id="node_manager.system_log_follow", actor=item.requested_by_id, node=item.node, target_type="node_log_follow_session", target_id=str(item.follow_id), related_node_uuid=str(item.node_id), content=f"节点系统日志实时跟随 {phase}: {item.source}", payload={"phase": phase, "status": item.status, "entry_count": item.entry_count}, idempotency_key=f"node-system-log-follow:{item.follow_id}:{phase}:{item.status}")
