"""Agent 自升级的持久化、签名节点动作编排。"""
from __future__ import annotations

import re
import uuid
from dataclasses import dataclass
from datetime import timedelta
from urllib.parse import urlparse

from django.db import IntegrityError, transaction
from django.utils import timezone

from src.apps.core.contracts.node_commands import NodeChannelMessage
from src.apps.core.realtime.node_command_bus import default_node_command_bus
from src.apps.node_manager.models import Node, NodeAgentUpgradeOperation, Node_BaseInfo

_IDEMPOTENCY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{7,95}$")
_SHA256_RE = re.compile(r"^[a-f0-9]{64}$")


class AgentUpgradeError(Exception):
    def __init__(self, code: str, message: str, http_status: int = 400):
        super().__init__(message)
        self.code, self.message, self.http_status = code, message, http_status


@dataclass(frozen=True)
class AgentUpgradeRequest:
    target_version: str
    source_url: str
    source_sha256: str
    requirements_url: str
    requirements_sha256: str
    idempotency_key: str
    wheelhouse_url: str = ""
    wheelhouse_sha256: str = ""


def _https_url(value: str, field: str) -> str:
    parsed = urlparse(value)
    if parsed.scheme != "https" or not parsed.netloc or parsed.username or parsed.password or len(value) > 2048:
        raise AgentUpgradeError("AGENT_UPGRADE_PAYLOAD_INVALID", f"{field} 必须是无凭据 HTTPS 地址")
    return value


def _payload(command: AgentUpgradeRequest, request_id: str) -> dict[str, str]:
    if not _IDEMPOTENCY_RE.fullmatch(command.idempotency_key):
        raise AgentUpgradeError("IDEMPOTENCY_KEY_INVALID", "幂等键非法")
    if not isinstance(command.target_version, str) or len(command.target_version) > 64:
        raise AgentUpgradeError("AGENT_UPGRADE_PAYLOAD_INVALID", "目标版本非法")
    values = {"source_sha256": command.source_sha256, "requirements_sha256": command.requirements_sha256}
    if command.wheelhouse_url:
        values["wheelhouse_sha256"] = command.wheelhouse_sha256
    if any(not isinstance(item, str) or not _SHA256_RE.fullmatch(item) for item in values.values()):
        raise AgentUpgradeError("AGENT_UPGRADE_PAYLOAD_INVALID", "升级制品哈希必须是 SHA-256")
    data = {
        "request_id": request_id, "version": command.target_version, "source_url": _https_url(command.source_url, "source_url"),
        "source_sha256": command.source_sha256, "requirements_url": _https_url(command.requirements_url, "requirements_url"),
        "requirements_sha256": command.requirements_sha256,
    }
    if command.wheelhouse_url:
        data["wheelhouse_url"] = _https_url(command.wheelhouse_url, "wheelhouse_url")
        data["wheelhouse_sha256"] = command.wheelhouse_sha256
    return data


def operation_to_dict(item: NodeAgentUpgradeOperation) -> dict[str, object]:
    return {"operation_id": str(item.operation_id), "node_uuid": str(item.node_id), "request_id": str(item.request_id), "target_version": item.target_version, "status": item.status, "result": item.result, "error_code": item.error_code, "error_message": item.error_message, "deadline_at": item.deadline_at, "sent_at": item.sent_at, "started_at": item.started_at, "completed_at": item.completed_at}


class AgentUpgradeService:
    @classmethod
    def create(cls, *, node_uuid: str, command: AgentUpgradeRequest, actor) -> NodeAgentUpgradeOperation:
        request_id = str(uuid.uuid4())
        payload = _payload(command, request_id)
        with transaction.atomic():
            node = Node.objects.select_for_update().filter(uuid=node_uuid).first()
            if node is None:
                raise AgentUpgradeError("NODE_NOT_FOUND", "节点不存在", 404)
            if not Node_BaseInfo.objects.filter(node=node, online=True).exists():
                raise AgentUpgradeError("NODE_OFFLINE", "节点当前离线", 409)
            if not bool((node.safe_flags or {}).get("node_upgrade", False)):
                raise AgentUpgradeError("AGENT_UPGRADE_DISABLED", "节点未启用受控 Agent 升级", 409)
            existing = NodeAgentUpgradeOperation.objects.filter(node=node, requested_by=actor, idempotency_key=command.idempotency_key).first()
            if existing:
                existing_payload = {key: value for key, value in existing.payload.items() if key != "request_id"}
                requested_payload = {key: value for key, value in payload.items() if key != "request_id"}
                if existing_payload != requested_payload:
                    raise AgentUpgradeError("IDEMPOTENCY_KEY_CONFLICT", "幂等键已用于不同升级请求", 409)
                return existing
            try:
                operation = NodeAgentUpgradeOperation.objects.create(node=node, request_id=request_id, idempotency_key=command.idempotency_key, target_version=command.target_version, payload=payload, requested_by=actor, deadline_at=timezone.now() + timedelta(minutes=30))
            except IntegrityError as exc:
                raise AgentUpgradeError("AGENT_UPGRADE_CONFLICT", "节点已有未完成的 Agent 升级", 409) from exc
            transaction.on_commit(lambda: cls.dispatch(str(operation.operation_id)))
            transaction.on_commit(lambda: cls._audit(str(operation.operation_id), "created"))
            return operation

    @staticmethod
    def dispatch(operation_id: str) -> None:
        with transaction.atomic():
            operation = NodeAgentUpgradeOperation.objects.select_for_update().filter(operation_id=operation_id, status=NodeAgentUpgradeOperation.Status.PENDING).first()
            if operation is None:
                return
            operation.status, operation.sent_at = NodeAgentUpgradeOperation.Status.SENT, timezone.now()
            operation.save(update_fields=["status", "sent_at"])
        try:
            default_node_command_bus.send_channel_message_sync(NodeChannelMessage(node_uuid=str(operation.node_id), event_type="send.message", action="node:upgrade", payload=operation.payload, payload_key="payload"))
        except Exception:
            NodeAgentUpgradeOperation.objects.filter(operation_id=operation_id, status=NodeAgentUpgradeOperation.Status.SENT).update(status=NodeAgentUpgradeOperation.Status.FAILED, completed_at=timezone.now(), error_code="DISPATCH_FAILED", error_message="Agent 升级动作下发失败")
        AgentUpgradeService._audit(operation_id, "dispatched")

    @staticmethod
    def handle_node_event(node_uuid: str, data: dict[str, object], phase: str) -> None:
        request_id = str(data.get("request_id") or "")
        try:
            uuid.UUID(request_id)
        except (ValueError, TypeError):
            return
        with transaction.atomic():
            operation = NodeAgentUpgradeOperation.objects.select_for_update().filter(node_id=node_uuid, request_id=request_id, status__in=NodeAgentUpgradeOperation.ACTIVE_STATUSES).first()
            if operation is None:
                return
            result = {key: value for key, value in data.items() if key in {"request_id", "version", "status", "error"} and isinstance(value, str) and len(value) <= 512}
            operation.result = result
            if phase == "started":
                operation.status, operation.started_at = NodeAgentUpgradeOperation.Status.RUNNING, timezone.now()
                fields = ["status", "started_at", "result"]
            elif phase == "completed":
                operation.status, operation.completed_at = NodeAgentUpgradeOperation.Status.SUCCEEDED, timezone.now()
                fields = ["status", "completed_at", "result"]
            elif phase == "failed":
                operation.status, operation.completed_at = NodeAgentUpgradeOperation.Status.FAILED, timezone.now()
                operation.error_code, operation.error_message = "NODE_UPGRADE_FAILED", str(data.get("error") or "节点升级失败")[:512]
                fields = ["status", "completed_at", "result", "error_code", "error_message"]
            else:
                fields = ["result"]
            operation.save(update_fields=fields)
        AgentUpgradeService._audit(str(operation.operation_id), phase)

    @classmethod
    def expire_overdue(cls) -> int:
        """收敛未收到终态回执的升级，避免节点重启后永久占用唯一活动槽位。"""
        now = timezone.now()
        expired_ids: list[str] = []
        with transaction.atomic():
            operations = list(NodeAgentUpgradeOperation.objects.select_for_update().filter(
                status__in=NodeAgentUpgradeOperation.ACTIVE_STATUSES,
                deadline_at__lte=now,
            ))
            for operation in operations:
                operation.status = NodeAgentUpgradeOperation.Status.TIMEOUT
                operation.completed_at = now
                operation.error_code = "AGENT_UPGRADE_TIMEOUT"
                operation.error_message = "未在截止时间前收到节点升级终态回执"
                operation.save(update_fields=["status", "completed_at", "error_code", "error_message"])
                expired_ids.append(str(operation.operation_id))
            for operation_id in expired_ids:
                transaction.on_commit(lambda operation_id=operation_id: cls._audit(operation_id, "timeout"))
        return len(expired_ids)

    @staticmethod
    def _audit(operation_id: str, phase: str) -> None:
        item = NodeAgentUpgradeOperation.objects.select_related("node").filter(operation_id=operation_id).first()
        if item is None:
            return
        from src.apps.core.audit.publisher import default_audit_publisher
        default_audit_publisher.write(action_id="node_manager.agent_upgrade", actor=item.requested_by_id, node=item.node, target_type="node_agent_upgrade", target_id=str(item.operation_id), related_node_uuid=str(item.node_id), content=f"节点 Agent 升级 {phase}: {item.status}", payload={"phase": phase, "status": item.status, "target_version": item.target_version}, idempotency_key=f"node-agent-upgrade:{item.operation_id}:{phase}")
