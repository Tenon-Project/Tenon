"""Panel 侧服务/防火墙受控操作编排。"""
from __future__ import annotations

import secrets
import re
import uuid
from dataclasses import dataclass
from datetime import timedelta

from django.db import IntegrityError, transaction
from django.utils import timezone

from src.apps.node_manager.models import Node, Node_BaseInfo, NodeSystemManagementOperation, NodeSystemManagementProfile
from src.apps.node_manager.rpc import default_system_management_rpc
from src.util.logger import Log


SYSTEM_MANAGEMENT_ACTION = "node:system_management"
SYSTEM_MANAGEMENT_PROBE_ACTION = "node:system_management_probe"
TIMEOUT_SECONDS = 10 * 60


class SystemManagementError(Exception):
    """服务/防火墙受控操作失败错误：携带错误码、错误信息与 HTTP 状态码。"""

    def __init__(self, code: str, message: str, http_status: int = 400):
        """以错误码与 HTTP 状态码初始化错误。"""
        super().__init__(message)
        self.code = code
        self.message = message
        self.http_status = http_status


@dataclass(frozen=True)
class ManagementRequest:
    """单节点服务/防火墙受控操作请求。"""

    domain: str
    operation: str
    resource_id: str
    service_ids: tuple[str, ...]
    rule: dict[str, object] | None
    preview_operation: str
    idempotency_key: str

    @property
    def connection_risk(self) -> bool:
        """判断操作是否涉及连接风险（需进入高风险审批）。

        Returns:
            服务域 stop/restart/disable、防火墙 delete/set_default_policy/rollback，
            或覆盖 22 端口与未指定端口的入站 deny/reject 规则时为 True。
        """
        if self.domain == "service":
            # 未能证明不是 Agent/控制面依赖的服务时，保守进入既有高风险审批。
            return self.operation in {"stop", "restart", "disable"}
        if self.domain != "firewall":
            return False
        if self.operation in {"delete", "set_default_policy", "rollback"}:
            return True
        rule = self.rule or {}
        ports = rule.get("destination_ports") or []
        return bool(rule.get("direction") == "in" and rule.get("action") in {"deny", "reject"} and (not ports or any(str(port).split("-", 1)[0] == "22" for port in ports)))


_SENSITIVE_OUTPUT_RE = re.compile(r"(?i)(password|passwd|token|authorization|secret)\s*([=:])\s*[^\s,;]+")


def _safe_result(data: dict[str, object]) -> dict[str, object]:
    """结果只保留受控字段，原始后端错误不持久化或回传给前端。"""
    allowed = {"request_id", "ok", "operation", "platform", "backend", "before", "after", "changes", "error_code", "message", "rollback_performed", "rollback_ok", "duration_ms"}
    result = {key: value for key, value in data.items() if key in allowed}
    message = str(result.get("message") or "")
    result["message"] = _SENSITIVE_OUTPUT_RE.sub(r"\1\2[redacted]", message)[:1024]
    return result


def operation_to_dict(item: NodeSystemManagementOperation) -> dict[str, object]:
    """把系统管理操作记录转换为 API 响应 dict。

    Args:
        item: 系统管理操作记录。

    Returns:
        含操作 ID、状态、风险标记与时间的 dict。
    """
    return {
        "operation_id": str(item.operation_id), "node_uuid": str(item.node_id), "domain": item.domain,
        "operation": item.operation, "resource_id": item.resource_id, "status": item.status,
        "risk_connection": item.risk_connection, "preview": item.preview, "result": item.result,
        "error_code": item.error_code, "error_message": item.error_message, "submitted_at": item.submitted_at,
        "sent_at": item.sent_at, "completed_at": item.completed_at, "approval_request_id": str(item.approval_request_id or ""),
    }


class NodeSystemManagementService:
    """节点服务与防火墙受控操作的编排服务：审批、下发、回执与审计。"""

    @staticmethod
    def _notify(operation_id: str) -> None:
        """操作状态变化后记录调试日志。"""
        item = NodeSystemManagementOperation.objects.select_related("node").filter(operation_id=operation_id).first()
        if item is None:
            return
        Log.debug(f"[SystemManagement] 操作状态更新 op={operation_id} status={item.status}")

    @staticmethod
    def _payload(item: NodeSystemManagementOperation, *, approved: bool = False) -> dict[str, object]:
        """构造下发给节点的操作载荷（附请求 ID 与审批通过标记）。

        Args:
            item: 系统管理操作记录。
            approved: 高风险操作是否已获批。

        Returns:
            下发载荷 dict。
        """
        payload = dict(item.request_payload)
        payload["request_id"] = str(item.operation_id)
        payload["risk_approved"] = approved and item.risk_connection
        return payload

    @classmethod
    def create(
        cls,
        *,
        node: Node,
        actor,
        request: ManagementRequest,
        parent_approval_granted: bool = False,
    ) -> NodeSystemManagementOperation:
        """创建单节点操作；父级编排已获批时复用该审批而不再创建并行审批。"""
        now = timezone.now()
        with transaction.atomic():
            locked = Node.objects.select_for_update().filter(pk=node.pk).first()
            if locked is None:
                raise SystemManagementError("node_offline", "节点不存在", 404)
            base_info = Node_BaseInfo.objects.select_for_update().filter(node=locked).first()
            if base_info is None or not base_info.online:
                raise SystemManagementError("node_offline", "节点当前离线", 409)
            existing = NodeSystemManagementOperation.objects.filter(node=locked, requested_by=actor, idempotency_key=request.idempotency_key).first()
            if existing is not None:
                requested_payload: dict[str, object] = {
                    "domain": request.domain,
                    "operation": request.operation,
                    "resource_id": request.resource_id,
                    "service_ids": list(request.service_ids),
                    "preview_operation": request.preview_operation,
                }
                if request.rule is not None:
                    requested_payload["rule"] = request.rule
                if existing.request_payload != requested_payload:
                    raise SystemManagementError("conflict_detected", "幂等键已用于另一操作", 409)
                return existing
            profile = NodeSystemManagementProfile.objects.filter(node=locked).first()
            if profile is None:
                raise SystemManagementError("capability_changed", "节点尚未上报服务和防火墙能力", 409)
            backend = profile.service_backend if request.domain == "service" else profile.firewall_backend
            if not backend:
                raise SystemManagementError("backend_not_detected", "节点未检测到可安全使用的后端", 409)
            safe_flag = "system_service_management" if request.domain == "service" else "system_firewall_management"
            if not bool((locked.safe_flags or {}).get(safe_flag, False)):
                raise SystemManagementError("capability_changed", "节点未启用该受控系统管理能力", 409)
            declared = profile.service_operations if request.domain == "service" else profile.firewall_capabilities
            if request.operation not in declared:
                raise SystemManagementError("capability_changed", "节点当前能力不支持该操作，请先刷新能力快照", 409)
            payload: dict[str, object] = {"domain": request.domain, "operation": request.operation, "resource_id": request.resource_id, "service_ids": list(request.service_ids), "preview_operation": request.preview_operation}
            if request.rule is not None:
                payload["rule"] = request.rule
            try:
                item = NodeSystemManagementOperation.objects.create(
                    node=locked, requested_by=actor, idempotency_key=request.idempotency_key, domain=request.domain,
                    operation=request.operation, resource_id=request.resource_id, request_payload=payload,
                    risk_connection=request.connection_risk,
                    status=(
                        NodeSystemManagementOperation.Status.WAITING_APPROVAL
                        if request.connection_risk and not parent_approval_granted
                        else NodeSystemManagementOperation.Status.PENDING
                    ),
                    deadline_at=now + timedelta(seconds=TIMEOUT_SECONDS),
                )
            except IntegrityError as exc:
                raise SystemManagementError("conflict_detected", "该节点已有未完成系统管理操作", 409) from exc
            if request.connection_risk and not parent_approval_granted:
                from src.apps.core.guard.contracts import (
                    ActorKind,
                    GuardActor,
                    GuardIntent,
                    Outcome,
                    ScopeRef,
                )
                from src.apps.core.guard.services.entry import GuardEntry

                submit_result = GuardEntry().submit(
                    GuardIntent(
                        kind_id="node.system.manage",
                        payload={
                            "node_uuid": str(locked.uuid),
                            "operation_id": str(item.operation_id),
                            "domain": item.domain,
                            "operation": item.operation,
                            "resource_id": item.resource_id,
                            "service_ids": tuple(
                                str(value)
                                for value in (item.request_payload.get("service_ids") or ())
                            ),
                            "rule": item.request_payload.get("rule"),
                        },
                        scope=ScopeRef(kind="node", id=str(locked.uuid)),
                    ),
                    GuardActor(kind=ActorKind.USER, user_id=actor.id),
                    idempotency_key=f"node-system-management:{item.operation_id}",
                )
                if submit_result.outcome is Outcome.PASS:
                    transaction.on_commit(
                        lambda oid=str(item.operation_id): cls.dispatch(oid, approved=True)
                    )
                else:
                    item.approval_request_id = uuid.UUID(submit_result.guard_id)
                    item.save(update_fields=["approval_request_id"])
            else:
                transaction.on_commit(lambda: cls.dispatch(
                    str(item.operation_id), approved=parent_approval_granted and request.connection_risk,
                ))
            transaction.on_commit(lambda: cls._audit(item.operation_id, "submitted"))
        return item

    @classmethod
    def dispatch(cls, operation_id: str, *, approved: bool) -> None:
        """把处于可下发状态的操作经 RPC 发送到节点并处理即时回执。

        下发异常时把操作标记为失败并向 Guard 回写失败结果。

        Args:
            operation_id: 操作 ID。
            approved: 是否已获批；获批时 WAITING_APPROVAL 状态也允许下发。
        """
        with transaction.atomic():
            item = NodeSystemManagementOperation.objects.select_for_update().select_related("node").filter(operation_id=operation_id).first()
            if item is None:
                return
            allowed = (
                (NodeSystemManagementOperation.Status.WAITING_APPROVAL, NodeSystemManagementOperation.Status.PENDING)
                if approved
                else (NodeSystemManagementOperation.Status.PENDING,)
            )
            if item.status not in allowed:
                return
            item.status = NodeSystemManagementOperation.Status.SENT
            item.sent_at = timezone.now()
            item.save(update_fields=["status", "sent_at"])
            payload = cls._payload(item, approved=approved)
        try:
            res = default_system_management_rpc.apply_management_operation(
                str(item.node_id),
                payload,
                actor_user_id=item.requested_by_id,
            )
            cls.handle_result(str(item.node_id), res)
        except Exception:
            NodeSystemManagementOperation.objects.filter(operation_id=operation_id, status=NodeSystemManagementOperation.Status.SENT).update(
                status=NodeSystemManagementOperation.Status.FAILED, completed_at=timezone.now(), error_code="node_offline", error_message="节点控制消息下发失败",
            )
            cls._report_guard_result(operation_id, ok=False)
        cls._audit(operation_id, "dispatched")
        cls._notify(operation_id)

    @classmethod
    def on_approval_granted(cls, request_uuid: str) -> bool:
        """审批通过后下发对应的等待审批操作。

        Args:
            request_uuid: Guard 审批请求 UUID。

        Returns:
            是否找到并下发了对应操作。
        """
        item = NodeSystemManagementOperation.objects.filter(approval_request_id=request_uuid, status=NodeSystemManagementOperation.Status.WAITING_APPROVAL).first()
        if item is None:
            return False
        cls.dispatch(str(item.operation_id), approved=True)
        return True

    @staticmethod
    def _report_guard_result(operation_id: str, *, ok: bool) -> None:
        """把节点侧执行结果回写到 Guard 确认/审批记录。"""
        item = NodeSystemManagementOperation.objects.filter(
            operation_id=operation_id,
        ).only("approval_request_id", "status").first()
        if item is None or not item.approval_request_id:
            return
        try:
            from src.apps.core.guard.contracts import GuardDenied
            from src.apps.core.guard.services.entry import GuardEntry

            GuardEntry().report_result(
                str(item.approval_request_id),
                ok=ok,
                detail={"status": item.status},
            )
        except GuardDenied:
            # 旧审批 UUID 或非 Guard 记录不参与回写。
            return
        except Exception as exc:
            Log.warning(f"回写 Guard 系统管理结果失败 {operation_id}: {exc}")

    @staticmethod
    def handle_capabilities(node_uuid: str, data: dict[str, object]) -> None:
        """把节点上报的服务/防火墙能力快照写入能力档案。

        Args:
            node_uuid: 节点 UUID；节点不存在时忽略。
            data: 能力探测数据。
        """
        node = Node.objects.filter(uuid=node_uuid).first()
        if node is None:
            return
        fields = {"platform", "version", "distribution", "service_backend", "firewall_backend", "service_operations", "firewall_capabilities", "elevated", "restricted", "reasons"}
        values = {key: data.get(key) for key in fields if key in data}
        NodeSystemManagementProfile.objects.update_or_create(node=node, defaults={**values, "raw": data})

    @classmethod
    def handle_result(cls, node_uuid: str, data: dict[str, object]) -> None:
        """处理节点回执：更新操作终态、回滚恢复与回滚确认结果。

        Args:
            node_uuid: 节点 UUID。
            data: 回执数据；request_id 缺失或非法时忽略。
        """
        if not isinstance(data, dict):
            return
        request_id = str(data.get("request_id") or "").strip()
        if not request_id:
            return
        try:
            uuid.UUID(request_id)
        except ValueError:
            return
        item = NodeSystemManagementOperation.objects.filter(
            operation_id=request_id,
            node_id=node_uuid,
            status__in=(NodeSystemManagementOperation.Status.SENT, NodeSystemManagementOperation.Status.SUCCEEDED),
        ).first()
        if item is None and data.get("operation") == "rollback":
            item = NodeSystemManagementOperation.objects.filter(operation_id=request_id, node_id=node_uuid).first()
        if item is None:
            return
        if data.get("operation") == "rollback":
            result = dict(item.result) if isinstance(item.result, dict) else {}
            result["rollback_recovery"] = _safe_result(data)
            item.result = result
            item.error_code = str(data.get("error_code") or "")[:64]
            item.error_message = str(data.get("message") or "")[:1024]
            item.save(update_fields=["result", "error_code", "error_message"])
            cls._audit(item.operation_id, "rollback_recovery_failed")
            cls._notify(item.operation_id)
            return
        if item.status == NodeSystemManagementOperation.Status.SUCCEEDED:
            if data.get("operation") != "confirm":
                return
            result = dict(item.result) if isinstance(item.result, dict) else {}
            result["rollback_confirmed"] = data.get("ok") is True
            item.result = result
            item.error_code = str(data.get("error_code") or "")[:64]
            item.error_message = str(data.get("message") or "")[:1024]
            item.save(update_fields=["result", "error_code", "error_message"])
            cls._audit(item.operation_id, "rollback_confirmation_completed")
            cls._notify(item.operation_id)
            return
        data = _safe_result(data)
        ok = data.get("ok") is True
        item.status = NodeSystemManagementOperation.Status.SUCCEEDED if ok else NodeSystemManagementOperation.Status.FAILED
        item.completed_at = timezone.now()
        item.result = data if ok else {}
        item.error_code = str(data.get("error_code") or "")[:64]
        item.error_message = str(data.get("message") or "")[:1024]
        changes = data.get("changes")
        item.preview = changes.get("preview", {}) if isinstance(changes, dict) else {}
        managed_rule_id = item.preview.get("managed_rule_id") if isinstance(item.preview, dict) else ""
        if item.domain == "firewall" and item.operation == "create" and isinstance(managed_rule_id, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:@-]{0,127}", managed_rule_id):
            item.resource_id = managed_rule_id
            update_fields = ["status", "completed_at", "preview", "result", "error_code", "error_message", "resource_id"]
        else:
            update_fields = ["status", "completed_at", "preview", "result", "error_code", "error_message"]
        item.save(update_fields=update_fields)
        cls._report_guard_result(str(item.operation_id), ok=ok)
        cls._audit(item.operation_id, "completed")
        cls._notify(item.operation_id)

    @staticmethod
    def expire_overdue() -> int:
        """把超过截止时间的活动操作标记为超时并写审计。

        Returns:
            被标记超时的操作数量。
        """
        now = timezone.now()
        operation_ids: list[str] = []
        with transaction.atomic():
            overdue = NodeSystemManagementOperation.objects.select_for_update().filter(
                status__in=NodeSystemManagementOperation.ACTIVE_STATUSES,
                deadline_at__lt=now,
            )
            for item in overdue:
                item.status = NodeSystemManagementOperation.Status.TIMEOUT
                item.completed_at = now
                item.error_code = "operation_timeout"
                item.error_message = "节点系统管理操作在限定时间内未完成"
                item.save(update_fields=["status", "completed_at", "error_code", "error_message"])
                operation_ids.append(str(item.operation_id))
        count = len(operation_ids)
        for operation_id in operation_ids:
            NodeSystemManagementService._audit(operation_id, "timed_out")
            NodeSystemManagementService._notify(operation_id)
        return count

    @staticmethod
    def refresh_capabilities(node: Node) -> None:
        """向节点发起能力探测并更新能力档案。

        Args:
            node: 目标节点。
        """
        res = default_system_management_rpc.probe_capabilities(str(node.uuid), refresh=True)
        NodeSystemManagementService.handle_capabilities(str(node.uuid), res)

    @classmethod
    def confirm_rollback(cls, *, item: NodeSystemManagementOperation, token: str) -> None:
        """校验回滚确认令牌并向节点下发 firewall confirm 操作。

        Args:
            item: 已成功的高风险防火墙操作记录。
            token: 回滚确认令牌。

        Raises:
            SystemManagementError: 当前操作不需要回滚确认，或令牌无效。
        """
        if item.domain != "firewall" or not item.risk_connection or item.status != NodeSystemManagementOperation.Status.SUCCEEDED:
            raise SystemManagementError("conflict_detected", "当前操作不需要回滚确认", 409)
        expected = item.result.get("changes", {}).get("rollback_confirmation_token", "") if isinstance(item.result, dict) else ""
        if not expected or not secrets.compare_digest(str(expected), token):
            raise SystemManagementError("permission_denied", "回滚确认令牌无效", 403)
        payload = {"request_id": str(item.operation_id), "domain": "firewall", "operation": "confirm", "confirm_token": token}
        res = default_system_management_rpc.apply_management_operation(str(item.node_id), payload)
        cls.handle_result(str(item.node_id), res)
        result = dict(item.result)
        result["rollback_confirmation_requested"] = True
        item.result = result
        item.save(update_fields=["result"])
        cls._audit(item.operation_id, "rollback_confirmation_requested")
        cls._notify(item.operation_id)

    @staticmethod
    def _audit(operation_id, phase: str) -> None:
        """按阶段写系统管理操作审计日志。

        Args:
            operation_id: 操作 ID；记录不存在时跳过。
            phase: 审计阶段（如 submitted/dispatched/completed）。
        """
        item = NodeSystemManagementOperation.objects.select_related("node", "requested_by").filter(operation_id=operation_id).first()
        if item is None:
            return
        from src.apps.core.audit.publisher import AuditPublisher
        result = item.result if isinstance(item.result, dict) else {}
        AuditPublisher.write(
            action_id="node_manager.system_management",
            actor=item.requested_by,
            node=item.node,
            target_type="node_system_management",
            target_id=str(item.operation_id),
            payload={
                "phase": phase,
                "domain": item.domain,
                "operation": item.operation,
                "backend": (NodeSystemManagementProfile.objects.filter(node=item.node).values_list("service_backend" if item.domain == "service" else "firewall_backend", flat=True).first() or ""),
                "status": item.status,
                "error_code": item.error_code,
                "rule_diff": item.preview,
                "rollback_performed": bool(result.get("rollback_performed")),
                "rollback_ok": result.get("rollback_ok"),
            },
        )
