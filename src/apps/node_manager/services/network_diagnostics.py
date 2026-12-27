"""节点网络诊断服务：诊断请求校验、RPC 下发、结果结构化校验与时钟偏差事件维护。"""

from __future__ import annotations

import json
import re
import uuid
from dataclasses import dataclass
from datetime import timedelta

from django.db import IntegrityError, transaction
from django.utils import timezone

from src.apps.node_manager.models import Node, Node_BaseInfo, Node_Event
from src.apps.node_manager.models import NetworkDiagnosticRun
from src.apps.node_manager.rpc import default_diagnostics_rpc
from src.apps.node_manager.services.node_retention import clock_offset_warning_ms


NETWORK_DIAGNOSE_ACTION = "node:network_diagnose"
IDEMPOTENCY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{7,95}$")
RESULT_ALLOWED_KEYS = {
    "kind", "target", "port", "addresses", "duration_ms", "certificate_subject",
    "panel_time_unix_ms", "node_time_unix_ms", "clock_offset_ms", "timezone",
    "utc_offset_seconds", "time_synchronization_state", "http_status", "response_content_type",
    "route_summary", "mtu_status", "path_mtu_bytes", "ntp_offset_ms", "ntp_stratum",
}


class NetworkDiagnosticError(Exception):
    """网络诊断错误：携带错误码、错误信息与 HTTP 状态码。"""

    def __init__(self, code: str, message: str, http_status: int = 400):
        """以错误码、错误信息与 HTTP 状态码初始化。"""
        super().__init__(message)
        self.code, self.message, self.http_status = code, message, http_status


@dataclass(frozen=True)
class NetworkDiagnosticRequest:
    """节点网络诊断请求命令。"""

    node_uuid: str
    kind: str
    target: str
    port: int
    timeout_seconds: int
    idempotency_key: str


def run_to_dict(run: NetworkDiagnosticRun) -> dict[str, object]:
    """把网络诊断运行记录转换为 API 响应 dict。

    Args:
        run: 网络诊断运行记录。

    Returns:
        含诊断类型、目标、状态与结果的 dict。
    """
    return {
        "run_id": str(run.run_id), "node_uuid": str(run.node_id), "request_id": str(run.request_id),
        "kind": run.kind, "target": run.target, "port": run.port, "timeout_seconds": run.timeout_seconds,
        "status": run.status, "result": run.result, "error_code": run.error_code,
        "error_message": run.error_message, "created_at": run.created_at, "sent_at": run.sent_at,
        "completed_at": run.completed_at, "execution_deadline_at": run.execution_deadline_at,
    }


def _safe_result(value: object, run: NetworkDiagnosticRun) -> dict[str, object]:
    """校验节点回传的网络诊断结果结构与取值范围。

    Args:
        value: 节点回传的结果对象。
        run: 对应的诊断运行记录；用于比对类型、目标、端口与耗时。

    Returns:
        校验通过的结果 dict。

    Raises:
        ValueError: 含未知键、与请求不匹配、字段越界或耗时非法。
    """
    if not isinstance(value, dict) or set(value) - RESULT_ALLOWED_KEYS:
        raise ValueError("网络诊断结果格式非法")
    encoded = json.dumps(value, ensure_ascii=True, separators=(",", ":"))
    if len(encoded) > 8192:
        raise ValueError("网络诊断结果过大")
    if value.get("kind") != run.kind or value.get("target") != run.target:
        raise ValueError("网络诊断结果与请求不匹配")
    if run.kind in {"tcp", "tls", "http", "https"}:
        if value.get("port") != run.port:
            raise ValueError("网络诊断结果端口不匹配")
    if not isinstance(value.get("duration_ms"), int) or isinstance(value.get("duration_ms"), bool) or not 0 <= value["duration_ms"] <= 15_000:
        raise ValueError("网络诊断结果耗时非法")
    if run.kind == "dns":
        addresses = value.get("addresses")
        if not isinstance(addresses, list) or not 1 <= len(addresses) <= 32 or any(not isinstance(address, str) or len(address) > 64 for address in addresses):
            raise ValueError("DNS 诊断地址结果非法")
    if run.kind in {"http", "https"}:
        status, content_type = value.get("http_status"), value.get("response_content_type")
        if not isinstance(status, int) or isinstance(status, bool) or not 100 <= status <= 599:
            raise ValueError("HTTP 诊断状态码非法")
        if not isinstance(content_type, str) or len(content_type) > 256:
            raise ValueError("HTTP 诊断内容类型非法")
    if run.kind == "route" and (not isinstance(value.get("route_summary"), str) or not 1 <= len(value["route_summary"]) <= 1024):
        raise ValueError("路由摘要非法")
    if run.kind == "mtu":
        if value.get("mtu_status") not in {"ok", "no_df_reply", "unsupported_platform"}:
            raise ValueError("MTU 诊断状态非法")
        path_mtu = value.get("path_mtu_bytes")
        if not isinstance(path_mtu, int) or isinstance(path_mtu, bool) or not 0 <= path_mtu <= 65_535:
            raise ValueError("MTU 诊断结果非法")
    if run.kind == "ntp":
        offset, stratum = value.get("ntp_offset_ms"), value.get("ntp_stratum")
        if not isinstance(offset, int) or isinstance(offset, bool) or abs(offset) > 86_400_000:
            raise ValueError("NTP 时间偏差非法")
        if not isinstance(stratum, int) or isinstance(stratum, bool) or not 0 <= stratum <= 16:
            raise ValueError("NTP 层级非法")
    return value


def _safe_time_result(value: object) -> dict[str, object]:
    """校验时间诊断（与 Panel 时钟对比）结果的结构与取值范围。

    Args:
        value: 节点回传的结果对象。

    Returns:
        校验通过的结果 dict。

    Raises:
        ValueError: 字段缺失或多余、时间戳/偏差/时区超界、同步状态非法。
    """
    required = {
        "kind", "target", "panel_time_unix_ms", "node_time_unix_ms", "clock_offset_ms",
        "timezone", "utc_offset_seconds", "time_synchronization_state", "duration_ms",
    }
    if not isinstance(value, dict) or set(value) != required:
        raise ValueError("时间诊断结果格式非法")
    if value.get("kind") != "time" or value.get("target") != "panel":
        raise ValueError("时间诊断结果目标非法")
    integer_fields = ("panel_time_unix_ms", "node_time_unix_ms", "clock_offset_ms", "utc_offset_seconds", "duration_ms")
    if any(isinstance(value.get(field), bool) or not isinstance(value.get(field), int) for field in integer_fields):
        raise ValueError("时间诊断结果数值非法")
    if not 1_500_000_000_000 <= value["panel_time_unix_ms"] <= 4_200_000_000_000:
        raise ValueError("时间诊断结果时间戳非法")
    if not 1_500_000_000_000 <= value["node_time_unix_ms"] <= 4_200_000_000_000:
        raise ValueError("时间诊断结果时间戳非法")
    if abs(value["clock_offset_ms"]) > 86_400_000 or not -50_400 <= value["utc_offset_seconds"] <= 50_400 or not 0 <= value["duration_ms"] <= 15_000:
        raise ValueError("时间诊断结果范围非法")
    if not isinstance(value.get("timezone"), str) or len(value["timezone"]) > 128:
        raise ValueError("时间诊断结果时区非法")
    if value.get("time_synchronization_state") not in {"synchronized", "unsynchronized", "unknown"}:
        raise ValueError("时间诊断同步状态非法")
    return value


def _update_clock_offset_event(run: NetworkDiagnosticRun) -> None:
    """按诊断结果开启、更新或关闭节点时钟偏差告警事件。

    Args:
        run: 诊断运行记录；非 time/ntp 类型或未成功时跳过。
    """
    if run.kind not in {"time", "ntp"} or run.status != NetworkDiagnosticRun.Status.SUCCEEDED:
        return
    offset_ms = run.result.get("clock_offset_ms" if run.kind == "time" else "ntp_offset_ms")
    if not isinstance(offset_ms, int) or isinstance(offset_ms, bool):
        return
    event = Node_Event.objects.filter(node_id=run.node_id, type="clock_offset", end_time__isnull=True).first()
    if abs(offset_ms) < clock_offset_warning_ms():
        if event is not None:
            event.end_time = timezone.now()
            event.save(update_fields=["end_time", "update_time"])
        return
    source = "Panel" if run.kind == "time" else f"NTP 目标 {run.target}"
    description = f"节点与 {source} 时钟偏差 {offset_ms}ms，诊断任务 {run.run_id}"
    if event is None:
        Node_Event.objects.create(node_id=run.node_id, type="clock_offset", description=description, level="Warning")
    elif event.description != description:
        event.description = description
        event.save(update_fields=["description", "update_time"])


class NodeNetworkDiagnosticService:
    """节点网络诊断编排服务：创建、下发、审计与超时扫描。"""

    @classmethod
    def create(cls, command: NetworkDiagnosticRequest, *, actor) -> NetworkDiagnosticRun:
        """校验诊断参数后创建运行记录，并在事务提交后下发到节点。

        Args:
            command: 诊断请求命令。
            actor: 发起人。

        Returns:
            新建或幂等复用的诊断运行记录。

        Raises:
            NetworkDiagnosticError: 类型/目标/端口/超时/幂等键非法、节点不存在
                或离线、协议版本过低、幂等键被用于不同请求。
        """
        if command.kind not in {"dns", "tcp", "tls", "http", "https", "route", "mtu", "ntp", "time"}:
            raise NetworkDiagnosticError("NETWORK_DIAGNOSE_KIND_INVALID", "不支持的网络诊断类型")
        if not command.target or len(command.target) > 253:
            raise NetworkDiagnosticError("NETWORK_DIAGNOSE_TARGET_INVALID", "网络诊断目标非法")
        if command.kind in {"tcp", "tls", "http", "https"} and not 1 <= command.port <= 65535:
            raise NetworkDiagnosticError("NETWORK_DIAGNOSE_PORT_INVALID", "网络诊断端口非法")
        if command.kind in {"dns", "route", "mtu", "ntp", "time"} and command.port != 0:
            raise NetworkDiagnosticError("NETWORK_DIAGNOSE_PORT_INVALID", "当前网络诊断类型不能指定端口")
        if command.kind == "time" and command.target != "panel":
            raise NetworkDiagnosticError("NETWORK_DIAGNOSE_TARGET_INVALID", "时间诊断只允许与 Panel 时钟比较")
        if not 1 <= command.timeout_seconds <= 15:
            raise NetworkDiagnosticError("NETWORK_DIAGNOSE_TIMEOUT_INVALID", "网络诊断超时非法")
        if not IDEMPOTENCY_RE.fullmatch(command.idempotency_key):
            raise NetworkDiagnosticError("IDEMPOTENCY_KEY_INVALID", "网络诊断幂等键非法")

        with transaction.atomic():
            node = Node.objects.select_for_update().filter(uuid=command.node_uuid).first()
            if node is None:
                raise NetworkDiagnosticError("NODE_NOT_FOUND", "节点不存在", 404)
            if not Node_BaseInfo.objects.filter(node=node, online=True).exists():
                raise NetworkDiagnosticError("NODE_OFFLINE", "节点当前离线，无法执行网络诊断", 409)
            if node.protocol_version < 23:
                raise NetworkDiagnosticError("NODE_PROTOCOL_UNSUPPORTED", "节点 Agent 不支持当前网络诊断协议", 409)
            existing = NetworkDiagnosticRun.objects.filter(
                node=node, requested_by=actor, idempotency_key=command.idempotency_key,
            ).first()
            if existing is not None:
                if (existing.kind, existing.target, existing.port, existing.timeout_seconds) != (
                    command.kind, command.target, command.port, command.timeout_seconds,
                ):
                    raise NetworkDiagnosticError("IDEMPOTENCY_KEY_CONFLICT", "幂等键已用于不同的网络诊断请求", 409)
                return existing
            try:
                now = timezone.now()
                run = NetworkDiagnosticRun.objects.create(
                    node=node, requested_by=actor, request_id=uuid.uuid4(), idempotency_key=command.idempotency_key,
                    kind=command.kind, target=command.target, port=command.port, timeout_seconds=command.timeout_seconds,
                    execution_deadline_at=now + timedelta(seconds=command.timeout_seconds + 30),
                )
            except IntegrityError as exc:
                raise NetworkDiagnosticError("NETWORK_DIAGNOSE_CONFLICT", "网络诊断请求冲突", 409) from exc
            transaction.on_commit(lambda: cls._audit(str(run.run_id), "submitted"))
            transaction.on_commit(lambda: cls.dispatch(str(run.run_id)))
        return run

    @classmethod
    def dispatch(cls, run_id: str) -> None:
        """把 PENDING 运行经 RPC 下发到节点并即时处理回执。

        下发异常时把运行标记为失败。

        Args:
            run_id: 诊断运行 ID。
        """
        with transaction.atomic():
            run = NetworkDiagnosticRun.objects.select_for_update().filter(run_id=run_id).first()
            if run is None or run.status != NetworkDiagnosticRun.Status.PENDING:
                return
            run.status = NetworkDiagnosticRun.Status.SENT
            run.sent_at = timezone.now()
            run.save(update_fields=["status", "sent_at"])
            payload = {
                "request_id": str(run.request_id), "kind": run.kind, "target": run.target,
                "port": run.port, "timeout_seconds": run.timeout_seconds,
            }
            if run.kind == "time":
                payload["panel_time_unix_ms"] = int(timezone.now().timestamp() * 1000)
        try:
            res = default_diagnostics_rpc.network_diagnose(
                str(run.node_id),
                request_id=str(run.request_id),
                kind=run.kind,
                target=run.target,
                port=run.port,
                timeout_seconds=run.timeout_seconds,
                panel_time_unix_ms=payload.get("panel_time_unix_ms"),
                actor_user_id=run.requested_by_id,
            )
            cls._audit(run_id, "dispatched")
            handle_result(str(run.node_id), res)
            return
        except Exception:
            NetworkDiagnosticRun.objects.filter(run_id=run_id, status=NetworkDiagnosticRun.Status.SENT).update(
                status=NetworkDiagnosticRun.Status.FAILED, completed_at=timezone.now(),
                error_code="DISPATCH_FAILED", error_message="节点网络诊断下发失败",
            )
        cls._audit(run_id, "dispatched")

    @staticmethod
    def _audit(run_id: str, phase: str) -> None:
        """按阶段写网络诊断审计日志。

        Args:
            run_id: 诊断运行 ID；记录不存在时跳过。
            phase: 审计阶段（如 submitted/dispatched/completed/timed_out）。
        """
        run = NetworkDiagnosticRun.objects.select_related("node").filter(run_id=run_id).first()
        if run is None:
            return
        from src.apps.core.audit.publisher import default_audit_publisher
        default_audit_publisher.write(
            action_id="node_manager.network_diagnostic", actor=run.requested_by_id, node=run.node,
            target_type="network_diagnostic_run", target_id=str(run.run_id), related_node_uuid=str(run.node_id),
            content=f"节点网络诊断 {phase}: {run.kind}; 结果: {run.status}",
            payload={"kind": run.kind, "status": run.status, "error_code": run.error_code},
            idempotency_key=f"node-network-diagnostic:{run.run_id}:{phase}:{run.status}",
        )

    @classmethod
    def expire_stalled(cls, *, limit: int = 200) -> int:
        """由调度器在重启后继续扫描已超过 Agent 执行窗口的网络诊断。"""
        if not 1 <= limit <= 500:
            raise ValueError("网络诊断超时扫描批次大小非法")
        now = timezone.now()
        run_ids = list(NetworkDiagnosticRun.objects.filter(
            status__in=(NetworkDiagnosticRun.Status.PENDING, NetworkDiagnosticRun.Status.SENT),
            execution_deadline_at__lte=now,
        ).order_by("execution_deadline_at").values_list("run_id", flat=True)[:limit])
        timed_out = 0
        for run_id in run_ids:
            with transaction.atomic():
                run = NetworkDiagnosticRun.objects.select_for_update().filter(
                    run_id=run_id,
                    status__in=(NetworkDiagnosticRun.Status.PENDING, NetworkDiagnosticRun.Status.SENT),
                    execution_deadline_at__lte=now,
                ).first()
                if run is None:
                    continue
                run.status = NetworkDiagnosticRun.Status.FAILED
                run.completed_at = now
                run.error_code = "AGENT_TIMEOUT"
                run.error_message = "节点未在网络诊断执行时限内返回结果"
                run.save(update_fields=["status", "completed_at", "error_code", "error_message"])
                timed_out += 1
                transaction.on_commit(lambda run_id=str(run.run_id): cls._audit(run_id, "timed_out"))
        return timed_out


def handle_result(node_uuid: str, data: dict) -> None:
    """处理节点回传的诊断结果：落终态、写审计并维护时钟偏差事件。

    Args:
        node_uuid: 节点 UUID。
        data: 回执数据；request_id 非法或 ok 非布尔时忽略。
    """
    try:
        request_id = uuid.UUID(str(data.get("request_id") or ""))
    except (TypeError, ValueError, AttributeError):
        return
    if not isinstance(data.get("ok"), bool):
        return
    with transaction.atomic():
        run = NetworkDiagnosticRun.objects.select_for_update().filter(
            node_id=node_uuid, request_id=request_id, status=NetworkDiagnosticRun.Status.SENT,
        ).first()
        if run is None:
            return
        run.completed_at = timezone.now()
        if data["ok"]:
            try:
                run.result = _safe_time_result(data.get("result")) if run.kind == "time" else _safe_result(data.get("result"), run)
            except (TypeError, ValueError):
                run.status, run.error_code, run.error_message = "failed", "INVALID_NODE_RESULT", "节点网络诊断结果格式非法"
            else:
                run.status = NetworkDiagnosticRun.Status.SUCCEEDED
        else:
            run.status = NetworkDiagnosticRun.Status.FAILED
            run.error_code = str(data.get("error_code") or "NETWORK_DIAGNOSE_FAILED")[:64]
            run.error_message = str(data.get("error") or "诊断失败")[:512]
        run.save(update_fields=["status", "result", "error_code", "error_message", "completed_at"])
    NodeNetworkDiagnosticService._audit(str(run.run_id), "completed")
    _update_clock_offset_event(run)
