"""Agent 自升级的持久化、签名节点动作编排。"""
from __future__ import annotations

import re
import uuid
from dataclasses import dataclass
from datetime import timedelta
from urllib.parse import urlparse

from django.conf import settings
from django.db import IntegrityError, transaction
from django.utils import timezone

from src.apps.node_manager.models import Node, NodeAgentUpgradeOperation, Node_BaseInfo
from src.apps.node_manager.rpc import default_lifecycle_control_rpc
from src.apps.node_manager.services.system_maintenance_events import (
    STREAM_PURPOSE as _MAINTENANCE_STREAM_PURPOSE,
    publish_agent_upgrade_event,
    stream_path as _maintenance_stream_path,
)

_IDEMPOTENCY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{7,95}$")
_SHA256_RE = re.compile(r"^[a-f0-9]{64}$")


class AgentUpgradeError(Exception):
    """Agent 升级失败时抛出，携带错误码、消息与 HTTP 状态码。"""

    def __init__(self, code: str, message: str, http_status: int = 400):
        """初始化错误码、消息与 HTTP 状态码。"""
        super().__init__(message)
        self.code, self.message, self.http_status = code, message, http_status


@dataclass(frozen=True)
class AgentUpgradeRequest:
    """Agent 升级的不可变请求参数。"""

    target_version: str
    source_url: str
    source_sha256: str
    requirements_url: str
    requirements_sha256: str
    idempotency_key: str
    wheelhouse_url: str = ""
    wheelhouse_sha256: str = ""


def _allowed_local_http_netlocs() -> set[str]:
    """收集允许通过 HTTP 下发升级制品的同源内部主机（S3_PUBLIC_BASE / 内部对象端点 / Panel 站点基址）。"""
    candidates: list[str] = []
    s3_cfg = getattr(settings, "S3", {}) or {}
    public_base = str(s3_cfg.get("PUBLIC_BASE") or "").strip()
    if public_base:
        candidates.append(public_base)
    if not bool(s3_cfg.get("PUBLIC_SECURE", False)):
        public_ep = str(s3_cfg.get("PUBLIC_ENDPOINT") or "").strip()
        if public_ep:
            candidates.append(public_ep if "://" in public_ep else f"http://{public_ep}")
    if not bool(s3_cfg.get("SECURE", False)):
        internal_ep = str(s3_cfg.get("ENDPOINT") or "").strip()
        if internal_ep:
            candidates.append(internal_ep if "://" in internal_ep else f"http://{internal_ep}")
    try:
        from src.util.s3Utils import _panel_base_url

        panel_base = str(_panel_base_url() or "").strip()
        if panel_base:
            candidates.append(panel_base)
    except Exception:
        pass
    try:
        from src.apps.node_manager.services.node_installer.installer_service import _website_url

        site_base = str(_website_url() or "").strip()
        if site_base:
            candidates.append(site_base)
    except Exception:
        pass

    netlocs: set[str] = set()
    for raw in candidates:
        parsed = urlparse(raw)
        if parsed.scheme == "http" and parsed.netloc:
            netlocs.add(parsed.netloc.lower())
    return netlocs


def _upgrade_url(value: str, field: str, *, allow_http: bool = False) -> str:
    """校验升级制品 URL 的协议与主机；非法或外部 HTTP 地址抛 AgentUpgradeError。"""
    parsed = urlparse(value)
    allowed_schemes = {"https", "http"} if allow_http else {"https"}
    if parsed.scheme not in allowed_schemes or not parsed.netloc or parsed.username or parsed.password or len(value) > 2048:
        scheme_hint = "HTTP/HTTPS" if allow_http else "HTTPS"
        raise AgentUpgradeError("AGENT_UPGRADE_PAYLOAD_INVALID", f"{field} 必须是无凭据 {scheme_hint} 地址")
    if parsed.scheme == "http":
        allowed_netlocs = _allowed_local_http_netlocs()
        if parsed.netloc.lower() not in allowed_netlocs:
            raise AgentUpgradeError(
                "AGENT_UPGRADE_PAYLOAD_INVALID",
                f"{field} 仅允许同源内部 HTTP 制品地址，外部地址必须使用 HTTPS",
            )
    return value


def _payload(command: AgentUpgradeRequest, request_id: str, *, allow_http: bool = False) -> dict[str, str]:
    """构造并校验下发给节点的升级 payload；幂等键、版本或哈希非法时抛 AgentUpgradeError。"""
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
        "request_id": request_id, "version": command.target_version, "source_url": _upgrade_url(command.source_url, "source_url", allow_http=allow_http),
        "source_sha256": command.source_sha256, "requirements_url": _upgrade_url(command.requirements_url, "requirements_url", allow_http=allow_http),
        "requirements_sha256": command.requirements_sha256,
    }
    if command.wheelhouse_url:
        data["wheelhouse_url"] = _upgrade_url(command.wheelhouse_url, "wheelhouse_url", allow_http=allow_http)
        data["wheelhouse_sha256"] = command.wheelhouse_sha256
    return data


def operation_to_dict(item: NodeAgentUpgradeOperation) -> dict[str, object]:
    """将 Agent 升级操作模型转换为响应 dict。"""
    return {"operation_id": str(item.operation_id), "node_uuid": str(item.node_id), "request_id": str(item.request_id), "target_version": item.target_version, "status": item.status, "result": item.result, "error_code": item.error_code, "error_message": item.error_message, "created_at": item.created_at, "deadline_at": item.deadline_at, "sent_at": item.sent_at, "started_at": item.started_at, "completed_at": item.completed_at}


class AgentUpgradeService:
    """Agent 自升级的持久化与签名节点动作编排服务。"""

    @classmethod
    def create(cls, *, node_uuid: str, command: AgentUpgradeRequest, actor, allow_http: bool = False) -> NodeAgentUpgradeOperation:
        """创建 Agent 升级操作，按幂等键去重，事务提交后派发并审计。

        Args:
            node_uuid: 目标节点 UUID。
            command: 升级请求参数。
            actor: 操作者用户。
            allow_http: 是否允许同源内部 HTTP 制品地址。

        Returns:
            创建或复用的 NodeAgentUpgradeOperation 实例。

        Raises:
            AgentUpgradeError: 节点不存在、离线、未启用升级、payload 非法或幂等冲突时抛出。
        """
        request_id = str(uuid.uuid4())
        payload = _payload(command, request_id, allow_http=allow_http)
        # Verify all artifact identities before creating a durable operation.
        from src.apps.node_manager.services.node_installer.artifacts import AgentReleaseGuardError, require_registered_agent_upgrade
        try:
            require_registered_agent_upgrade(payload)
        except (AgentReleaseGuardError, OSError) as exc:
            raise AgentUpgradeError("AGENT_UPGRADE_ARTIFACT_UNVERIFIED", str(exc), 409) from exc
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

    @classmethod
    def create_smart_upgrade(
        cls,
        *,
        node_uuid: str,
        actor,
        idempotency_key: str,
        target_version: str = "",
        channel: str = "auto",
        request=None,
    ) -> dict[str, object]:
        """双通道自适应一键升级：自动匹配制品库最新版本，在线 Linux 优先 gRPC，否则回退已保存 SSH 凭证。"""
        from src.apps.node_manager.models import NodeInstallTask
        from src.apps.node_manager.services.node_installer.artifacts import (
            resolve_artifacts,
            resolve_install_artifact_version,
            require_ordinary_agent_release,
        )
        from src.apps.node_manager.services.node_installer.contracts import StartInstallCommand
        from src.apps.node_manager.services.node_installer.credential_store import load_credential
        from src.apps.node_manager.services.node_installer.installer_service import NodeInstallerService
        from src.apps.node_manager.utils.node_cache import is_node_gateway_online

        node = Node.objects.filter(uuid=node_uuid).first()
        if node is None:
            raise AgentUpgradeError("NODE_NOT_FOUND", "节点不存在", 404)
        base_info = Node_BaseInfo.objects.filter(node=node).first()
        online = is_node_gateway_online(str(node.uuid), persisted_online=bool(base_info and base_info.online))
        os_name = str((base_info.system if base_info else "") or "linux").strip().lower()
        arch = str((base_info.architecture if base_info else "") or "x86_64").strip()
        is_linux = os_name.startswith("linux")
        grpc_enabled = bool((node.safe_flags or {}).get("node_upgrade", False))
        has_saved_ssh = load_credential(node) is not None

        resolved_channel = str(channel or "auto").strip().lower()
        if resolved_channel not in {"auto", "grpc", "ssh"}:
            raise AgentUpgradeError("AGENT_UPGRADE_PAYLOAD_INVALID", "不支持的升级通道")

        use_ssh = False
        if resolved_channel == "ssh":
            use_ssh = True
        elif resolved_channel == "auto":
            use_ssh = not (online and is_linux and grpc_enabled)

        if use_ssh:
            if not has_saved_ssh:
                if not online:
                    raise AgentUpgradeError("NODE_OFFLINE", "节点离线且未保存 SSH 凭据，无法执行升级", 409)
                if not is_linux:
                    raise AgentUpgradeError("SSH_CREDENTIAL_REQUIRED", "当前平台需通过已保存 SSH 凭据执行升级", 409)
                raise AgentUpgradeError("AGENT_UPGRADE_DISABLED", "节点未启用受控 Agent 升级且未保存 SSH 凭据", 409)
            try:
                install_res = NodeInstallerService._start_install_sync(
                    StartInstallCommand(
                        node_uuid=str(node.uuid),
                        action=NodeInstallTask.Action.REINSTALL,
                        use_saved_credential=True,
                        auto_elevate_root=True,
                        target_version=target_version,
                    ),
                    request=request,
                    actor=actor,
                    otp_verified=True,
                )
            except Exception as exc:
                raise AgentUpgradeError("SSH_UPGRADE_FAILED", str(exc) or "SSH 升级任务提交失败", 409) from exc
            return {
                "channel": "ssh",
                "node_uuid": str(node.uuid),
                "target_version": target_version,
                "task_id": install_res.task_id,
                "sse_path": install_res.sse_path,
                "sse_purpose": install_res.sse_purpose,
            }

        try:
            resolved_ver = resolve_install_artifact_version(target_version or None)
            require_ordinary_agent_release(resolved_ver)
            bundle = resolve_artifacts(os_name, arch, version=resolved_ver)
        except Exception as exc:
            raise AgentUpgradeError("ARTIFACTS_UNAVAILABLE", f"升级制品解析失败: {exc}", 409) from exc
        if not bundle.source or not bundle.requirements:
            raise AgentUpgradeError("ARTIFACTS_UNAVAILABLE", "当前节点平台缺少源码升级制品", 409)

        op = cls.create(
            node_uuid=str(node.uuid),
            command=AgentUpgradeRequest(
                target_version=resolved_ver,
                source_url=bundle.source.url,
                source_sha256=bundle.source.sha256,
                requirements_url=bundle.requirements.url,
                requirements_sha256=bundle.requirements.sha256,
                wheelhouse_url=bundle.wheelhouse.url if bundle.wheelhouse else "",
                wheelhouse_sha256=bundle.wheelhouse.sha256 if bundle.wheelhouse else "",
                idempotency_key=idempotency_key,
            ),
            actor=actor,
            allow_http=True,
        )
        return {
            "channel": "grpc",
            **operation_to_dict(op),
            "sse_path": _maintenance_stream_path(str(op.operation_id)),
            "sse_purpose": _MAINTENANCE_STREAM_PURPOSE,
        }

    @staticmethod
    def _emit_status_event(operation_id: str, phase: str) -> None:
        """按阶段发布 Agent 升级状态事件，操作不存在或发布失败则静默跳过。"""
        item = NodeAgentUpgradeOperation.objects.filter(operation_id=operation_id).first()
        if item is None:
            return
        try:
            publish_agent_upgrade_event(item, phase=phase)
        except Exception:
            pass

    @staticmethod
    def dispatch(operation_id: str) -> None:
        """下发 Agent 升级动作到节点，gRPC 同步返回失败时立即落 FAILED。"""
        # Hash and sign immutable local artifacts without holding a database row lock.
        from src.apps.node_manager.services.node_installer.artifacts import AgentReleaseGuardError, require_registered_agent_upgrade
        candidate = NodeAgentUpgradeOperation.objects.filter(
            operation_id=operation_id, status=NodeAgentUpgradeOperation.Status.PENDING
        ).values("payload").first()
        if candidate is None:
            return
        verified_payload = candidate["payload"]
        verification_error = ""
        try:
            require_registered_agent_upgrade(verified_payload)
        except (AgentReleaseGuardError, OSError) as exc:
            verification_error = str(exc)[:512]
        with transaction.atomic():
            operation = NodeAgentUpgradeOperation.objects.select_for_update().filter(operation_id=operation_id, status=NodeAgentUpgradeOperation.Status.PENDING).first()
            if operation is None:
                return
            if operation.payload != verified_payload:
                verification_error = "升级请求在制品核验期间发生变化"
            if verification_error:
                operation.status = NodeAgentUpgradeOperation.Status.FAILED
                operation.completed_at = timezone.now()
                operation.error_code = "AGENT_UPGRADE_ARTIFACT_UNVERIFIED"
                operation.error_message = verification_error
                operation.save(update_fields=["status", "completed_at", "error_code", "error_message"])
                transaction.on_commit(lambda: AgentUpgradeService._emit_status_event(operation_id, "failed"))
                return
            operation.status, operation.sent_at = NodeAgentUpgradeOperation.Status.SENT, timezone.now()
            operation.save(update_fields=["status", "sent_at"])
        AgentUpgradeService._emit_status_event(operation_id, "sent")
        failed = False
        try:
            response = default_lifecycle_control_rpc.trigger_agent_upgrade(
                str(operation.node_id),
                operation.payload,
                actor_user_id=operation.requested_by_id,
            )
            # 修复：同步 gRPC 返回失败时立即落 FAILED，不再让操作卡在 SENT 30 分钟
            if isinstance(response, dict):
                resp_status = str(response.get("status") or "").strip().lower()
                if resp_status == "failed" or response.get("ok") is False:
                    err_msg = str(response.get("error") or response.get("message") or "节点拒绝了升级请求")[:512]
                    updated = NodeAgentUpgradeOperation.objects.filter(
                        operation_id=operation_id,
                        status=NodeAgentUpgradeOperation.Status.SENT,
                    ).update(
                        status=NodeAgentUpgradeOperation.Status.FAILED,
                        completed_at=timezone.now(),
                        error_code="NODE_UPGRADE_REJECTED",
                        error_message=err_msg,
                    )
                    failed = bool(updated)
        except Exception:
            updated = NodeAgentUpgradeOperation.objects.filter(operation_id=operation_id, status=NodeAgentUpgradeOperation.Status.SENT).update(status=NodeAgentUpgradeOperation.Status.FAILED, completed_at=timezone.now(), error_code="DISPATCH_FAILED", error_message="Agent 升级动作下发失败")
            failed = bool(updated)
        if failed:
            AgentUpgradeService._emit_status_event(operation_id, "failed")
        AgentUpgradeService._audit(operation_id, "dispatched")

    @staticmethod
    def handle_node_event(node_uuid: str, data: dict[str, object], phase: str) -> None:
        """处理节点上报的升级进度事件，更新操作状态并发布事件。"""
        if phase not in {"started", "progress", "completed", "failed"}:
            return
        request_id = str(data.get("request_id") or "")
        try:
            uuid.UUID(request_id)
        except (ValueError, TypeError):
            return
        with transaction.atomic():
            operation = NodeAgentUpgradeOperation.objects.select_for_update().filter(node_id=node_uuid, request_id=request_id, status__in=NodeAgentUpgradeOperation.ACTIVE_STATUSES).first()
            if operation is None:
                return
            from src.apps.node_manager.services.system_maintenance import _redact

            now = timezone.now()
            # Keep a bounded history of real node progress receipts. Never store raw
            # subprocess output or unbounded/unredacted credentials in the operation.
            result = dict(operation.result) if isinstance(operation.result, dict) else {}
            result.update({
                key: _redact(value)[:512] for key, value in data.items()
                if key in {"request_id", "version", "status", "error", "message"}
                and isinstance(value, str)
            })
            percent = data.get("percent")
            if type(percent) is int and 0 <= percent <= 100:
                old_percent = result.get("percent")
                if type(old_percent) is not int or percent >= old_percent:
                    result["percent"] = percent
            if phase == "completed":
                result["percent"] = 100
            message = data.get("message")
            if isinstance(message, str) and message.strip():
                current_logs = result.get("logs")
                logs = [line for line in current_logs[-39:] if isinstance(line, dict)] if isinstance(current_logs, list) else []
                entry = {"time": now.isoformat(), "phase": phase, "message": _redact(message)[:512]}
                if type(percent) is int and 0 <= percent <= 100:
                    entry["percent"] = percent
                if not logs or any(logs[-1].get(key) != entry.get(key) for key in ("phase", "message", "percent")):
                    logs.append(entry)
                result["logs"] = logs
            operation.result = result
            if phase in {"started", "progress"}:
                operation.status = NodeAgentUpgradeOperation.Status.RUNNING
                if operation.started_at is None:
                    operation.started_at = now
                fields = ["status", "started_at", "result"]
                event_phase = "running" if phase == "started" else "progress"
            elif phase == "completed":
                operation.status, operation.completed_at = NodeAgentUpgradeOperation.Status.SUCCEEDED, timezone.now()
                fields = ["status", "completed_at", "result"]
                event_phase = "succeeded"
            elif phase == "failed":
                operation.status, operation.completed_at = NodeAgentUpgradeOperation.Status.FAILED, timezone.now()
                operation.error_code, operation.error_message = "NODE_UPGRADE_FAILED", _redact(str(data.get("error") or "节点升级失败"))[:512]
                fields = ["status", "completed_at", "result", "error_code", "error_message"]
                event_phase = "failed"
            else:
                fields = ["result"]
                event_phase = phase
            operation.save(update_fields=fields)
            op_id = str(operation.operation_id)
            transaction.on_commit(lambda oid=op_id, ep=event_phase: AgentUpgradeService._emit_status_event(oid, ep))
            if phase in {"completed", "failed"}:
                from src.apps.package_proxy.services.sessions import revoke_session
                transaction.on_commit(lambda rid=request_id: revoke_session(f"upgrade:{rid}"))
        AgentUpgradeService._audit(str(operation.operation_id), phase)

    @classmethod
    def expire_overdue(cls) -> int:
        """收敛未收到终态回执的升级，避免节点重启后永久占用唯一活动槽位。"""
        now = timezone.now()
        from src.apps.package_proxy.models import PipSession
        from src.apps.package_proxy.services.sessions import SESSION_LEASE_SECONDS, revoke_session

        active = NodeAgentUpgradeOperation.objects.filter(
            status__in=NodeAgentUpgradeOperation.ACTIVE_STATUSES, deadline_at__gt=now,
        ).values_list("request_id", "node_id", "deadline_at")
        for request_id, node_id, deadline in active:
            PipSession.objects.filter(
                task_id=f"upgrade:{request_id}", node_id=str(node_id), revoked_at=None,
                expires_at__gt=now, group__enabled=True,
            ).update(expires_at=min(deadline, now + timedelta(seconds=SESSION_LEASE_SECONDS)))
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
                transaction.on_commit(lambda rid=operation.request_id: revoke_session(f"upgrade:{rid}"))
                expired_ids.append(str(operation.operation_id))
            for operation_id in expired_ids:
                transaction.on_commit(lambda operation_id=operation_id: cls._emit_status_event(operation_id, "timeout"))
                transaction.on_commit(lambda operation_id=operation_id: cls._audit(operation_id, "timeout"))
        return len(expired_ids)

    @staticmethod
    def _audit(operation_id: str, phase: str) -> None:
        """写入 Agent 升级操作的审计记录（事务提交后调用）。"""
        item = NodeAgentUpgradeOperation.objects.select_related("node").filter(operation_id=operation_id).first()
        if item is None:
            return
        from src.apps.core.audit.publisher import default_audit_publisher
        default_audit_publisher.write(action_id="node_manager.agent_upgrade", actor=item.requested_by_id, node=item.node, target_type="node_agent_upgrade", target_id=str(item.operation_id), related_node_uuid=str(item.node_id), content=f"节点 Agent 升级 {phase}: {item.status}", payload={"phase": phase, "status": item.status, "target_version": item.target_version}, idempotency_key=f"node-agent-upgrade:{item.operation_id}:{phase}")
