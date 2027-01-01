"""Panel 侧受控系统维护任务服务。"""
from __future__ import annotations

import hashlib
import re
import secrets
import uuid
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

from django.db import IntegrityError, transaction
from django.utils import timezone

from src.apps.node_manager.models import Node, NodeMaintenanceLog, NodeMaintenanceOperation, NodeSystemProfile
from src.apps.node_manager.rpc import default_system_operation_rpc


MAINTENANCE_ACTION = "node:system_maintenance"
MAINTENANCE_CANCEL_ACTION = "node:system_maintenance_cancel"
READ_OPERATIONS = {"check_system_updates", "check_package_updates", "list_installed_packages", "search_packages", "get_package_info", "get_reboot_required"}
MEDIUM_OPERATIONS = {"install_packages", "upgrade_packages", "clean_package_cache", "refresh_package_metadata"}
CONFIRM_OPERATIONS = {"remove_packages", "autoremove_packages"}
APPROVAL_OPERATIONS = {"install_system_updates", "upgrade_all_packages", "repair_package_manager", "release_upgrade"}
ALL_OPERATIONS = READ_OPERATIONS | MEDIUM_OPERATIONS | CONFIRM_OPERATIONS | APPROVAL_OPERATIONS
PACKAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+_.@-]{0,127}$")
SEARCH_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._+@-]{0,127}$")
IDEMPOTENCY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{7,95}$")
SECRET_RE = re.compile(r"(?i)(token|password|passwd|secret|authorization|api[_-]?key)\s*[=:]\s*[^\s,;]+")
URL_CREDENTIAL_RE = re.compile(r"(?i)(https?://)([^\s/@:]+):([^\s/@]+)@")
AUTHORIZATION_RE = re.compile(r"(?i)(authorization\s*:\s*)(?:bearer|basic)\s+[^\s,;]+")
QUERY_SECRET_RE = re.compile(r"(?i)([?&](?:token|password|passwd|secret|api[_-]?key)=)[^&#\s]+")


class MaintenanceError(Exception):
    """系统维护业务异常：携带错误码、错误消息与建议 HTTP 状态码。"""

    def __init__(self, code: str, message: str, http_status: int = 400):
        """以错误码、消息与 HTTP 状态码初始化异常。"""
        super().__init__(message)
        self.code = code
        self.message = message
        self.http_status = http_status


@dataclass(frozen=True)
class MaintenanceRequest:
    """校验通过的受控系统维护请求。"""

    operation: str
    packages: tuple[str, ...]
    query: str
    package_kind: str
    idempotency_key: str
    update_ids: tuple[str, ...] = ()


def _profile_data(profile: NodeSystemProfile | None) -> dict[str, object]:
    """将节点系统资料模型转换为响应字典；未上报时返回空字典。

    Args:
        profile: 系统资料模型对象或 None。

    Returns:
        系统资料字段字典。
    """
    if profile is None:
        return {}
    return {
        "os_family": profile.os_family, "product_name": profile.product_name, "version": profile.version,
        "build_version": profile.build_version, "architecture": profile.architecture, "system_role": profile.system_role, "linux_id": profile.linux_id,
        "id_like": profile.id_like, "version_id": profile.version_id, "version_codename": profile.version_codename,
        "pretty_name": profile.pretty_name, "init_system": profile.init_system, "package_manager": profile.package_manager,
        "execution_identity": profile.execution_identity, "elevated": profile.elevated, "supports_sudo": profile.supports_sudo,
        "capabilities": profile.capabilities, "support_state": profile.support_state, "reboot_required": profile.reboot_required,
        "windows_update_api_supported": profile.windows_update_api_supported,
        "windows_update_service_state": profile.windows_update_service_state,
        "windows_update_policy_state": profile.windows_update_policy_state,
        "windows_update_wsus_managed": profile.windows_update_wsus_managed,
        "detected_at": profile.detected_at.isoformat() if profile.detected_at else None,
    }


def profile_data_for_node(node: Node, profile: NodeSystemProfile | None) -> dict[str, object]:
    """资料接口同时表达节点实际能力与本次部署是否允许启用维护。"""
    data = _profile_data(profile)
    enabled = bool((node.safe_flags or {}).get("system_maintenance", False))
    data["system_maintenance_enabled"] = enabled
    data["enabled_features"] = {
        feature: (node.safe_flags or {}).get(feature) is True
        for feature in ("docker_manager", "node_upgrade")
    }
    if not enabled:
        data["maintenance_disabled_reason"] = "节点尚未启用受控系统维护安全开关"
    return data


def operation_to_dict(operation: NodeMaintenanceOperation, *, include_logs: bool = False) -> dict[str, object]:
    """将维护操作模型转换为响应字典。

    Args:
        operation: 维护操作模型对象。
        include_logs: 是否附带执行日志（关键字参数）。

    Returns:
        维护操作响应字典。
    """
    data: dict[str, object] = {
        "operation_id": str(operation.operation_id), "node_uuid": str(operation.node_id), "operation": operation.operation,
        "packages": operation.packages, "update_ids": operation.update_ids, "query": operation.query, "package_kind": operation.package_kind,
        "risk_level": operation.risk_level, "status": operation.status, "preflight": operation.preflight,
        "progress": operation.progress, "result": operation.result, "approval_request_id": str(operation.approval_request_id or ""),
        "submitted_at": operation.submitted_at, "started_at": operation.started_at, "completed_at": operation.completed_at,
        "error_code": operation.error_code, "error_message": operation.error_message, "reboot_required": operation.reboot_required,
    }
    if include_logs:
        data["logs"] = [{"sequence": row.sequence, "stream": row.stream, "content": row.content, "created_at": row.created_at} for row in operation.logs.order_by("sequence")]
    return data


def _risk_for(operation: str) -> str:
    """按操作所属类别返回风险等级。

    Args:
        operation: 维护操作名称。

    Returns:
        风险等级（low/medium/high/critical）。
    """
    if operation in READ_OPERATIONS:
        return "low"
    if operation in MEDIUM_OPERATIONS:
        return "medium"
    if operation in CONFIRM_OPERATIONS:
        return "high"
    return "critical"


def _requires_elevation(profile: NodeSystemProfile | None, operation: str) -> bool:
    """Homebrew 默认在 Agent 的用户上下文运行，不能把无需 sudo 与只读混为一谈。"""
    return operation not in READ_OPERATIONS and (profile is None or profile.package_manager != "brew")


def _redact(value: str) -> str:
    """脱敏文本中的凭据（URL 内嵌凭据、Authorization 头、查询参数密钥等）并截断长度。

    Args:
        value: 原始文本。

    Returns:
        脱敏并截断到 8192 字符以内的文本。
    """
    value = URL_CREDENTIAL_RE.sub(r"\1***:***@", value)
    value = AUTHORIZATION_RE.sub(r"\1***", value)
    value = QUERY_SECRET_RE.sub(r"\1***", value)
    return SECRET_RE.sub(lambda match: f"{match.group(1)}=***", value)[:8192]


class NodeMaintenanceService:
    """节点系统维护服务：请求校验、预检、创建、确认、下发与结果结算。"""

    @staticmethod
    def validate_request(data: dict[str, Any]) -> MaintenanceRequest:
        """校验维护请求原始数据并构建冻结请求对象。

        Args:
            data: 原始请求数据字典。

        Returns:
            校验通过的维护请求对象。

        Raises:
            MaintenanceError: 操作不支持、软件包/搜索词/更新标识/幂等键非法，
                或操作与参数组合不允许。
        """
        operation = str(data.get("operation") or "").strip()
        if operation not in ALL_OPERATIONS:
            raise MaintenanceError("OPERATION_UNSUPPORTED", "不支持的系统维护操作")
        packages = tuple(str(item).strip() for item in data.get("packages", []))
        update_ids = tuple(str(item).strip() for item in data.get("update_ids", []))
        if not isinstance(data.get("packages", []), list) or len(packages) > 64 or any(not PACKAGE_RE.fullmatch(item) for item in packages):
            raise MaintenanceError("INVALID_PACKAGE", "软件包标识非法")
        if operation in {"install_packages", "remove_packages", "upgrade_packages", "get_package_info"} and not packages:
            raise MaintenanceError("PACKAGE_REQUIRED", "该操作必须指定软件包")
        query = str(data.get("query") or "").strip()
        if query and not SEARCH_RE.fullmatch(query):
            raise MaintenanceError("INVALID_SEARCH", "软件包搜索词非法")
        if operation == "search_packages" and not query:
            raise MaintenanceError("SEARCH_REQUIRED", "搜索软件包必须提供关键词")
        package_kind = str(data.get("package_kind") or "formula")
        if package_kind not in {"formula", "cask"}:
            raise MaintenanceError("INVALID_PACKAGE_KIND", "软件包类型非法")
        idempotency_key = str(data.get("idempotency_key") or "")
        if idempotency_key and not IDEMPOTENCY_RE.fullmatch(idempotency_key):
            raise MaintenanceError("INVALID_IDEMPOTENCY_KEY", "幂等键格式非法")
        if not isinstance(data.get("update_ids", []), list) or len(update_ids) > 64 or any(not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 ._+-]{0,127}", item) for item in update_ids):
            raise MaintenanceError("INVALID_UPDATE_ID", "更新标识非法")
        if update_ids and operation != "install_system_updates":
            raise MaintenanceError("UPDATE_SELECTION_NOT_ALLOWED", "仅安装系统更新时可以指定更新标识")
        return MaintenanceRequest(operation, packages, query, package_kind, idempotency_key, update_ids)

    @staticmethod
    def preflight(node: Node, command: MaintenanceRequest) -> dict[str, object]:
        """维护提交前预检：系统资料、能力声明、权限、安全开关、在线状态与维护窗口。

        Args:
            node: 目标节点对象。
            command: 校验通过的维护请求。

        Returns:
            预检结果字典（ok、blockers、risk_level、确认/审批要求与系统资料）。
        """
        profile = NodeSystemProfile.objects.filter(node=node).first()
        blockers: list[dict[str, str]] = []
        if profile is None:
            blockers.append({"code": "PROFILE_MISSING", "message": "节点尚未上报系统识别资料"})
        elif profile.support_state != "supported":
            blockers.append({"code": "OS_UNSUPPORTED", "message": "节点系统无法识别或不受支持"})
        elif command.operation not in set(profile.capabilities):
            blockers.append({"code": "CAPABILITY_UNSUPPORTED", "message": "节点未声明该维护能力"})
        elif _requires_elevation(profile, command.operation) and not profile.elevated:
            blockers.append({"code": "INSUFFICIENT_PRIVILEGE", "message": "节点 Agent 未以足够权限运行；不会请求或接收 sudo 密码"})
        if not bool((node.safe_flags or {}).get("system_maintenance", False)):
            blockers.append({"code": "SYSTEM_MAINTENANCE_DISABLED", "message": "节点尚未启用受控系统维护安全开关"})
        if not getattr(node, "node_baseinfo", None) or not node.node_baseinfo.online:
            blockers.append({"code": "NODE_OFFLINE", "message": "节点当前离线"})
        from src.apps.node_manager.services.maintenance_mode import NodeMaintenanceModeService
        if not NodeMaintenanceModeService.is_node_schedulable(str(node.uuid)):
            blockers.append({"code": "MAINTENANCE_WINDOW_ACTIVE", "message": "节点处于维护窗口，当前策略阻止提交新的维护任务"})
        return {
            "ok": not blockers, "blockers": blockers, "risk_level": _risk_for(command.operation),
            "requires_confirmation": command.operation in CONFIRM_OPERATIONS,
            "requires_approval": command.operation in APPROVAL_OPERATIONS,
            "profile": profile_data_for_node(node, profile), "agent_risk": "agent-package" if any(item.startswith("tenon") for item in command.packages) else "none",
        }

    @classmethod
    def create(
        cls,
        *,
        node: Node,
        actor,
        command: MaintenanceRequest,
        parent_approval_granted: bool = False,
    ) -> tuple[NodeMaintenanceOperation, str]:
        """创建节点维护记录。

        集群滚动维护已持有绑定其冻结目标快照的审批时，可显式继承该审批；
        单节点入口仍保持原有的独立审批行为。
        """
        if not IDEMPOTENCY_RE.fullmatch(command.idempotency_key):
            raise MaintenanceError("IDEMPOTENCY_KEY_REQUIRED", "维护任务必须提供有效幂等键")
        now = timezone.now()
        with transaction.atomic():
            locked_node = Node.objects.select_for_update().get(pk=node.pk)
            existing = NodeMaintenanceOperation.objects.filter(node=locked_node, requested_by=actor, idempotency_key=command.idempotency_key).first()
            if existing is not None:
                existing_snapshot = (
                    existing.operation, tuple(existing.packages), tuple(existing.update_ids), existing.query, existing.package_kind,
                )
                request_snapshot = (
                    command.operation, tuple(command.packages), tuple(command.update_ids), command.query, command.package_kind,
                )
                if existing_snapshot != request_snapshot:
                    raise MaintenanceError("IDEMPOTENCY_KEY_CONFLICT", "幂等键已用于不同的节点维护请求", 409)
                return existing, ""
            preflight = cls.preflight(locked_node, command)
            if not preflight["ok"]:
                raise MaintenanceError("PRECHECK_FAILED", "节点系统维护预检未通过", 409)
            active = NodeMaintenanceOperation.objects.filter(node=locked_node, mutates_package_state=True, status__in=NodeMaintenanceOperation.ACTIVE_STATUSES).first()
            if active is not None and command.operation in NodeMaintenanceOperation.MUTATING_OPERATIONS | CONFIRM_OPERATIONS:
                raise MaintenanceError("MAINTENANCE_CONFLICT", "该节点已有未完成的维护任务", 409)
            token = ""
            status = NodeMaintenanceOperation.Status.PENDING
            confirmation_hash = ""
            confirmation_expires_at = None
            if command.operation in CONFIRM_OPERATIONS and not parent_approval_granted:
                token = secrets.token_urlsafe(32)
                confirmation_hash = hashlib.sha256(token.encode()).hexdigest()
                confirmation_expires_at = now + timedelta(minutes=10)
                status = NodeMaintenanceOperation.Status.WAITING_CONFIRMATION
            try:
                operation = NodeMaintenanceOperation.objects.create(
                    node=locked_node, requested_by=actor, operation=command.operation, packages=list(command.packages), update_ids=list(command.update_ids),
                    query=command.query, package_kind=command.package_kind, idempotency_key=command.idempotency_key,
                    risk_level=_risk_for(command.operation), status=status, profile_snapshot=preflight["profile"], preflight=preflight,
                    mutates_package_state=command.operation in NodeMaintenanceOperation.MUTATING_OPERATIONS or command.operation in CONFIRM_OPERATIONS,
                    confirmation_hash=confirmation_hash, confirmation_expires_at=confirmation_expires_at,
                    deadline_at=now + timedelta(hours=4),
                )
            except IntegrityError as exc:
                raise MaintenanceError("MAINTENANCE_CONFLICT", "该节点已有未完成的维护任务", 409) from exc
            if command.operation in APPROVAL_OPERATIONS and not parent_approval_granted:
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
                        kind_id="node.maintenance.window",
                        payload={
                            "operation_id": str(operation.operation_id),
                            "node_uuid": str(locked_node.uuid),
                            "operation": operation.operation,
                        },
                        scope=ScopeRef(kind="node", id=str(locked_node.uuid)),
                    ),
                    GuardActor(kind=ActorKind.USER, user_id=actor.id),
                    idempotency_key=f"node-maintenance:{operation.operation_id}",
                )
                if guard_result.outcome is not Outcome.PASS:
                    operation.status = NodeMaintenanceOperation.Status.WAITING_APPROVAL
                    operation.approval_request_id = uuid.UUID(guard_result.guard_id)
                    operation.save(update_fields=["status", "approval_request_id"])
            audit_result = "等待确认" if token else ("继承集群审批并等待执行" if parent_approval_granted else "等待执行")
            cls._audit(operation, actor.id if actor else None, "提交", audit_result)
            transaction.on_commit(lambda: cls.dispatch(str(operation.operation_id)) if operation.status == NodeMaintenanceOperation.Status.PENDING else None)
        return operation, token

    @classmethod
    def confirm(cls, operation_id: str, token: str, actor, *, node: Node) -> NodeMaintenanceOperation:
        """校验二次确认令牌并把等待确认的维护任务转为待下发。

        Args:
            operation_id: 维护任务 ID。
            token: 二次确认令牌。
            actor: 发起任务的用户对象。
            node: 节点对象（关键字参数，用于限定任务归属）。

        Returns:
            确认后的维护操作模型对象。

        Raises:
            MaintenanceError: 任务不存在、当前状态不能确认，或令牌无效/已过期。
        """
        with transaction.atomic():
            operation = NodeMaintenanceOperation.objects.select_for_update().select_related("node").filter(operation_id=operation_id, node=node, requested_by=actor).first()
            if operation is None:
                raise MaintenanceError("OPERATION_NOT_FOUND", "维护任务不存在", 404)
            if operation.status != NodeMaintenanceOperation.Status.WAITING_CONFIRMATION:
                raise MaintenanceError("CONFIRMATION_NOT_ALLOWED", "当前维护任务不能确认", 409)
            if operation.confirmation_expires_at is None or operation.confirmation_expires_at < timezone.now() or not secrets.compare_digest(operation.confirmation_hash, hashlib.sha256(token.encode()).hexdigest()):
                raise MaintenanceError("CONFIRMATION_INVALID", "确认令牌无效或已过期", 409)
            operation.confirmation_used_at = timezone.now()
            operation.status = NodeMaintenanceOperation.Status.PENDING
            operation.save(update_fields=["confirmation_used_at", "status"])
            cls._audit(operation, actor.id, "确认", "已确认下发")
            transaction.on_commit(lambda: cls.dispatch(str(operation.operation_id)))
        return operation

    @classmethod
    def dispatch(cls, operation_id: str) -> None:
        """先在短事务内占用任务，再在事务外下发节点消息。"""
        with transaction.atomic():
            operation = NodeMaintenanceOperation.objects.select_for_update().select_related("node").get(operation_id=operation_id)
            if operation.status != NodeMaintenanceOperation.Status.PENDING:
                return
            payload = {"request_id": str(operation.operation_id), "operation": operation.operation, "packages": operation.packages, "update_ids": operation.update_ids, "query": operation.query, "package_kind": operation.package_kind, "timeout_seconds": 4 * 3600}
            operation.status = NodeMaintenanceOperation.Status.RUNNING
            operation.started_at = timezone.now()
            operation.save(update_fields=["status", "started_at"])
            node_uuid = str(operation.node_id)
        try:
            repo_kwargs={}
            if operation.operation in {"check_system_updates","check_package_updates","install_packages","upgrade_packages",
                    "upgrade_all_packages","refresh_package_metadata","search_packages","get_package_info"}:
                from src.apps.os_package_proxy.services.node_bindings import task_bundle
                config=task_bundle(operation.node,str(operation.operation_id),operation.requested_by,4*3600)
                if config is not None:repo_kwargs["ephemeral_repo"]=config
            ack=default_system_operation_rpc.execute_maintenance(
                node_uuid,
                request_id=str(operation.operation_id),
                operation=operation.operation,
                packages=operation.packages,
                update_ids=operation.update_ids,
                query=operation.query,
                package_kind=operation.package_kind,
                timeout_seconds=4 * 3600,
                actor_user_id=operation.requested_by_id,
                **repo_kwargs,
            )
            if repo_kwargs and not ack.ok:raise ValueError("节点拒绝临时软件源")
        except Exception as exc:
            from src.apps.os_package_proxy.services.sessions import revoke_task
            revoke_task(str(operation_id))
            with transaction.atomic():
                operation = NodeMaintenanceOperation.objects.select_for_update().select_related("node").filter(operation_id=operation_id).first()
                if operation is None or operation.status != NodeMaintenanceOperation.Status.RUNNING:
                    return
                operation.status = NodeMaintenanceOperation.Status.FAILED
                operation.error_code = "DISPATCH_FAILED"
                operation.error_message = "维护任务下发失败"
                operation.completed_at = timezone.now()
                operation.save(update_fields=["status", "error_code", "error_message", "completed_at"])
                cls._audit(operation, operation.requested_by_id, "下发", str(exc))

    @classmethod
    def resume_approved(cls, operation_id: str, approval_request_id: str) -> NodeMaintenanceOperation:
        """审批 Hook 的唯一恢复入口，只恢复绑定的等待任务。"""
        with transaction.atomic():
            operation = NodeMaintenanceOperation.objects.select_for_update().get(operation_id=operation_id)
            if operation.status != NodeMaintenanceOperation.Status.WAITING_APPROVAL:
                return operation
            if str(operation.approval_request_id or "") != approval_request_id:
                raise MaintenanceError("APPROVAL_MISMATCH", "审批请求与维护任务不匹配", 409)
            operation.status = NodeMaintenanceOperation.Status.PENDING
            operation.save(update_fields=["status"])
            cls._audit(operation, operation.requested_by_id, "审批通过", "已恢复下发")
            transaction.on_commit(lambda: cls.dispatch(str(operation.operation_id)))
            return operation

    @classmethod
    def cancel(cls, operation_id: str, actor, *, node: Node) -> NodeMaintenanceOperation:
        """取消活跃状态的维护任务；已开始的任务在事务外请求节点安全终止。

        Args:
            operation_id: 维护任务 ID。
            actor: 操作用户对象。
            node: 节点对象（关键字参数，用于限定任务归属）。

        Returns:
            取消后的维护操作模型对象。

        Raises:
            MaintenanceError: 任务不存在或当前状态不能取消。
        """
        with transaction.atomic():
            operation = NodeMaintenanceOperation.objects.select_for_update().select_related("node").filter(operation_id=operation_id, node=node).first()
            if operation is None:
                raise MaintenanceError("OPERATION_NOT_FOUND", "维护任务不存在", 404)
            if operation.status not in NodeMaintenanceOperation.ACTIVE_STATUSES:
                raise MaintenanceError("CANCEL_NOT_ALLOWED", "当前维护任务不能取消", 409)
            operation.status = NodeMaintenanceOperation.Status.CANCELLED
            operation.completed_at = timezone.now()
            from src.apps.os_package_proxy.services.sessions import revoke_task
            revoke_task(str(operation_id))
            operation.save(update_fields=["status", "completed_at"])
            cls._audit(operation, actor.id if actor else None, "取消", "已请求安全终止")
            if operation.started_at:
                req_id = str(operation.operation_id)
                n_uuid = str(operation.node_id)
                transaction.on_commit(lambda: default_system_operation_rpc.cancel_maintenance(n_uuid, request_id=req_id))
            return operation

    @classmethod
    def handle_progress(cls, node_uuid: str, data: dict[str, object]) -> None:
        """处理节点上报的维护进度：更新进度快照、追加脱敏日志并发布进度事件。

        Args:
            node_uuid: 节点 UUID。
            data: 节点上报的进度数据。
        """
        operation = NodeMaintenanceOperation.objects.filter(operation_id=data.get("request_id"), node_id=node_uuid).first()
        if operation is None:
            return
        progress = {key: value for key, value in data.items() if key in {"phase", "current_package", "completed", "total", "output_truncated", "profile", "preflight"}}
        output = data.get("output")
        with transaction.atomic():
            operation = NodeMaintenanceOperation.objects.select_for_update().get(pk=operation.pk)
            operation.progress = progress
            operation.save(update_fields=["progress"])
            if isinstance(output, str) and output:
                sequence = (operation.logs.order_by("-sequence").values_list("sequence", flat=True).first() or 0) + 1
                NodeMaintenanceLog.objects.create(operation=operation, sequence=sequence, stream=str(data.get("stream") or "stdout")[:16], content=_redact(output))
            snapshot = operation_to_dict(operation)
            from src.apps.node_manager.services.system_maintenance_events import publish_maintenance_event
            transaction.on_commit(lambda operation_id=str(operation.operation_id), payload=snapshot: publish_maintenance_event(operation_id, {"event": "progress", "operation": payload}))

    @classmethod
    def handle_result(cls, node_uuid: str, data: dict[str, object]) -> None:
        """处理节点上报的维护最终结果：结算任务状态、回写重启需求并发布结果事件。

        Args:
            node_uuid: 节点 UUID。
            data: 节点上报的结果数据。
        """
        with transaction.atomic():
            operation = NodeMaintenanceOperation.objects.select_for_update().filter(operation_id=data.get("request_id"), node_id=node_uuid).first()
            if operation is None:
                return
            status = str(data.get("status") or "failed")
            from src.apps.os_package_proxy.services.sessions import revoke_task
            revoke_task(str(operation.operation_id))
            if operation.status == NodeMaintenanceOperation.Status.CANCELLED or status == "cancelled":
                operation.status = NodeMaintenanceOperation.Status.CANCELLED
            elif status == "succeeded":
                operation.status = NodeMaintenanceOperation.Status.SUCCEEDED
            elif status == "partially_succeeded":
                operation.status = NodeMaintenanceOperation.Status.PARTIALLY_SUCCEEDED
            else:
                operation.status = NodeMaintenanceOperation.Status.FAILED
            operation.result = {key: value for key, value in data.items() if key in {"exit_code", "preflight", "reboot_required", "result"}}
            operation.error_code = str(data.get("error_code") or "")[:64]
            operation.error_message = _redact(str(data.get("error_message") or ""))[:1024]
            operation.reboot_required = bool(data.get("reboot_required", False))
            if operation.reboot_required and operation.status == NodeMaintenanceOperation.Status.SUCCEEDED:
                operation.status = NodeMaintenanceOperation.Status.REBOOT_REQUIRED
            operation.completed_at = timezone.now()
            operation.save(update_fields=["status", "result", "error_code", "error_message", "reboot_required", "completed_at"])
            NodeSystemProfile.objects.filter(node_id=node_uuid).update(reboot_required=operation.reboot_required)
            cls._audit(operation, operation.requested_by_id, "完成", operation.status)
            snapshot = operation_to_dict(operation)
            from src.apps.node_manager.services.system_maintenance_events import publish_maintenance_event
            transaction.on_commit(lambda operation_id=str(operation.operation_id), payload=snapshot: publish_maintenance_event(operation_id, {"event": "result", "operation": payload}))

    @staticmethod
    def _audit(operation: NodeMaintenanceOperation, actor_id: int | None, action: str, result: str) -> None:
        """写入维护任务审计事件；内容与结果均经脱敏处理。

        Args:
            operation: 维护操作模型对象。
            actor_id: 操作者用户 ID。
            action: 审计动作（如提交、确认、下发、取消、完成）。
            result: 审计结果描述。
        """
        from src.apps.core.audit.publisher import default_audit_publisher
        default_audit_publisher.write(
            action_id="node_manager.system_maintenance", actor=actor_id, node=operation.node,
            target_type="node_maintenance_operation", target_id=str(operation.operation_id),
            related_node_uuid=str(operation.node_id),
            content=f"节点维护{action}: {operation.operation}; 结果: {_redact(result)}",
            payload={
                "operation_id": str(operation.operation_id), "operation": operation.operation,
                "risk_level": operation.risk_level, "status": operation.status,
                "result": _redact(result), "error_code": operation.error_code,
                "reboot_required": operation.reboot_required,
                "request": {
                    "packages": list(operation.packages), "update_ids": list(operation.update_ids),
                    "query": _redact(operation.query), "package_kind": operation.package_kind,
                },
                "system": {
                    "os_family": operation.profile_snapshot.get("os_family", ""),
                    "product_name": operation.profile_snapshot.get("product_name", ""),
                    "package_manager": operation.profile_snapshot.get("package_manager", ""),
                },
                "preflight": _redact_audit_value(operation.preflight),
                "confirmation": {
                    "required": operation.operation in CONFIRM_OPERATIONS,
                    "used_at": operation.confirmation_used_at.isoformat() if operation.confirmation_used_at else None,
                },
                "approval_request_id": str(operation.approval_request_id or ""),
                "result_summary": _redact_audit_value(operation.result),
                "raw_log_reference": f"node_maintenance_operations/{operation.operation_id}",
            },
            idempotency_key=f"node-maintenance-audit:{operation.operation_id}:{action}:{operation.status}",
        )


def _redact_audit_value(value: object, depth: int = 0) -> object:
    """审计只保留有界、脱敏的结构化摘要，不把节点原始输出复制到通用审计中。"""
    if depth >= 4:
        return "[truncated]"
    if isinstance(value, str):
        return _redact(value)[:1024]
    if isinstance(value, dict):
        return {str(key)[:64]: _redact_audit_value(item, depth + 1) for key, item in list(value.items())[:64]}
    if isinstance(value, (list, tuple)):
        return [_redact_audit_value(item, depth + 1) for item in value[:64]]
    if isinstance(value, (bool, int, float)) or value is None:
        return value
    return _redact(str(value))[:1024]
