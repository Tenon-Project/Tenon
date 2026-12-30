"""集群滚动维护的编排状态机；只协调既有节点维护服务，不接触领域插件私有模型。"""
from __future__ import annotations

import hashlib
import re
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from django.db import IntegrityError, transaction
from django.utils import timezone

from src.apps.node_manager.models import (
    ClusterMaintenanceBatch,
    ClusterMaintenanceNodeRun,
    ClusterMaintenanceRun,
    HealthGateResult,
    NodeMaintenancePreview,
    Node,
    Node_BaseInfo,
)


IDEMPOTENCY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{7,95}$")
SUPPORTED_ACTIONS = frozenset({
    "system_maintenance", "system_operation", "system_management", "maintenance_preview", "package_cache_preview", "agent_upgrade",
})
CLUSTER_MAINTENANCE_OPERATIONS = frozenset({
    "install_packages",
    "remove_packages",
    "upgrade_packages",
    "install_system_updates",
    "upgrade_all_packages",
})
CLUSTER_SERVICE_OPERATIONS = frozenset({"start", "stop", "restart", "reload", "enable", "disable"})
# Node 端仅声明可安全新增的规则能力；不能把未实现按 resource_id 定位替换的
# ``update`` 伪装成滚动维护操作。
CLUSTER_FIREWALL_OPERATIONS = frozenset({"create"})


class ClusterMaintenanceError(Exception):
    """集群滚动维护编排错误：携带错误码、错误信息与 HTTP 状态码。"""

    def __init__(self, code: str, message: str, http_status: int = 400):
        """以错误码、错误信息与 HTTP 状态码初始化。"""
        super().__init__(message)
        self.code, self.message, self.http_status = code, message, http_status


def validate_action_snapshot(action_type: str, snapshot: object) -> dict[str, object]:
    """冻结已具备集群适配器的操作快照，拒绝没有恢复语义的节点操作。"""
    if not isinstance(snapshot, dict):
        raise ClusterMaintenanceError("CLUSTER_ACTION_SNAPSHOT_INVALID", "集群维护操作快照必须是对象")
    if action_type == "system_maintenance":
        allowed_snapshot = {"operation", "packages", "query", "package_kind"}
        unknown_snapshot = set(snapshot) - allowed_snapshot
        if unknown_snapshot:
            raise ClusterMaintenanceError("CLUSTER_ACTION_SNAPSHOT_INVALID", f"系统维护快照包含未知字段: {sorted(unknown_snapshot)}")
        from src.apps.node_manager.services.system_maintenance import MaintenanceError, NodeMaintenanceService

        try:
            command = NodeMaintenanceService.validate_request({
                "operation": snapshot.get("operation", ""),
                "packages": snapshot.get("packages", []),
                "query": snapshot.get("query", ""),
                "package_kind": snapshot.get("package_kind", "formula"),
                "idempotency_key": "",
            })
        except MaintenanceError as exc:
            raise ClusterMaintenanceError("CLUSTER_ACTION_SNAPSHOT_INVALID", exc.message) from exc
        if command.operation not in CLUSTER_MAINTENANCE_OPERATIONS:
            raise ClusterMaintenanceError(
                "CLUSTER_ACTION_ADAPTER_MISSING",
                "该系统维护操作尚未配置集群审批和恢复适配器",
            )
        if command.query:
            raise ClusterMaintenanceError("CLUSTER_ACTION_SNAPSHOT_INVALID", "当前集群维护操作不接受查询词或无关软件包")
        return {
            "operation": command.operation,
            "packages": list(command.packages),
            "query": "",
            "package_kind": command.package_kind,
        }
    if action_type == "system_operation":
        if set(snapshot) != {"operation"}:
            raise ClusterMaintenanceError("CLUSTER_ACTION_SNAPSHOT_INVALID", "节点系统操作快照仅接受 operation")
        operation = snapshot.get("operation")
        if operation not in {"reboot", "shutdown"}:
            raise ClusterMaintenanceError("CLUSTER_ACTION_SNAPSHOT_INVALID", "不支持的节点系统操作")
        return {"operation": operation}
    if action_type == "system_management":
        allowed_snapshot = {"domain", "operation", "resource_id", "service_ids", "rule", "preview_operation"}
        unknown_snapshot = set(snapshot) - allowed_snapshot
        if unknown_snapshot:
            raise ClusterMaintenanceError("CLUSTER_ACTION_SNAPSHOT_INVALID", f"系统管理快照包含未知字段: {sorted(unknown_snapshot)}")
        from src.apps.node_manager.serializers import NodeSystemManagementRequestSerializer

        serializer = NodeSystemManagementRequestSerializer(data={
            **snapshot,
            "idempotency_key": "cluster-system-management-validation",
        })
        if not serializer.is_valid():
            raise ClusterMaintenanceError("CLUSTER_ACTION_SNAPSHOT_INVALID", str(serializer.errors))
        data = serializer.validated_data
        domain, operation = data["domain"], data["operation"]
        if domain == "service" and operation not in CLUSTER_SERVICE_OPERATIONS:
            raise ClusterMaintenanceError("CLUSTER_ACTION_ADAPTER_MISSING", "该服务操作尚未配置集群恢复适配器")
        if domain == "firewall" and operation not in CLUSTER_FIREWALL_OPERATIONS:
            raise ClusterMaintenanceError("CLUSTER_ACTION_ADAPTER_MISSING", "该防火墙操作尚未配置集群恢复适配器")
        return {
            "domain": domain,
            "operation": operation,
            "resource_id": data["resource_id"],
            "service_ids": list(data["service_ids"]),
            "rule": data.get("rule"),
            "preview_operation": data["preview_operation"],
        }
    if action_type in {"maintenance_preview", "package_cache_preview"}:
        if set(snapshot) != {"selections"} or not isinstance(snapshot.get("selections"), list):
            label = "Docker" if action_type == "maintenance_preview" else "包缓存"
            raise ClusterMaintenanceError("CLUSTER_ACTION_SNAPSHOT_INVALID", f"{label}集群维护快照仅接受 selections")
        selections: list[dict[str, object]] = []
        for item in snapshot["selections"]:
            if not isinstance(item, dict) or set(item) != {"node_uuid", "preview_id", "snapshot_sha256", "resource_ids", "allow_volume_deletion"}:
                raise ClusterMaintenanceError("CLUSTER_ACTION_SNAPSHOT_INVALID", "集群维护预览选择项字段非法")
            try:
                node_uuid, preview_id = str(uuid.UUID(str(item["node_uuid"]))), str(uuid.UUID(str(item["preview_id"])))
            except (ValueError, TypeError, AttributeError) as exc:
                raise ClusterMaintenanceError("CLUSTER_ACTION_SNAPSHOT_INVALID", "集群维护预览选择项 UUID 非法") from exc
            snapshot_sha256 = item["snapshot_sha256"]
            resource_ids = item["resource_ids"]
            allow_volume_deletion = item["allow_volume_deletion"]
            if not isinstance(snapshot_sha256, str) or not re.fullmatch(r"[a-f0-9]{64}", snapshot_sha256):
                raise ClusterMaintenanceError("CLUSTER_ACTION_SNAPSHOT_INVALID", "维护预览哈希非法")
            if not isinstance(resource_ids, list) or not 1 <= len(resource_ids) <= 500 or len(set(resource_ids)) != len(resource_ids) or any(not isinstance(value, str) or not 1 <= len(value) <= 256 for value in resource_ids):
                raise ClusterMaintenanceError("CLUSTER_ACTION_SNAPSHOT_INVALID", "维护预览资源选择非法")
            if not isinstance(allow_volume_deletion, bool) or (action_type == "package_cache_preview" and allow_volume_deletion):
                raise ClusterMaintenanceError("CLUSTER_ACTION_SNAPSHOT_INVALID", "数据卷删除标志非法")
            selections.append({"node_uuid": node_uuid, "preview_id": preview_id, "snapshot_sha256": snapshot_sha256, "resource_ids": resource_ids, "allow_volume_deletion": allow_volume_deletion})
        if len({item["node_uuid"] for item in selections}) != len(selections):
            raise ClusterMaintenanceError("CLUSTER_ACTION_SNAPSHOT_INVALID", "每个节点只能选择一个 Docker 预览")
        return {"selections": selections}
    if action_type == "agent_upgrade":
        allowed = {"target_version", "source_url", "source_sha256", "requirements_url", "requirements_sha256", "wheelhouse_url", "wheelhouse_sha256"}
        if set(snapshot) - allowed:
            raise ClusterMaintenanceError("CLUSTER_ACTION_SNAPSHOT_INVALID", "Agent 升级快照包含未知字段")
        from src.apps.node_manager.services.agent_upgrade import AgentUpgradeError, AgentUpgradeRequest
        try:
            command = AgentUpgradeRequest(
                target_version=str(snapshot.get("target_version") or ""), source_url=str(snapshot.get("source_url") or ""),
                source_sha256=str(snapshot.get("source_sha256") or ""), requirements_url=str(snapshot.get("requirements_url") or ""),
                requirements_sha256=str(snapshot.get("requirements_sha256") or ""), idempotency_key="cluster-agent-upgrade-validation", wheelhouse_url=str(snapshot.get("wheelhouse_url") or ""), wheelhouse_sha256=str(snapshot.get("wheelhouse_sha256") or ""),
            )
            # 复用同一受限 DTO 验证，但不生成实际 request id 或下发动作。
            from src.apps.node_manager.services.agent_upgrade import _payload
            frozen = _payload(command, str(uuid.uuid4()))
        except AgentUpgradeError as exc:
            raise ClusterMaintenanceError("CLUSTER_ACTION_SNAPSHOT_INVALID", exc.message) from exc
        frozen.pop("request_id", None)
        return frozen
    raise ClusterMaintenanceError("CLUSTER_ACTION_INVALID", "不支持的集群维护操作")


@dataclass(frozen=True)
class ClusterMaintenanceRequest:
    """集群滚动维护创建命令：目标节点、操作快照、批次与可用性策略。"""

    node_uuids: tuple[str, ...]
    action_type: str
    action_snapshot: dict[str, object]
    batch_size: int
    canary: bool
    max_unavailable: int
    idempotency_key: str
    deadline_at: datetime
    batch_percentage: int | None = None
    health_policy: dict[str, object] = field(default_factory=dict)
    batch_interval_seconds: int = 0
    max_concurrent: int | None = None


def validate_health_policy(value: object) -> dict[str, object]:
    """冻结可由 Panel 本身验证的健康条件；领域服务健康仍只通过 Hook 扩展。"""
    if not isinstance(value, dict):
        raise ClusterMaintenanceError("HEALTH_POLICY_INVALID", "健康闸门策略必须是对象")
    allowed = {
        "minimum_agent_version", "require_time_synchronized",
        "timeout_seconds", "retry_interval_seconds", "max_attempts",
    }
    unknown = set(value) - allowed
    if unknown:
        raise ClusterMaintenanceError("HEALTH_POLICY_INVALID", f"健康闸门策略包含未知字段: {sorted(unknown)}")
    minimum_agent_version = value.get("minimum_agent_version", "")
    require_time_synchronized = value.get("require_time_synchronized", False)
    timeout_seconds = value.get("timeout_seconds", 300)
    retry_interval_seconds = value.get("retry_interval_seconds", 30)
    max_attempts = value.get("max_attempts", 3)
    if not isinstance(minimum_agent_version, str) or len(minimum_agent_version) > 64:
        raise ClusterMaintenanceError("HEALTH_POLICY_INVALID", "最低 Agent 版本非法")
    if not isinstance(require_time_synchronized, bool):
        raise ClusterMaintenanceError("HEALTH_POLICY_INVALID", "时间同步健康条件非法")
    if not isinstance(timeout_seconds, int) or isinstance(timeout_seconds, bool) or not 30 <= timeout_seconds <= 3600:
        raise ClusterMaintenanceError("HEALTH_POLICY_INVALID", "健康闸门超时必须在 30 到 3600 秒之间")
    if not isinstance(retry_interval_seconds, int) or isinstance(retry_interval_seconds, bool) or not 10 <= retry_interval_seconds <= 300:
        raise ClusterMaintenanceError("HEALTH_POLICY_INVALID", "健康闸门重试间隔必须在 10 到 300 秒之间")
    if not isinstance(max_attempts, int) or isinstance(max_attempts, bool) or not 1 <= max_attempts <= 20:
        raise ClusterMaintenanceError("HEALTH_POLICY_INVALID", "健康闸门最大尝试次数必须在 1 到 20 之间")
    return {
        "minimum_agent_version": minimum_agent_version,
        "require_time_synchronized": require_time_synchronized,
        "timeout_seconds": timeout_seconds,
        "retry_interval_seconds": retry_interval_seconds,
        "max_attempts": max_attempts,
    }


def run_to_dict(run: ClusterMaintenanceRun) -> dict[str, object]:
    """把集群维护运行记录转换为 API 响应 dict。

    Args:
        run: 集群维护运行记录。

    Returns:
        含运行 ID、状态、操作快照与批次策略的 dict。
    """
    return {
        "run_id": str(run.run_id), "status": run.status, "action_type": run.action_type,
        "action_snapshot": run.action_snapshot, "target_snapshot": run.target_snapshot,
        "batch_policy": run.batch_policy, "approval_request_id": str(run.approval_request_id or ""),
        "deadline_at": run.deadline_at, "failure_reason": run.failure_reason,
    }


class ClusterMaintenanceService:
    """集群滚动维护编排服务：草稿、审批、批次推进、健康闸门与恢复。"""

    @classmethod
    def create(cls, command: ClusterMaintenanceRequest, *, actor) -> ClusterMaintenanceRun:
        """校验操作快照、批次与可用性策略后创建草稿态运行并冻结批次。

        Args:
            command: 创建命令。
            actor: 发起人。

        Returns:
            新建或幂等复用的集群维护运行。

        Raises:
            ClusterMaintenanceError: 操作不支持、快照非法、幂等键冲突、目标节点
                不存在或离线、批次/可用性策略非法、截止时间在过去。
        """
        if command.action_type not in SUPPORTED_ACTIONS:
            raise ClusterMaintenanceError("CLUSTER_ACTION_INVALID", "不支持的集群维护操作")
        action_snapshot = validate_action_snapshot(command.action_type, command.action_snapshot)
        health_policy = validate_health_policy(command.health_policy)
        if not IDEMPOTENCY_RE.fullmatch(command.idempotency_key):
            raise ClusterMaintenanceError("IDEMPOTENCY_KEY_INVALID", "幂等键非法")
        if not command.node_uuids or len(command.node_uuids) > 500 or len(set(command.node_uuids)) != len(command.node_uuids):
            raise ClusterMaintenanceError("CLUSTER_TARGET_INVALID", "节点范围必须是 1 到 500 个不重复节点")
        if command.batch_size < 1 or command.batch_size > 100:
            raise ClusterMaintenanceError("BATCH_POLICY_INVALID", "批次大小必须在 1 到 100 之间")
        if command.batch_percentage is not None and not 1 <= command.batch_percentage <= 100:
            raise ClusterMaintenanceError("BATCH_POLICY_INVALID", "批次百分比必须在 1 到 100 之间")
        if command.max_concurrent is not None and (
            not isinstance(command.max_concurrent, int)
            or isinstance(command.max_concurrent, bool)
            or not 1 <= command.max_concurrent <= 100
        ):
            raise ClusterMaintenanceError("BATCH_POLICY_INVALID", "最大并发节点数必须在 1 到 100 之间")
        if not isinstance(command.batch_interval_seconds, int) or isinstance(command.batch_interval_seconds, bool) or not 0 <= command.batch_interval_seconds <= 3600:
            raise ClusterMaintenanceError("BATCH_POLICY_INVALID", "批次间隔必须在 0 到 3600 秒之间")
        requested_batch_size = command.batch_size if command.batch_percentage is None else max(
            1, (len(command.node_uuids) * command.batch_percentage + 99) // 100,
        )
        effective_batch_size = min(requested_batch_size, command.max_concurrent or requested_batch_size)
        if command.max_unavailable < 1 or command.max_unavailable < min(effective_batch_size, len(command.node_uuids)):
            raise ClusterMaintenanceError("AVAILABILITY_POLICY_INVALID", "最大不可用节点数不能小于单批节点数")
        if command.deadline_at <= timezone.now():
            raise ClusterMaintenanceError("CLUSTER_DEADLINE_INVALID", "滚动维护截止时间必须在未来")
        policy = {
            "batch_size": command.batch_size,
            "batch_percentage": command.batch_percentage,
            "requested_batch_size": requested_batch_size,
            "effective_batch_size": effective_batch_size,
            "max_concurrent": command.max_concurrent,
            "canary": command.canary,
            "max_unavailable": command.max_unavailable,
            "batch_interval_seconds": command.batch_interval_seconds,
            "health_policy": health_policy,
        }
        requested_target_ids = tuple(sorted(command.node_uuids))

        with transaction.atomic():
            existing = ClusterMaintenanceRun.objects.select_for_update().filter(
                requested_by=actor, idempotency_key=command.idempotency_key,
            ).first()
            if existing is not None:
                existing_snapshot = dict(existing.action_snapshot)
                if command.action_type in {"maintenance_preview", "package_cache_preview"}:
                    existing_snapshot.pop("volume_deletion", None)
                existing_target_ids = tuple(sorted(str(item.get("node_uuid") or "") for item in existing.target_snapshot))
                if (
                    existing.action_type != command.action_type
                    or existing_snapshot != action_snapshot
                    or existing_target_ids != requested_target_ids
                    or existing.batch_policy != policy
                ):
                    raise ClusterMaintenanceError("IDEMPOTENCY_KEY_CONFLICT", "幂等键已用于不同维护请求", 409)
                return existing
            nodes = list(Node.objects.select_for_update().filter(uuid__in=command.node_uuids).order_by("uuid"))
            if len(nodes) != len(command.node_uuids):
                raise ClusterMaintenanceError("CLUSTER_TARGET_NOT_FOUND", "存在不存在的目标节点", 404)
            online_ids = set(Node_BaseInfo.objects.filter(node__in=nodes, online=True).values_list("node_id", flat=True))
            if len(online_ids) != len(nodes):
                raise ClusterMaintenanceError("CLUSTER_TARGET_OFFLINE", "所有目标节点必须在线", 409)
            node_operation_snapshots: dict[str, dict[str, object]] = {}
            if command.action_type in {"maintenance_preview", "package_cache_preview"}:
                from src.apps.node_manager.services.maintenance_preview import MaintenancePreviewService

                minimum_protocol = 22 if command.action_type == "maintenance_preview" else 20
                unsupported = [node.name for node in nodes if node.protocol_version < minimum_protocol]
                if unsupported:
                    raise ClusterMaintenanceError(
                        "CLUSTER_NODE_PROTOCOL_UNSUPPORTED",
                        f"目标节点不支持当前维护预览执行协议: {', '.join(unsupported[:5])}",
                        409,
                    )
                selections = action_snapshot["selections"]
                expected_kind = "docker_space" if command.action_type == "maintenance_preview" else "package_cache"
                preview_label = "Docker" if expected_kind == "docker_space" else "包缓存"
                if {item["node_uuid"] for item in selections} != {str(node.uuid) for node in nodes}:
                    raise ClusterMaintenanceError("CLUSTER_ACTION_SNAPSHOT_INVALID", f"{preview_label}预览选择必须与目标节点一一对应")
                includes_volume_deletion = False
                for selection in selections:
                    preview = NodeMaintenancePreview.objects.select_for_update().filter(
                        preview_id=selection["preview_id"], node_id=selection["node_uuid"], requested_by=actor,
                    ).first()
                    if preview is None or preview.kind != expected_kind:
                        raise ClusterMaintenanceError("CLUSTER_ACTION_SNAPSHOT_INVALID", f"{preview_label}预览不存在或不属于当前操作者", 409)
                    try:
                        frozen = MaintenancePreviewService.freeze_execution_selection(
                            preview_id=str(preview.preview_id), snapshot_sha256=str(selection["snapshot_sha256"]),
                            resource_ids=tuple(selection["resource_ids"]), allow_volume_deletion=bool(selection["allow_volume_deletion"]),
                            idempotency_key=hashlib.sha256(
                                f"cluster-maintenance:{command.idempotency_key}:{preview.preview_id}".encode(),
                            ).hexdigest(),
                        )
                    except ValueError as exc:
                        raise ClusterMaintenanceError("CLUSTER_ACTION_SNAPSHOT_INVALID", str(exc), 409) from exc
                    includes_volume_deletion = includes_volume_deletion or (expected_kind == "docker_space" and frozen.items.filter(
                        resource_type="volume", resource_id__in=frozen.selected_resource_ids,
                    ).exists())
                    node_operation_snapshots[str(frozen.node_id)] = {
                        "preview_id": str(frozen.preview_id), "execution_request_id": str(frozen.execution_request_id),
                    }
                action_snapshot = {**action_snapshot, "volume_deletion": includes_volume_deletion}
            target_snapshot = [
                {"node_uuid": str(node.uuid), "name": node.name, "group_ids": sorted(node.group_memberships.values_list("group_id", flat=True))}
                for node in nodes
            ]
            try:
                run = ClusterMaintenanceRun.objects.create(
                    requested_by=actor, idempotency_key=command.idempotency_key,
                    action_type=command.action_type, action_snapshot=action_snapshot,
                    target_snapshot=target_snapshot, batch_policy=policy, deadline_at=command.deadline_at,
                )
            except IntegrityError as exc:
                raise ClusterMaintenanceError("CLUSTER_MAINTENANCE_CONFLICT", "集群维护请求冲突", 409) from exc
            for ordinal, snapshot in enumerate(cls._batches(target_snapshot, effective_batch_size, command.canary), start=1):
                batch = ClusterMaintenanceBatch.objects.create(run=run, ordinal=ordinal, target_snapshot=snapshot)
                ClusterMaintenanceNodeRun.objects.bulk_create([
                    ClusterMaintenanceNodeRun(
                        run=run, batch=batch, node_id=item["node_uuid"], target_snapshot=item,
                        operation_snapshot=node_operation_snapshots.get(str(item["node_uuid"]), action_snapshot),
                        recovery_action={"kind": "exit_maintenance_mode", "status": "not_started"},
                        deadline_at=command.deadline_at,
                    ) for item in snapshot
                ])
            transaction.on_commit(lambda: cls._audit(str(run.run_id), "created"))
            return run

    @classmethod
    def submit(cls, run_id: str) -> ClusterMaintenanceRun:
        """执行全局在线预检后请求一次集群审批；审批创建和审计均在提交后运行。"""
        with transaction.atomic():
            run = ClusterMaintenanceRun.objects.select_for_update().filter(run_id=run_id).first()
            if run is None:
                raise ClusterMaintenanceError("CLUSTER_RUN_NOT_FOUND", "集群维护任务不存在", 404)
            if run.status != ClusterMaintenanceRun.Status.DRAFT:
                return run
            target_ids = [item["node_uuid"] for item in run.target_snapshot]
            online = Node_BaseInfo.objects.filter(node_id__in=target_ids, online=True).count()
            if online != len(target_ids):
                run.status, run.failure_reason = ClusterMaintenanceRun.Status.FAILED, "全局预检发现目标节点离线"
                run.save(update_fields=["status", "failure_reason"])
                transaction.on_commit(lambda: cls._audit(str(run.run_id), "precheck_failed"))
                return run
            run.status = ClusterMaintenanceRun.Status.PRECHECKING
            run.save(update_fields=["status"])
            transaction.on_commit(lambda: cls.request_approval(str(run.run_id)))
            return run

    @classmethod
    def request_approval(cls, run_id: str) -> None:
        """为预检通过的运行向 Guard 请求一次集群审批。

        直接通过时进入维护；需审批时置为等待审批；审批创建失败时标记运行失败。

        Args:
            run_id: 集群维护运行 ID。
        """
        run = ClusterMaintenanceRun.objects.filter(run_id=run_id, status=ClusterMaintenanceRun.Status.PRECHECKING).first()
        if run is None:
            return
        try:
            from src.apps.core.guard.contracts import (
                ActorKind,
                GuardActor,
                GuardIntent,
                Outcome,
                ScopeRef,
            )
            from src.apps.core.guard.services.entry import GuardEntry

            node_uuids = tuple(str(item.get("node_uuid")) for item in run.target_snapshot)
            guard_result = GuardEntry().submit(
                GuardIntent(
                    kind_id="cluster.maintenance.run",
                    payload={
                        "run_id": str(run.run_id),
                        "action_type": run.action_type,
                        "node_uuids": node_uuids,
                        "volume_deletion": bool(run.action_snapshot.get("volume_deletion")),
                    },
                    scope=ScopeRef(kind="system", id="cluster_maintenance"),
                ),
                GuardActor(kind=ActorKind.USER, user_id=run.requested_by_id),
                idempotency_key=f"cluster-maintenance:{run.run_id}",
            )
        except Exception as exc:
            ClusterMaintenanceRun.objects.filter(run_id=run_id, status=ClusterMaintenanceRun.Status.PRECHECKING).update(
                status=ClusterMaintenanceRun.Status.FAILED, failure_reason=f"审批请求创建失败: {str(exc)[:512]}",
            )
            cls._audit(run_id, "approval_failed")
            return
        with transaction.atomic():
            locked = ClusterMaintenanceRun.objects.select_for_update().filter(run_id=run_id, status=ClusterMaintenanceRun.Status.PRECHECKING).first()
            if locked is None:
                return
            if guard_result.outcome is Outcome.PASS:
                locked.status = ClusterMaintenanceRun.Status.ENTERING_MAINTENANCE
                locked.started_at = timezone.now()
                locked.save(update_fields=["status", "started_at"])
                transaction.on_commit(lambda: cls.advance(str(locked.run_id)))
            else:
                locked.status = ClusterMaintenanceRun.Status.WAITING_APPROVAL
                locked.approval_request_id = uuid.UUID(guard_result.guard_id)
                locked.save(update_fields=["status", "approval_request_id"])
            transaction.on_commit(lambda: cls._audit(run_id, "waiting_approval"))

    @classmethod
    def resume_approved(cls, run_id: str, approval_request_id: str) -> bool:
        """审批通过后恢复等待审批的运行并推进批次。

        Args:
            run_id: 集群维护运行 ID。
            approval_request_id: 审批请求 UUID。

        Returns:
            是否成功恢复。

        Raises:
            ClusterMaintenanceError: 审批请求与运行记录不匹配。
        """
        with transaction.atomic():
            run = ClusterMaintenanceRun.objects.select_for_update().filter(run_id=run_id).first()
            if run is None or run.status != ClusterMaintenanceRun.Status.WAITING_APPROVAL:
                return False
            if str(run.approval_request_id) != approval_request_id:
                raise ClusterMaintenanceError("APPROVAL_MISMATCH", "审批请求与集群维护任务不匹配", 409)
            run.status, run.started_at = ClusterMaintenanceRun.Status.ENTERING_MAINTENANCE, timezone.now()
            run.save(update_fields=["status", "started_at"])
            transaction.on_commit(lambda: cls.advance(str(run.run_id)))
            return True

    @classmethod
    def advance(cls, run_id: str) -> None:
        """仅在前一批健康闸门通过后推进一批；进程重启后可由 worker 再次调用。"""
        with transaction.atomic():
            run = ClusterMaintenanceRun.objects.select_for_update().filter(run_id=run_id).first()
            if run is None or run.status not in {ClusterMaintenanceRun.Status.ENTERING_MAINTENANCE, ClusterMaintenanceRun.Status.EXECUTING}:
                return
            batch = run.batches.select_for_update().filter(status=ClusterMaintenanceBatch.Status.PENDING).order_by("ordinal").first()
            if batch is None:
                run.status, run.completed_at = ClusterMaintenanceRun.Status.COMPLETED, timezone.now()
                run.save(update_fields=["status", "completed_at"])
                transaction.on_commit(lambda: cls._audit(run_id, "completed"))
                return
            interval_seconds = int(run.batch_policy.get("batch_interval_seconds", 0))
            if batch.ordinal > 1 and interval_seconds:
                previous = run.batches.filter(ordinal=batch.ordinal - 1).only("completed_at").first()
                if previous is None or previous.completed_at is None:
                    return
                if previous.completed_at + timedelta(seconds=interval_seconds) > timezone.now():
                    return
            batch.status, batch.attempt = ClusterMaintenanceBatch.Status.DRAINING, batch.attempt + 1
            batch.save(update_fields=["status", "attempt"])
            run.status = ClusterMaintenanceRun.Status.DRAINING
            run.save(update_fields=["status"])
            batch_id = str(batch.batch_id)
            transaction.on_commit(lambda: cls._enter_batch(run_id, batch_id))

    @classmethod
    def _enter_batch(cls, run_id: str, batch_id: str) -> None:
        """让批次内各节点进入维护模式；有失败时暂停批次并走恢复流程。

        Args:
            run_id: 集群维护运行 ID。
            batch_id: 批次 ID。
        """
        from src.apps.node_manager.services.maintenance_mode import MaintenanceModeRequest, NodeMaintenanceModeService
        batch = ClusterMaintenanceBatch.objects.select_related("run", "run__requested_by").filter(batch_id=batch_id, run_id=run_id).first()
        if batch is None or batch.status != ClusterMaintenanceBatch.Status.DRAINING:
            return
        failures: list[str] = []
        for node_run in batch.node_runs.select_related("node").filter(status=ClusterMaintenanceNodeRun.Status.PENDING):
            try:
                window = NodeMaintenanceModeService.enter_from_cluster(MaintenanceModeRequest(
                    node_uuid=str(node_run.node_id), reason=f"集群滚动维护 {run_id}",
                    idempotency_key=f"cluster:{run_id}:{node_run.node_id}", expires_at=batch.run.deadline_at,
                    task_strategy="drain",
                ), actor=batch.run.requested_by, cluster_run_id=run_id)
                ClusterMaintenanceNodeRun.objects.filter(node_run_id=node_run.node_run_id).update(
                    maintenance_window=window, status=ClusterMaintenanceNodeRun.Status.DRAINING, attempt=node_run.attempt + 1,
                )
            except Exception as exc:
                failures.append(str(exc)[:256])
                ClusterMaintenanceNodeRun.objects.filter(node_run_id=node_run.node_run_id).update(
                    status=ClusterMaintenanceNodeRun.Status.FAILED, error_code="MAINTENANCE_ENTRY_FAILED", error_message=str(exc)[:1024],
                )
        with transaction.atomic():
            locked = ClusterMaintenanceBatch.objects.select_for_update().select_related("run").get(batch_id=batch_id)
            if failures:
                locked.status = ClusterMaintenanceBatch.Status.PAUSED
                locked.run.status, locked.run.failure_reason = ClusterMaintenanceRun.Status.PAUSED, "；".join(failures)
                locked.run.save(update_fields=["status", "failure_reason"])
            else:
                locked.status, locked.run.status = ClusterMaintenanceBatch.Status.EXECUTING, ClusterMaintenanceRun.Status.EXECUTING
                locked.run.save(update_fields=["status"])
            locked.save(update_fields=["status"])
            transaction.on_commit(lambda: cls._dispatch_batch(run_id, batch_id) if not failures else cls._recover_paused_batch(batch_id))

    @classmethod
    def _dispatch_batch(cls, run_id: str, batch_id: str) -> None:
        """将批准后的批次转换为已有类型化操作；不构造命令或直接发送节点消息。"""
        batch = ClusterMaintenanceBatch.objects.select_related("run", "run__requested_by").filter(batch_id=batch_id, run_id=run_id).first()
        if batch is None or batch.status != ClusterMaintenanceBatch.Status.EXECUTING:
            return
        failures: list[str] = []
        for node_run in batch.node_runs.select_related("node").filter(status=ClusterMaintenanceNodeRun.Status.DRAINING):
            try:
                if batch.run.action_type == "system_maintenance":
                    from src.apps.node_manager.services.system_maintenance import MaintenanceRequest, NodeMaintenanceService
                    payload = node_run.operation_snapshot
                    operation, confirmation = NodeMaintenanceService.create(
                        node=node_run.node,
                        actor=batch.run.requested_by,
                        command=MaintenanceRequest(
                            operation=str(payload.get("operation") or ""),
                            packages=tuple(payload.get("packages") or ()),
                            query=str(payload.get("query") or ""),
                            package_kind=str(payload.get("package_kind") or "formula"),
                            idempotency_key=f"cluster:{run_id}:{node_run.node_id}:maintenance",
                        ),
                        parent_approval_granted=True,
                    )
                    if confirmation or operation.status == operation.Status.WAITING_APPROVAL:
                        raise ClusterMaintenanceError("CLUSTER_ACTION_NEEDS_ADAPTER", "需要二次确认的单节点维护尚未配置集群审批适配器", 409)
                    request_id = operation.operation_id
                elif batch.run.action_type == "system_operation":
                    from src.apps.node_manager.services.system_operations import NodeSystemOperationService, SubmitSystemOperation
                    operation = NodeSystemOperationService.submit(SubmitSystemOperation(
                        node_uuid=str(node_run.node_id), operation=str(node_run.operation_snapshot.get("operation") or ""),
                        idempotency_key=f"cluster:{run_id}:{node_run.node_id}:system", reason=f"集群维护 {run_id}", source="api",
                    ), actor=batch.run.requested_by)
                    request_id = operation.operation_id
                elif batch.run.action_type == "system_management":
                    from src.apps.node_manager.services.system_management import ManagementRequest, NodeSystemManagementService
                    payload = node_run.operation_snapshot
                    operation = NodeSystemManagementService.create(
                        node=node_run.node,
                        actor=batch.run.requested_by,
                        request=ManagementRequest(
                            domain=str(payload.get("domain") or ""),
                            operation=str(payload.get("operation") or ""),
                            resource_id=str(payload.get("resource_id") or ""),
                            service_ids=tuple(payload.get("service_ids") or ()),
                            rule=payload.get("rule") if isinstance(payload.get("rule"), dict) else None,
                            preview_operation=str(payload.get("preview_operation") or "create"),
                            idempotency_key=f"cluster:{run_id}:{node_run.node_id}:management",
                        ),
                        parent_approval_granted=True,
                    )
                    request_id = operation.operation_id
                elif batch.run.action_type in {"maintenance_preview", "package_cache_preview"}:
                    from src.apps.node_manager.services.maintenance_preview import MaintenancePreviewService

                    operation = MaintenancePreviewService.resume_parent_approved_execution(str(node_run.operation_snapshot.get("preview_id") or ""))
                    if str(operation.execution_request_id) != str(node_run.operation_snapshot.get("execution_request_id") or ""):
                        raise ClusterMaintenanceError("CLUSTER_ACTION_SNAPSHOT_INVALID", "冻结维护预览执行请求不匹配", 409)
                    request_id = operation.execution_request_id
                elif batch.run.action_type == "agent_upgrade":
                    from src.apps.node_manager.services.agent_upgrade import AgentUpgradeRequest, AgentUpgradeService
                    payload = node_run.operation_snapshot
                    operation = AgentUpgradeService.create(
                        node_uuid=str(node_run.node_id), actor=batch.run.requested_by,
                        command=AgentUpgradeRequest(
                            target_version=str(payload.get("version") or ""), source_url=str(payload.get("source_url") or ""),
                            source_sha256=str(payload.get("source_sha256") or ""), requirements_url=str(payload.get("requirements_url") or ""),
                            requirements_sha256=str(payload.get("requirements_sha256") or ""), wheelhouse_url=str(payload.get("wheelhouse_url") or ""), wheelhouse_sha256=str(payload.get("wheelhouse_sha256") or ""),
                            idempotency_key=f"cluster:{run_id}:{node_run.node_id}:agent-upgrade",
                        ),
                    )
                    request_id = operation.operation_id
                else:
                    raise ClusterMaintenanceError("CLUSTER_ACTION_ADAPTER_MISSING", "该集群维护操作尚未配置类型化适配器", 409)
                ClusterMaintenanceNodeRun.objects.filter(node_run_id=node_run.node_run_id).update(
                    status=ClusterMaintenanceNodeRun.Status.EXECUTING, operation_request_id=request_id,
                )
            except Exception as exc:
                failures.append(str(exc)[:256])
                ClusterMaintenanceNodeRun.objects.filter(node_run_id=node_run.node_run_id).update(
                    status=ClusterMaintenanceNodeRun.Status.FAILED, error_code="OPERATION_DISPATCH_FAILED", error_message=str(exc)[:1024],
                )
        with transaction.atomic():
            locked = ClusterMaintenanceBatch.objects.select_for_update().select_related("run").get(batch_id=batch_id)
            if failures:
                locked.status = ClusterMaintenanceBatch.Status.PAUSED
                locked.run.status, locked.run.failure_reason = ClusterMaintenanceRun.Status.PAUSED, "；".join(failures)
                locked.run.save(update_fields=["status", "failure_reason"])
            locked.save(update_fields=["status"])
            transaction.on_commit(lambda: cls._audit(run_id, "operations_dispatched" if not failures else "operation_paused"))
            if failures:
                transaction.on_commit(lambda: cls._recover_paused_batch(batch_id))

    @classmethod
    def reconcile(cls, run_id: str) -> None:
        """从既有单节点操作的持久化状态恢复编排进度，适用于 Worker/Panel 重启。"""
        from src.apps.node_manager.models import NodeAgentUpgradeOperation, NodeMaintenanceOperation, NodeMaintenancePreview, NodeSystemManagementOperation, NodeSystemOperation

        run = ClusterMaintenanceRun.objects.filter(run_id=run_id).first()
        if run is None or run.status not in ClusterMaintenanceRun.ACTIVE_STATUSES:
            return
        for node_run in run.node_runs.filter(status=ClusterMaintenanceNodeRun.Status.EXECUTING):
            if run.action_type == "system_maintenance":
                operation = NodeMaintenanceOperation.objects.filter(operation_id=node_run.operation_request_id).first()
                successful = {NodeMaintenanceOperation.Status.SUCCEEDED, NodeMaintenanceOperation.Status.PARTIALLY_SUCCEEDED, NodeMaintenanceOperation.Status.REBOOT_REQUIRED}
                failed = {NodeMaintenanceOperation.Status.FAILED, NodeMaintenanceOperation.Status.CANCELLED}
            elif run.action_type == "system_operation":
                operation = NodeSystemOperation.objects.filter(operation_id=node_run.operation_request_id).first()
                successful = {NodeSystemOperation.Status.SUCCEEDED}
                failed = {NodeSystemOperation.Status.FAILED, NodeSystemOperation.Status.TIMEOUT, NodeSystemOperation.Status.CANCELLED}
            elif run.action_type == "system_management":
                operation = NodeSystemManagementOperation.objects.filter(operation_id=node_run.operation_request_id).first()
                successful = {NodeSystemManagementOperation.Status.SUCCEEDED}
                failed = {NodeSystemManagementOperation.Status.FAILED, NodeSystemManagementOperation.Status.TIMEOUT}
            elif run.action_type in {"maintenance_preview", "package_cache_preview"}:
                operation = NodeMaintenancePreview.objects.filter(
                    preview_id=node_run.operation_snapshot.get("preview_id"),
                    execution_request_id=node_run.operation_request_id,
                ).first()
                successful = {NodeMaintenancePreview.Status.EXECUTED}
                failed = {NodeMaintenancePreview.Status.FAILED, NodeMaintenancePreview.Status.CANCELLED, NodeMaintenancePreview.Status.EXPIRED}
            elif run.action_type == "agent_upgrade":
                operation = NodeAgentUpgradeOperation.objects.filter(operation_id=node_run.operation_request_id).first()
                successful = {NodeAgentUpgradeOperation.Status.SUCCEEDED}
                failed = {NodeAgentUpgradeOperation.Status.FAILED, NodeAgentUpgradeOperation.Status.TIMEOUT}
            else:
                continue
            if operation is None or operation.status not in successful | failed:
                continue
            if operation.status in successful:
                ClusterMaintenanceNodeRun.objects.filter(node_run_id=node_run.node_run_id, status=ClusterMaintenanceNodeRun.Status.EXECUTING).update(
                    status=ClusterMaintenanceNodeRun.Status.WAITING_HEALTH_GATE,
                    result={"operation_status": operation.status},
                )
            else:
                ClusterMaintenanceNodeRun.objects.filter(node_run_id=node_run.node_run_id, status=ClusterMaintenanceNodeRun.Status.EXECUTING).update(
                    status=ClusterMaintenanceNodeRun.Status.FAILED, error_code="NODE_OPERATION_FAILED", error_message=getattr(operation, "error_message", "")[:1024],
                )
        for batch in run.batches.filter(status=ClusterMaintenanceBatch.Status.EXECUTING):
            statuses = set(batch.node_runs.values_list("status", flat=True))
            with transaction.atomic():
                locked = ClusterMaintenanceBatch.objects.select_for_update().select_related("run").get(batch_id=batch.batch_id)
                if ClusterMaintenanceNodeRun.Status.FAILED in statuses:
                    locked.status, locked.run.status = ClusterMaintenanceBatch.Status.PAUSED, ClusterMaintenanceRun.Status.PAUSED
                    locked.run.failure_reason = "节点操作失败，等待人工处理"
                    locked.run.save(update_fields=["status", "failure_reason"])
                elif statuses == {ClusterMaintenanceNodeRun.Status.WAITING_HEALTH_GATE}:
                    locked.status, locked.run.status = ClusterMaintenanceBatch.Status.WAITING_HEALTH_GATE, ClusterMaintenanceRun.Status.WAITING_HEALTH_GATE
                    health_deadline = min(
                        locked.run.deadline_at,
                        timezone.now() + timedelta(seconds=validate_health_policy(
                            locked.run.batch_policy.get("health_policy", {}),
                        )["timeout_seconds"]),
                    )
                    locked.health_deadline_at = health_deadline
                    locked.save(update_fields=["status", "health_deadline_at"])
                    locked.run.save(update_fields=["status"])
                    HealthGateResult.objects.get_or_create(
                        run=locked.run, batch=locked, check_name="node_online",
                        defaults={"deadline_at": health_deadline},
                    )
                else:
                    continue
                locked.save(update_fields=["status"])
                if locked.status == ClusterMaintenanceBatch.Status.WAITING_HEALTH_GATE:
                    transaction.on_commit(lambda _run=str(locked.run_id): cls._audit(_run, "health_gate"))
                else:
                    transaction.on_commit(lambda _run=str(locked.run_id): cls._audit(_run, "node_failed"))
                    transaction.on_commit(lambda _batch=str(locked.batch_id): cls._recover_paused_batch(_batch))

    @classmethod
    def evaluate_health_gate(cls, batch_id: str) -> None:
        """执行持久化健康闸门；可由 worker 重试，不依赖消费端内存状态。"""
        batch = ClusterMaintenanceBatch.objects.select_related("run").filter(
            batch_id=batch_id, status=ClusterMaintenanceBatch.Status.WAITING_HEALTH_GATE,
        ).first()
        if batch is None:
            return
        gate = HealthGateResult.objects.filter(run=batch.run, batch=batch, check_name="node_online").first()
        if gate is None or gate.status != HealthGateResult.Status.PENDING:
            return
        from src.apps.node_manager.services.maintenance_hooks import MaintenanceHookService
        from src.apps.node_manager.models import NodeInventorySnapshot, NodePackageSnapshot
        from src.apps.node_manager.services.patch_assessment import _compare_versions
        failures: list[str] = []
        health_policy = validate_health_policy(batch.run.batch_policy.get("health_policy", {}))
        now = timezone.now()
        if gate.deadline_at and gate.deadline_at <= now:
            cls._fail_health_gate(batch_id, gate.result_id, "健康闸门检查超时", timed_out=True)
            return
        if gate.checked_at and gate.checked_at + timedelta(seconds=health_policy["retry_interval_seconds"]) > now:
            return
        runs = list(batch.node_runs.only("node_id", "maintenance_window_id").order_by("node_id"))
        for offset in range(0, len(runs), 200):
            group = runs[offset:offset + 200]
            ids = [run.node_id for run in group]
            online = set(Node_BaseInfo.objects.filter(node_id__in=ids, online=True).values_list("node_id", flat=True))
            versions = dict(NodePackageSnapshot.objects.filter(
                node_id__in=online, is_current=True
            ).values_list("node_id", "agent_version")) if health_policy["minimum_agent_version"] else {}
            time_states = dict(NodeInventorySnapshot.objects.filter(
                node_id__in=online, is_current=True
            ).values_list("node_id", "inventory__time_synchronization_state")) if health_policy["require_time_synchronized"] else {}
            for node_run in group:
                if node_run.node_id not in online:
                    failures.append(f"{node_run.node_id}: 节点离线")
                    continue
                if health_policy["minimum_agent_version"]:
                    current = versions.get(node_run.node_id) or ""
                    comparison = _compare_versions(current, str(health_policy["minimum_agent_version"]))
                    if comparison is None or comparison < 0:
                        failures.append(f"{node_run.node_id}: Agent 版本未达到健康闸门要求")
                if health_policy["require_time_synchronized"]:
                    time_state = time_states.get(node_run.node_id)
                    if str(time_state).lower() not in {"synchronized", "synced", "healthy"}:
                        failures.append(f"{node_run.node_id}: 时间同步状态未通过健康闸门")
                if node_run.maintenance_window_id:
                    outcomes = MaintenanceHookService.execute(
                        window_id=str(node_run.maintenance_window_id), hook_name="node.maintenance.health.check",
                    )
                    if any(not outcome.ok for outcome in outcomes):
                        failures.append(f"{node_run.node_id}: 健康 Hook 未通过")
        with transaction.atomic():
            locked = ClusterMaintenanceBatch.objects.select_for_update().select_related("run").get(batch_id=batch_id)
            locked_gate = HealthGateResult.objects.select_for_update().get(result_id=gate.result_id)
            if locked.status != ClusterMaintenanceBatch.Status.WAITING_HEALTH_GATE or locked_gate.status != HealthGateResult.Status.PENDING:
                return
            locked_gate.attempt += 1
            locked_gate.checked_at = now
            locked_gate.result = {"failures": failures}
            if failures and locked_gate.attempt >= health_policy["max_attempts"]:
                locked_gate.status = HealthGateResult.Status.FAILED
                locked.status, locked.run.status = ClusterMaintenanceBatch.Status.PAUSED, ClusterMaintenanceRun.Status.WAITING_MANUAL_RELEASE
                locked.run.failure_reason = "；".join(failures)[:1024]
                locked.run.save(update_fields=["status", "failure_reason"])
            elif failures:
                locked_gate.result = {
                    "failures": failures,
                    "retry_after_seconds": health_policy["retry_interval_seconds"],
                    "remaining_attempts": health_policy["max_attempts"] - locked_gate.attempt,
                }
            else:
                locked_gate.status = HealthGateResult.Status.PASSED
                locked.status, locked.completed_at = ClusterMaintenanceBatch.Status.SUCCEEDED, timezone.now()
                ClusterMaintenanceNodeRun.objects.filter(batch=locked, status=ClusterMaintenanceNodeRun.Status.WAITING_HEALTH_GATE).update(
                    status=ClusterMaintenanceNodeRun.Status.SUCCEEDED, completed_at=timezone.now(),
                )
            locked_gate.save(update_fields=["attempt", "checked_at", "result", "status"])
            locked.save(update_fields=["status", "completed_at"])
            if failures and locked_gate.status == HealthGateResult.Status.FAILED:
                transaction.on_commit(lambda: cls._audit(str(locked.run_id), "health_failed"))
            elif not failures:
                transaction.on_commit(lambda: cls._exit_and_advance(str(locked.run_id), batch_id))

    @classmethod
    def _fail_health_gate(cls, batch_id: str, gate_id: str, reason: str, *, timed_out: bool) -> None:
        """在健康超时后进入人工放行，不把未知节点状态当作健康。"""
        with transaction.atomic():
            batch = ClusterMaintenanceBatch.objects.select_for_update().select_related("run").filter(
                batch_id=batch_id, status=ClusterMaintenanceBatch.Status.WAITING_HEALTH_GATE,
            ).first()
            gate = HealthGateResult.objects.select_for_update().filter(
                result_id=gate_id, status=HealthGateResult.Status.PENDING,
            ).first()
            if batch is None or gate is None or gate.batch_id != batch.batch_id:
                return
            gate.status = HealthGateResult.Status.TIMED_OUT if timed_out else HealthGateResult.Status.FAILED
            gate.checked_at = timezone.now()
            gate.result = {"failures": [reason]}
            gate.save(update_fields=["status", "checked_at", "result"])
            batch.status = ClusterMaintenanceBatch.Status.PAUSED
            batch.run.status = ClusterMaintenanceRun.Status.WAITING_MANUAL_RELEASE
            batch.run.failure_reason = reason
            batch.run.save(update_fields=["status", "failure_reason"])
            batch.save(update_fields=["status"])
            transaction.on_commit(lambda: cls._audit(str(batch.run_id), "health_timed_out" if timed_out else "health_failed"))

    @classmethod
    def _exit_and_advance(cls, run_id: str, batch_id: str) -> None:
        """批次健康闸门通过后退出各节点维护模式并推进下一批。

        任一节点退出失败时暂停运行等待人工处理。

        Args:
            run_id: 集群维护运行 ID。
            batch_id: 已通过闸门的批次 ID。
        """
        from src.apps.node_manager.services.maintenance_mode import NodeMaintenanceModeService
        for window_id in ClusterMaintenanceNodeRun.objects.filter(batch_id=batch_id).exclude(maintenance_window_id__isnull=True).values_list("maintenance_window_id", flat=True):
            try:
                NodeMaintenanceModeService.exit(str(window_id))
            except Exception:
                # 退出失败需人工介入，后续 reconcile 不会越过该批次。
                ClusterMaintenanceRun.objects.filter(run_id=run_id).update(status=ClusterMaintenanceRun.Status.PAUSED, failure_reason="维护模式退出失败")
                cls._audit(run_id, "exit_failed")
                return
        ClusterMaintenanceRun.objects.filter(run_id=run_id, status=ClusterMaintenanceRun.Status.WAITING_HEALTH_GATE).update(status=ClusterMaintenanceRun.Status.EXECUTING)
        cls.advance(run_id)

    @classmethod
    def _recover_paused_batch(cls, batch_id: str) -> None:
        """安全退出失败批次的维护模式。

        节点操作仍在执行时绝不抢先退出；调度器会再次调用本方法。恢复状态和
        原始节点状态均持久化，Panel/Worker 重启不会遗失人工排查所需的信息。
        """
        with transaction.atomic():
            batch = ClusterMaintenanceBatch.objects.select_for_update().select_related("run").filter(
                batch_id=batch_id, status=ClusterMaintenanceBatch.Status.PAUSED,
            ).first()
            if batch is None:
                return
            node_runs = list(batch.node_runs.select_for_update().exclude(maintenance_window_id__isnull=True))
            if any(item.status in {
                ClusterMaintenanceNodeRun.Status.DRAINING,
                ClusterMaintenanceNodeRun.Status.EXECUTING,
            } for item in node_runs):
                return
            candidates = [
                item for item in node_runs
                if isinstance(item.recovery_action, dict)
                # 0026 已存在的运行记录默认是空对象，按未开始恢复处理，避免
                # 升级后历史失败批次永久遗留维护窗口。
                and item.recovery_action.get("status", "not_started") in {"not_started", "failed"}
            ]
            if not candidates:
                return
            for item in candidates:
                original_status = item.status
                item.status = ClusterMaintenanceNodeRun.Status.RECOVERING
                item.recovery_action = {
                    "kind": "exit_maintenance_mode", "status": "pending",
                    "original_status": original_status,
                    "requested_at": timezone.now().isoformat(),
                }
                item.save(update_fields=["status", "recovery_action"])
            run_id = str(batch.run_id)
            candidate_ids = tuple(str(item.node_run_id) for item in candidates)
            transaction.on_commit(lambda: cls._execute_batch_recovery(run_id, batch_id, candidate_ids))

    @classmethod
    def _execute_batch_recovery(cls, run_id: str, batch_id: str, node_run_ids: tuple[str, ...]) -> None:
        """对暂停批次中待恢复的节点执行维护模式退出并落终态。

        Args:
            run_id: 集群维护运行 ID。
            batch_id: 批次 ID。
            node_run_ids: 待恢复的节点执行记录 ID。
        """
        from src.apps.node_manager.services.maintenance_mode import NodeMaintenanceModeService

        for node_run in ClusterMaintenanceNodeRun.objects.filter(
            node_run_id__in=node_run_ids, batch_id=batch_id, run_id=run_id,
            status=ClusterMaintenanceNodeRun.Status.RECOVERING,
        ).exclude(maintenance_window_id__isnull=True):
            action = node_run.recovery_action if isinstance(node_run.recovery_action, dict) else {}
            original_status = str(action.get("original_status") or ClusterMaintenanceNodeRun.Status.FAILED)
            try:
                NodeMaintenanceModeService.exit(str(node_run.maintenance_window_id))
            except Exception as exc:
                ClusterMaintenanceNodeRun.objects.filter(
                    node_run_id=node_run.node_run_id, status=ClusterMaintenanceNodeRun.Status.RECOVERING,
                ).update(
                    recovery_action={
                        "kind": "exit_maintenance_mode", "status": "failed",
                        "original_status": original_status, "error": str(exc)[:512],
                        "checked_at": timezone.now().isoformat(),
                    },
                )
                cls._audit(run_id, "recovery_exit_failed")
                continue
            terminal_status = (
                ClusterMaintenanceNodeRun.Status.FAILED
                if original_status == ClusterMaintenanceNodeRun.Status.FAILED
                else ClusterMaintenanceNodeRun.Status.SKIPPED
            )
            ClusterMaintenanceNodeRun.objects.filter(
                node_run_id=node_run.node_run_id, status=ClusterMaintenanceNodeRun.Status.RECOVERING,
            ).update(
                status=terminal_status,
                recovery_action={
                    "kind": "exit_maintenance_mode", "status": "succeeded",
                    "original_status": original_status, "completed_at": timezone.now().isoformat(),
                },
            )
            cls._audit(run_id, "recovery_exited")

    @classmethod
    def manual_release(cls, batch_id: str, *, actor, reason: str) -> ClusterMaintenanceBatch:
        """人工放行健康闸门失败或超时的批次，随后退出维护并推进。

        Args:
            batch_id: 批次 ID。
            actor: 放行人。
            reason: 放行原因；不得为空。

        Returns:
            放行的批次记录。

        Raises:
            ClusterMaintenanceError: 原因为空、批次不存在或批次当前不允许放行。
        """
        if not reason.strip():
            raise ClusterMaintenanceError("MANUAL_RELEASE_REASON_REQUIRED", "人工放行必须说明原因")
        with transaction.atomic():
            batch = ClusterMaintenanceBatch.objects.select_for_update().select_related("run").filter(batch_id=batch_id).first()
            if batch is None:
                raise ClusterMaintenanceError("CLUSTER_BATCH_NOT_FOUND", "维护批次不存在", 404)
            gate = HealthGateResult.objects.select_for_update().filter(
                batch=batch,
                status__in=(HealthGateResult.Status.FAILED, HealthGateResult.Status.TIMED_OUT),
            ).first()
            if (
                batch.status != ClusterMaintenanceBatch.Status.PAUSED
                or batch.run.status != ClusterMaintenanceRun.Status.WAITING_MANUAL_RELEASE
                or gate is None
            ):
                raise ClusterMaintenanceError("MANUAL_RELEASE_NOT_ALLOWED", "仅健康闸门失败或超时后的批次可以人工放行", 409)
            now = timezone.now()
            batch.status = ClusterMaintenanceBatch.Status.SUCCEEDED
            batch.manual_released_by = actor
            batch.manual_release_reason = reason.strip()[:512]
            batch.manual_released_at = now
            batch.completed_at = now
            batch.save(update_fields=["status", "manual_released_by", "manual_release_reason", "manual_released_at", "completed_at"])
            ClusterMaintenanceNodeRun.objects.filter(
                batch=batch, status=ClusterMaintenanceNodeRun.Status.WAITING_HEALTH_GATE,
            ).update(status=ClusterMaintenanceNodeRun.Status.SUCCEEDED, completed_at=now)
            gate.status = HealthGateResult.Status.MANUALLY_RELEASED
            gate.manual_released_by = actor
            gate.manual_release_reason = reason.strip()[:512]
            gate.checked_at = now
            gate.save(update_fields=["status", "manual_released_by", "manual_release_reason", "checked_at"])
            batch.run.status = ClusterMaintenanceRun.Status.WAITING_HEALTH_GATE
            batch.run.save(update_fields=["status"])
            transaction.on_commit(lambda: cls._audit(str(batch.run_id), "manual_released"))
            transaction.on_commit(lambda: cls._exit_and_advance(str(batch.run_id), str(batch.batch_id)))
            return batch

    @classmethod
    def cancel(cls, run_id: str) -> ClusterMaintenanceRun:
        """取消集群维护运行：终止未派发批次，安全收尾已派发操作与维护窗口。

        Args:
            run_id: 集群维护运行 ID。

        Returns:
            取消后的运行记录。

        Raises:
            ClusterMaintenanceError: 运行不存在、已到终态，或存在不可撤销的
                已派发节点操作。
        """
        with transaction.atomic():
            run = ClusterMaintenanceRun.objects.select_for_update().prefetch_related("node_runs").filter(run_id=run_id).first()
            if run is None:
                raise ClusterMaintenanceError("CLUSTER_RUN_NOT_FOUND", "集群维护任务不存在", 404)
            if run.status in {ClusterMaintenanceRun.Status.COMPLETED, ClusterMaintenanceRun.Status.PARTIALLY_COMPLETED, ClusterMaintenanceRun.Status.FAILED, ClusterMaintenanceRun.Status.CANCELLED}:
                raise ClusterMaintenanceError("CLUSTER_CANCEL_NOT_ALLOWED", "当前集群维护任务不能取消", 409)
            active_node_runs = run.node_runs.filter(
                status__in=(
                    ClusterMaintenanceNodeRun.Status.DRAINING,
                    ClusterMaintenanceNodeRun.Status.EXECUTING,
                    ClusterMaintenanceNodeRun.Status.WAITING_HEALTH_GATE,
                ),
            )
            if run.action_type in {
                "system_operation", "system_management", "maintenance_preview",
                "package_cache_preview", "agent_upgrade",
            } and active_node_runs.filter(operation_request_id__isnull=False).exists():
                raise ClusterMaintenanceError(
                    "CLUSTER_CANCEL_UNSAFE",
                    "已派发的节点操作无法可靠撤销，请等待节点操作完成后处理维护窗口",
                    409,
                )
            run.status, run.completed_at = ClusterMaintenanceRun.Status.CANCELLED, timezone.now()
            run.save(update_fields=["status", "completed_at"])
            now = timezone.now()
            run.batches.filter(status__in=(
                ClusterMaintenanceBatch.Status.PENDING,
                ClusterMaintenanceBatch.Status.DRAINING,
                ClusterMaintenanceBatch.Status.EXECUTING,
                ClusterMaintenanceBatch.Status.WAITING_HEALTH_GATE,
                ClusterMaintenanceBatch.Status.PAUSED,
            )).update(status=ClusterMaintenanceBatch.Status.CANCELLED, completed_at=now)
            ClusterMaintenanceNodeRun.objects.filter(run=run, status__in=(
                ClusterMaintenanceNodeRun.Status.PENDING,
                ClusterMaintenanceNodeRun.Status.DRAINING,
                ClusterMaintenanceNodeRun.Status.EXECUTING,
                ClusterMaintenanceNodeRun.Status.WAITING_HEALTH_GATE,
            )).update(
                status=ClusterMaintenanceNodeRun.Status.CANCELLED, completed_at=timezone.now(),
            )
            transaction.on_commit(lambda: cls._audit(run_id, "cancelled"))
            if run.action_type == "system_maintenance":
                transaction.on_commit(lambda: cls._cancel_maintenance_operations(run_id))
            else:
                transaction.on_commit(lambda: cls._exit_cancelled_windows(run_id))
            return run

    @classmethod
    def _cancel_maintenance_operations(cls, run_id: str) -> None:
        """取消已下发的维护并退出窗口；服务调用在事务提交后进行。"""
        from src.apps.node_manager.services.system_maintenance import NodeMaintenanceService

        run = ClusterMaintenanceRun.objects.select_related("requested_by").filter(run_id=run_id).first()
        if run is None or run.status != ClusterMaintenanceRun.Status.CANCELLED:
            return
        node_runs = list(run.node_runs.select_related("maintenance_window"))
        for node_run in node_runs:
            if node_run.operation_request_id is None:
                continue
            try:
                NodeMaintenanceService.cancel(str(node_run.operation_request_id), run.requested_by, node=node_run.node)
            except Exception:
                cls._audit(run_id, "cancel_operation_failed")
        cls._exit_cancelled_windows(run_id)

    @classmethod
    def _exit_cancelled_windows(cls, run_id: str) -> None:
        """仅在没有已派发且不可撤销节点操作时退出已进入的维护窗口。"""
        from src.apps.node_manager.services.maintenance_mode import NodeMaintenanceModeService

        node_runs = ClusterMaintenanceNodeRun.objects.filter(run_id=run_id).exclude(maintenance_window_id__isnull=True)
        for node_run in node_runs:
            if node_run.maintenance_window_id is None:
                continue
            try:
                NodeMaintenanceModeService.exit(str(node_run.maintenance_window_id))
            except Exception:
                cls._audit(run_id, "cancel_exit_failed")

    @staticmethod
    def _batches(target_snapshot: list[dict[str, object]], batch_size: int, canary: bool) -> tuple[list[dict[str, object]], ...]:
        """按固定快照装箱，同批不包含共享节点组的节点。"""
        remaining = list(target_snapshot)
        batches: list[list[dict[str, object]]] = []
        capacity = 1 if canary else batch_size
        while remaining:
            selected: list[dict[str, object]] = []
            selected_groups: set[int] = set()
            for item in tuple(remaining):
                item_groups = {int(group_id) for group_id in item["group_ids"]}
                if len(selected) >= capacity or selected_groups.intersection(item_groups):
                    continue
                selected.append(item)
                selected_groups.update(item_groups)
                remaining.remove(item)
            # 空组或复杂多组关系不应导致死循环；第一项永远可独占一个批次。
            if not selected:
                selected.append(remaining.pop(0))
            batches.append(selected)
            capacity = batch_size
        return tuple(batches)

    @staticmethod
    def _audit(run_id: str, phase: str) -> None:
        """按阶段写集群维护审计并发布运行变更事件。

        Args:
            run_id: 集群维护运行 ID；记录不存在时跳过。
            phase: 审计阶段（如 created/waiting_approval/completed）。
        """
        run = ClusterMaintenanceRun.objects.select_related("requested_by").filter(run_id=run_id).first()
        if run is None:
            return
        from src.apps.core.audit.publisher import default_audit_publisher
        default_audit_publisher.write(
            action_id="node_manager.cluster_maintenance", actor=run.requested_by_id,
            target_type="cluster_maintenance_run", target_id=str(run.run_id),
            content=f"集群滚动维护 {phase}: {run.action_type}",
            payload={"phase": phase, "status": run.status, "target_count": len(run.target_snapshot)},
            idempotency_key=f"cluster-maintenance:{run.run_id}:{phase}",
        )
        from src.apps.cluster_maintenance.event_stream import publish_run_changed

        publish_run_changed(run, phase)
