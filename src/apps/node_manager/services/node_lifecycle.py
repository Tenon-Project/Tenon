"""节点生命周期服务：创建、编辑、重置 Token、删除预检与删除节点。"""

from __future__ import annotations

import base64
import hashlib
import secrets
import uuid
from dataclasses import dataclass

from django.conf import settings
from django.core.cache import cache
from django.db import transaction
from django.utils import timezone
from src.apps.node_manager.utils.nodeUtil import encrypt_node_token_secret

from src.apps.core.contracts.auth import AuthPrincipal
from src.apps.core.contracts.events import DomainEvent
from src.apps.core.events.bus import default_event_bus
from src.apps.group.events import ClusterEventTypes
from src.apps.node_manager.models import Node
from src.apps.node_manager.repositories.node_repository import NodeRepository
from src.util.passwordUtils import encrypt_password

NODE_TOKEN_CACHE_TTL_SECONDS = 24 * 60 * 60


@dataclass(frozen=True)
class CreateNodeCommand:
    """创建节点命令。"""

    name: str
    description: str
    tags: list[str]
    group_id: int | None
    auth_enable: bool
    auth_method: int | None
    auth_value: str | None
    tls_client_cert_sha256: str = ""


@dataclass(frozen=True)
class CreateNodeResult:
    """创建节点结果：节点标识、名称与注册令牌。"""

    node_uuid: str
    node_name: str
    token: str
    server_host: str


@dataclass(frozen=True)
class UpdateNodeCommand:
    """编辑节点命令；``group_provided`` 标记是否显式提交了集群字段。"""

    node_uuid: str
    name: str | None
    description: str | None
    group_id: int | None
    group_provided: bool
    tags: list[str] | None
    auth_enable: bool | None
    auth_method: int | None
    auth_value: str | None
    tls_client_cert_sha256: str | None = None


@dataclass(frozen=True)
class ResetNodeTokenCommand:
    """重置节点注册 Token 命令。"""

    node_uuid: str


@dataclass(frozen=True)
class ResetNodeTokenResult:
    """重置节点注册 Token 结果。"""

    token: str


@dataclass(frozen=True)
class DeleteNodeCommand:
    """删除节点命令；``force`` 为 True 时强制中止冲突任务。"""

    node_uuid: str
    force: bool = False


class NodeDeleteConflictError(ValueError):
    """删除节点存在运行中任务、维护窗口或存储预留等冲突，需显式 force 才允许中止并删除。"""

    def __init__(self, message: str, conflicts: list[dict[str, object]]):
        """初始化异常并携带冲突项列表。"""
        super().__init__(message)
        self.conflicts = conflicts


def _collect_delete_conflicts(node: Node) -> list[dict[str, object]]:
    """收集节点上的删除冲突项（安装/升级/维护任务、维护窗口与存储预留）。

    Args:
        node: 节点对象。

    Returns:
        冲突项字典列表，每项含 kind、count 与展示用 label。
    """
    from src.apps.node_manager.models import (
        ClusterMaintenanceNodeRun,
        NodeAgentUpgradeOperation,
        NodeInstallTask,
        NodeMaintenanceOperation,
        NodeMaintenanceWindow,
        NodeStorageReservation,
    )

    cluster_maint_active_statuses = (
        ClusterMaintenanceNodeRun.Status.PENDING,
        ClusterMaintenanceNodeRun.Status.ENTERING_MAINTENANCE,
        ClusterMaintenanceNodeRun.Status.DRAINING,
        ClusterMaintenanceNodeRun.Status.EXECUTING,
        ClusterMaintenanceNodeRun.Status.WAITING_HEALTH_GATE,
        ClusterMaintenanceNodeRun.Status.RECOVERING,
    )

    conflicts: list[dict[str, object]] = []
    active_installs = NodeInstallTask.objects.filter(
        node=node,
        status__in=(
            NodeInstallTask.Status.PENDING,
            NodeInstallTask.Status.RUNNING,
            NodeInstallTask.Status.WAITING_ONLINE,
            NodeInstallTask.Status.WAITING_SUDO_PASSWORD,
        ),
    ).exclude(task_id=node.delete_task_id or "").count()
    if active_installs:
        conflicts.append({"kind": "install_task", "count": active_installs, "label": f"{active_installs} 个进行中的远程安装任务"})

    active_upgrades = NodeAgentUpgradeOperation.objects.filter(
        node=node, status__in=NodeAgentUpgradeOperation.ACTIVE_STATUSES
    ).count()
    if active_upgrades:
        conflicts.append({"kind": "agent_upgrade", "count": active_upgrades, "label": f"{active_upgrades} 个进行中的客户端升级任务"})

    active_maint = NodeMaintenanceOperation.objects.filter(
        node=node, status__in=NodeMaintenanceOperation.ACTIVE_STATUSES
    ).count()
    if active_maint:
        conflicts.append({"kind": "maintenance_operation", "count": active_maint, "label": f"{active_maint} 个进行中的系统维护操作"})

    active_cluster_maint = ClusterMaintenanceNodeRun.objects.filter(
        node=node, status__in=cluster_maint_active_statuses
    ).count()
    if active_cluster_maint:
        conflicts.append({"kind": "cluster_maintenance", "count": active_cluster_maint, "label": f"{active_cluster_maint} 个进行中的集群维护节点任务"})

    active_windows = NodeMaintenanceWindow.objects.filter(
        node=node, status__in=NodeMaintenanceWindow.ACTIVE_STATUSES
    ).count()
    if active_windows:
        conflicts.append({"kind": "maintenance_window", "count": active_windows, "label": "节点正处于维护模式窗口中"})

    active_reservations = NodeStorageReservation.objects.filter(
        node=node, state=NodeStorageReservation.State.ACTIVE
    ).count()
    if active_reservations:
        conflicts.append({"kind": "storage_reservation", "count": active_reservations, "label": f"{active_reservations} 个活跃插件存储预留"})

    return conflicts


def _force_abort_active_work(node: Node) -> None:
    """强制终止节点全部活跃任务并释放存储预留。

    Args:
        node: 节点对象。
    """
    from src.apps.node_manager.models import (
        ClusterMaintenanceNodeRun,
        NodeAgentUpgradeOperation,
        NodeInstallTask,
        NodeMaintenanceOperation,
        NodeMaintenanceWindow,
        NodeStorageReservation,
    )

    cluster_maint_active_statuses = (
        ClusterMaintenanceNodeRun.Status.PENDING,
        ClusterMaintenanceNodeRun.Status.ENTERING_MAINTENANCE,
        ClusterMaintenanceNodeRun.Status.DRAINING,
        ClusterMaintenanceNodeRun.Status.EXECUTING,
        ClusterMaintenanceNodeRun.Status.WAITING_HEALTH_GATE,
        ClusterMaintenanceNodeRun.Status.RECOVERING,
    )

    now = timezone.now()
    NodeInstallTask.objects.filter(
        node=node,
        status__in=(
            NodeInstallTask.Status.PENDING,
            NodeInstallTask.Status.RUNNING,
            NodeInstallTask.Status.WAITING_ONLINE,
            NodeInstallTask.Status.WAITING_SUDO_PASSWORD,
        ),
    ).update(status=NodeInstallTask.Status.CANCELED, error_message="节点已被强制删除", finished_at=now, updated_at=now)
    NodeAgentUpgradeOperation.objects.filter(
        node=node, status__in=NodeAgentUpgradeOperation.ACTIVE_STATUSES
    ).update(status=NodeAgentUpgradeOperation.Status.FAILED, error_code="NODE_DELETED", error_message="节点已被强制删除", completed_at=now)
    NodeMaintenanceOperation.objects.filter(
        node=node, status__in=NodeMaintenanceOperation.ACTIVE_STATUSES
    ).update(status=NodeMaintenanceOperation.Status.CANCELLED, error_message="节点已被强制删除", completed_at=now)
    ClusterMaintenanceNodeRun.objects.filter(
        node=node, status__in=cluster_maint_active_statuses
    ).update(status=ClusterMaintenanceNodeRun.Status.CANCELLED, error_code="NODE_DELETED", error_message="节点已被强制删除", completed_at=now)
    NodeMaintenanceWindow.objects.filter(
        node=node, status__in=NodeMaintenanceWindow.ACTIVE_STATUSES
    ).update(status=NodeMaintenanceWindow.Status.CANCELLED, completed_at=now)
    NodeStorageReservation.objects.filter(
        node=node, state=NodeStorageReservation.State.ACTIVE
    ).update(state=NodeStorageReservation.State.RELEASED)


def _enqueue_s3_cleanup(object_keys: list[str], *, node_uuid: str = "") -> None:
    """把节点关联的 S3 对象清理任务入队；入队失败仅记录告警。

    Args:
        object_keys: 待清理的对象键列表（自动去空与去重）。
        node_uuid: 节点 UUID（关键字参数）。
    """
    unique_keys = list(dict.fromkeys(str(k).strip() for k in object_keys if str(k or "").strip()))
    if not unique_keys:
        return
    from src.apps.workers.task_queue import TaskQueue
    from src.util.logger import Log

    digest = hashlib.sha256("\n".join(sorted(unique_keys)).encode("utf-8")).hexdigest()[:16]
    try:
        TaskQueue.enqueue(
            queue="default",
            task_type="node_manager.s3_objects.cleanup",
            payload={"node_uuid": str(node_uuid), "object_keys": unique_keys},
            idempotency_key=f"node-delete-s3-cleanup:{node_uuid}:{digest}",
        )
    except Exception as exc:
        Log.warning(f"[NodeDelete] 入队异步 S3 清理任务失败 node={node_uuid} count={len(unique_keys)}: {exc}")


def _publish_node_deleted_event(node_uuid: str, node_name: str) -> None:
    """向插件系统广播 node.deleted 事件；广播失败时静默忽略。

    Args:
        node_uuid: 节点 UUID。
        node_name: 节点名称。
    """
    try:
        from src.apps.plugin.core.manager import plugin_manager

        plugin_manager.emit_event("node.deleted", {"uuid": node_uuid, "name": node_name})
    except Exception:
        pass


def _generate_token() -> tuple[str, str, str]:
    """返回 (明文token, hash, salt)"""
    token = secrets.token_hex(32)
    hashed, salt = encrypt_password(token)
    return token, hashed, salt


def _save_token_secret(node: Node, token: str) -> None:
    """保存 token 密文到 DB，明文到 Redis cache"""
    ciphertext = encrypt_node_token_secret(token)
    NodeRepository.save_token_ciphertext(node, ciphertext)
    node_uuid = str(node.uuid)
    transaction.on_commit(
        lambda: cache.set(
            f"node_token_{node_uuid}",
            token,
            timeout=NODE_TOKEN_CACHE_TTL_SECONDS,
        )
    )


def _tag_names(node: Node) -> list[str]:
    """按 id 排序返回节点的标签名称列表。

    Args:
        node: 节点对象。

    Returns:
        标签名称列表。
    """
    return list(node.tags.order_by("id").values_list("tag_name", flat=True))


def publish_node_tags_changed(
    *,
    node_uuid: str,
    node_name: str,
    old_tags: list[str],
    new_tags: list[str],
    actor_id: int | None,
) -> None:
    """发布节点标签变更域事件（NODE_TAGS_CHANGED）。

    Args:
        node_uuid: 节点 UUID（关键字参数）。
        node_name: 节点名称（关键字参数）。
        old_tags: 变更前标签列表（关键字参数）。
        new_tags: 变更后标签列表（关键字参数）。
        actor_id: 操作者用户 ID（关键字参数）。
    """
    actor = None
    if actor_id is not None:
        actor = AuthPrincipal.from_user(int(actor_id), username="")
    payload = {
        "uuid": str(node_uuid),
        "node_name": str(node_name or ""),
        "old_tags": list(old_tags or []),
        "new_tags": list(new_tags or []),
        "actor_id": actor_id,
        "timestamp": timezone.now().isoformat(),
    }
    event = DomainEvent(
        event_id=str(uuid.uuid4()),
        event_type=ClusterEventTypes.NODE_TAGS_CHANGED,
        occurred_at=timezone.now(),
        actor=actor,
        payload=payload,
        aggregate_type="Node",
        aggregate_id=str(node_uuid),
    )
    default_event_bus.publish(event)


def _publish_tags_changed(
    *,
    node_uuid: str,
    node_name: str,
    old_tags: list[str],
    new_tags: list[str],
    actor_id: int | None,
) -> None:
    """发布节点标签变更域事件（内部入口，委托 publish_node_tags_changed）。

    Args:
        node_uuid: 节点 UUID（关键字参数）。
        node_name: 节点名称（关键字参数）。
        old_tags: 变更前标签列表（关键字参数）。
        new_tags: 变更后标签列表（关键字参数）。
        actor_id: 操作者用户 ID（关键字参数）。
    """
    publish_node_tags_changed(
        node_uuid=node_uuid,
        node_name=node_name,
        old_tags=old_tags,
        new_tags=new_tags,
        actor_id=actor_id,
    )


class NodeLifecycleService:
    """节点生命周期服务：创建、编辑、重置 Token、删除预检与删除。"""

    @staticmethod
    def create_node(cmd: CreateNodeCommand, *, creator, server_host: str) -> CreateNodeResult:
        """
        创建节点：Node + group + tags + token + alarm setting 全部在一个事务内完成。
        外部副作用（审计、screen cache）通过 on_commit 触发。
        """
        if NodeRepository.exists_by_name(cmd.name):
            raise ValueError("节点已存在")
        if cmd.group_id and not NodeRepository.group_exists(cmd.group_id):
            raise ValueError("节点组不存在")

        token, token_hash, token_salt = _generate_token()

        with transaction.atomic():
            node = NodeRepository.create_node(
                name=cmd.name,
                description=cmd.description,
                token_hash=token_hash,
                token_salt=token_salt,
                creator=creator,
                auth_restrictions_enable=cmd.auth_enable,
                auth_restrictions_method=cmd.auth_method if cmd.auth_enable else None,
                auth_restrictions_value=cmd.auth_value if cmd.auth_enable else None,
                tls_client_cert_sha256=cmd.tls_client_cert_sha256,
            )

            if cmd.group_id:
                group = NodeRepository.get_group_by_id(cmd.group_id)
                NodeRepository.set_primary_group(node, group)

            if cmd.tags:
                NodeRepository.replace_tags(node, cmd.tags)

            _save_token_secret(node, token)
            NodeRepository.create_alarm_setting(node)

            # 注册 on_commit 副作用：审计、screen cache
            from src.apps.core.audit.publisher import default_audit_publisher
            from src.apps.screen.utils import screenUtil

            _node_uuid = str(node.uuid)
            _node_name = node.name
            _creator_id = creator.id if creator else None
            _new_tags = list(cmd.tags or [])

            transaction.on_commit(lambda: default_audit_publisher.write_audit(
                _creator_id, "创建节点", "节点管理",
                f"UUID: {_node_uuid} 节点名：{_node_name}"
            ))
            transaction.on_commit(screenUtil.reset_cache)
            if _new_tags:
                transaction.on_commit(lambda: _publish_tags_changed(
                    node_uuid=_node_uuid,
                    node_name=_node_name,
                    old_tags=[],
                    new_tags=_new_tags,
                    actor_id=_creator_id,
                ))

        return CreateNodeResult(
            node_uuid=str(node.uuid),
            node_name=node.name,
            token=token,
            server_host=server_host,
        )

    @staticmethod
    def update_node(cmd: UpdateNodeCommand, *, actor_id: int) -> None:
        """
        编辑节点：select_for_update 锁行，一个事务内更新所有字段。
        """
        old_tags = None
        new_tags = None

        with transaction.atomic():
            node = NodeRepository.get_by_uuid_for_update(cmd.node_uuid)
            NodeRepository.update_basic_info(node, name=cmd.name, description=cmd.description)

            if cmd.group_provided:
                if cmd.group_id in (None, 0):
                    NodeRepository.set_primary_group(node, None)
                elif NodeRepository.group_exists(cmd.group_id):
                    group = NodeRepository.get_group_by_id(cmd.group_id)
                    NodeRepository.set_primary_group(node, group)

            if cmd.tags is not None:
                old_tags = _tag_names(node)
                NodeRepository.replace_tags(node, cmd.tags)
                new_tags = list(cmd.tags or [])

            if cmd.auth_enable is not None:
                NodeRepository.update_auth_restrictions(
                    node,
                    enable=cmd.auth_enable,
                    method=cmd.auth_method,
                    value=cmd.auth_value,
                )

            if cmd.tls_client_cert_sha256 is not None:
                NodeRepository.update_tls_client_certificate(
                    node,
                    cmd.tls_client_cert_sha256,
                )

            from src.apps.core.audit.publisher import default_audit_publisher
            from src.apps.screen.utils import screenUtil

            _node_uuid = str(node.uuid)
            _node_name = node.name
            _old_tags = old_tags
            _new_tags = new_tags

            transaction.on_commit(lambda: default_audit_publisher.write_audit(
                actor_id, "编辑节点", "节点管理",
                f"节点名：{_node_name}({_node_uuid})"
            ))
            transaction.on_commit(screenUtil.reset_cache)
            if _old_tags is not None and _new_tags is not None:
                transaction.on_commit(lambda: _publish_tags_changed(
                    node_uuid=_node_uuid,
                    node_name=_node_name,
                    old_tags=_old_tags,
                    new_tags=_new_tags,
                    actor_id=actor_id,
                ))

    @staticmethod
    def reset_node_token(cmd: ResetNodeTokenCommand, *, actor_id: int) -> ResetNodeTokenResult:
        """
        重置节点 token：事务内更新 hash/salt/ciphertext。
        失败时旧 token 仍然有效。
        """
        token, token_hash, token_salt = _generate_token()

        with transaction.atomic():
            node = NodeRepository.get_by_uuid_for_update(cmd.node_uuid)
            from src.apps.node_manager.pki.revocation import revoke_node_certificates

            revoke_node_certificates(
                str(node.uuid),
                reason="credential_reset",
                actor_id=actor_id,
                notify_gateway=True,
            )
            NodeRepository.update_token(node, token_hash=token_hash, token_salt=token_salt)
            _save_token_secret(node, token)

            from src.apps.core.audit.publisher import default_audit_publisher

            _node_uuid = str(node.uuid)
            transaction.on_commit(lambda: default_audit_publisher.write_audit(
                actor_id, "重置节点Token", "节点管理",
                f"UUID: {_node_uuid}"
            ))

        return ResetNodeTokenResult(token=token)

    @staticmethod
    def delete_preflight(node_uuid: str) -> dict[str, object]:
        """删除节点预检：返回节点基础态、已保存 SSH 凭证快照及活跃冲突项。"""
        from src.apps.node_manager.models import Node_BaseInfo
        from src.apps.node_manager.services.node_installer.credential_store import credential_snapshot
        from src.apps.node_manager.utils.node_cache import is_node_gateway_online

        node = Node.objects.filter(uuid=node_uuid).first()
        if node is None:
            raise ValueError("节点不存在")
        base_info = Node_BaseInfo.objects.filter(node=node).first()
        online = is_node_gateway_online(
            str(node.uuid),
            persisted_online=bool(base_info and base_info.online),
        )
        conflicts = _collect_delete_conflicts(node)
        return {
            "node_uuid": str(node.uuid),
            "node_name": node.name,
            "online": online,
            "delete_state": node.delete_state,
            "delete_task_id": node.delete_task_id,
            "saved_credential": credential_snapshot(node),
            "conflicts": conflicts,
            "has_conflicts": bool(conflicts),
        }

    @staticmethod
    def delete_node(cmd: DeleteNodeCommand, *, actor_id: int) -> None:
        """
        删除节点：事务内校验冲突、吊销证书、清理孤儿权限/告警/事件、删除节点；
        on_commit 清理 Redis 缓存、关联 S3 产物、派发 node.deleted 事件并写审计。
        """
        from src.apps.node_manager.models import (
            DiagnosticArtifact,
            NodeDiagnosticJob,
            Node_AlarmSetting,
            Node_Event,
            Node_TerminalRecord,
        )
        from src.apps.permission_manager.models import ResourceGrant

        with transaction.atomic():
            node = NodeRepository.get_by_uuid_for_update(cmd.node_uuid)
            _node_uuid = str(node.uuid)
            _node_name = str(node.name)

            conflicts = _collect_delete_conflicts(node)
            if conflicts and not cmd.force:
                raise NodeDeleteConflictError("节点存在进行中的任务或活跃预留，请先处理或勾选强制删除", conflicts)
            if conflicts and cmd.force:
                _force_abort_active_work(node)

            from src.apps.node_manager.pki.revocation import revoke_node_certificates

            revoke_node_certificates(
                _node_uuid,
                reason="node_deleted",
                actor_id=actor_id,
                notify_gateway=True,
            )

            # 收集关联 S3 对象键（诊断包产物 + 终端会话 .cast 录像）
            s3_keys: list[str] = list(
                DiagnosticArtifact.objects.filter(job__node=node).values_list("object_key", flat=True)
            )
            cleanup_keys = list(
                NodeDiagnosticJob.objects.filter(node=node)
                .exclude(cleanup_object_key="")
                .values_list("cleanup_object_key", flat=True)
            )
            s3_keys.extend(k for k in cleanup_keys if k not in s3_keys)
            terminal_session_ids = list(
                Node_TerminalRecord.objects.filter(node=node)
                .exclude(session_id__isnull=True)
                .exclude(session_id="")
                .values_list("session_id", flat=True)
            )
            for sid in terminal_session_ids:
                cast_key = f"node_terminal_records/{_node_uuid}/{sid}.cast"
                if cast_key not in s3_keys:
                    s3_keys.append(cast_key)

            # 收集并清理节点专属孤儿告警规则与事件阶段
            alarm_settings = list(Node_AlarmSetting.objects.filter(node=node).prefetch_related("general_rules", "disk_used_rules"))
            general_rule_ids: set[int] = set()
            disk_rule_ids: set[int] = set()
            network_rule_ids: set[int] = set()
            for setting in alarm_settings:
                general_rule_ids.update(setting.general_rules.values_list("id", flat=True))
                disk_rule_ids.update(setting.disk_used_rules.values_list("id", flat=True))
                if setting.network_rule_id:
                    network_rule_ids.add(setting.network_rule_id)

            event_phase_ids = set(
                Node_Event.objects.filter(node=node).values_list("phase__id", flat=True)
            )
            event_phase_ids.discard(None)

            # 清理节点作用域的资源权限授权（scope_id 非外键，必须显式删除）
            ResourceGrant.objects.filter(scope_type="node", scope_id=_node_uuid).delete()

            NodeRepository.delete_node(node)

            # 删除节点后，清理不再被其他记录引用的孤儿规则与阶段行
            if general_rule_ids:
                Node_AlarmSetting.GeneralAlarmRule.objects.filter(id__in=general_rule_ids, alarm_rule_mapping__isnull=True).delete()
            if disk_rule_ids:
                Node_AlarmSetting.DiskUsedAlarmRule.objects.filter(id__in=disk_rule_ids, disk_used_rule_mapping__isnull=True).delete()
            if network_rule_ids:
                Node_AlarmSetting.NetworkAlarmRule.objects.filter(id__in=network_rule_ids, node_alarmsetting__isnull=True).delete()
            if event_phase_ids:
                Node_Event.EventPhase.objects.filter(id__in=event_phase_ids, event_phase_mapping__isnull=True).delete()

            from src.apps.core.audit.publisher import default_audit_publisher
            from src.apps.screen.utils import screenUtil

            transaction.on_commit(lambda: default_audit_publisher.write_audit(
                actor_id, "删除节点", "节点管理",
                f"UUID: {_node_uuid}"
            ))
            transaction.on_commit(screenUtil.reset_cache)
            from src.apps.node_manager.utils.node_cache import delete_node_usage
            from src.util.cache_keys import (
                CACHE_PREFIX_NODE_CAPABILITIES,
                CACHE_PREFIX_NODE_SAFE_FLAGS,
                CACHE_PREFIX_NODE_SERVICE_ENDPOINT,
            )
            transaction.on_commit(lambda: cache.delete(f"node_token_{_node_uuid}"))
            transaction.on_commit(lambda: delete_node_usage(_node_uuid))
            transaction.on_commit(lambda: cache.delete(f"{CACHE_PREFIX_NODE_SAFE_FLAGS}{_node_uuid}"))
            transaction.on_commit(lambda: cache.delete(f"{CACHE_PREFIX_NODE_CAPABILITIES}{_node_uuid}"))
            transaction.on_commit(lambda: cache.delete(f"{CACHE_PREFIX_NODE_SERVICE_ENDPOINT}{_node_uuid}"))
            if s3_keys:
                transaction.on_commit(lambda keys=list(s3_keys), nid=_node_uuid: _enqueue_s3_cleanup(keys, node_uuid=nid))
            transaction.on_commit(lambda: _publish_node_deleted_event(_node_uuid, _node_name))

    @staticmethod
    def start_uninstall_delete(
        *,
        node_uuid: str,
        command,
        actor,
        request=None,
        force: bool = False,
    ):
        """在事务内校验冲突、必要时强制中止活跃任务，并创建卸载删除任务。"""
        from src.apps.node_manager.services.node_installer.installer_service import NodeInstallerService

        with transaction.atomic():
            node = NodeRepository.get_by_uuid_for_update(node_uuid)
            conflicts = _collect_delete_conflicts(node)
            if conflicts and not force:
                raise NodeDeleteConflictError("节点存在进行中的任务或活跃预留，请先处理或勾选强制删除", conflicts)
            if conflicts and force:
                _force_abort_active_work(node)
            return NodeInstallerService._start_install_sync(
                command,
                request=request,
                actor=actor,
                otp_verified=True,
            )

    @staticmethod
    def complete_deferred_delete(node_uuid: str, *, task_id: str, actor_id: int) -> bool:
        """卸载任务成功后由 worker 回调，原子完成节点最终删除。"""
        node = Node.objects.filter(uuid=node_uuid, delete_task_id=task_id).first()
        if node is None:
            return False
        NodeLifecycleService.delete_node(DeleteNodeCommand(node_uuid=node_uuid, force=True), actor_id=actor_id)
        return True
