"""Runtime 控制面主机/池库存服务：Host 与 Pool 的 CRUD、排空切换与审计。"""
from __future__ import annotations

import uuid
from collections.abc import Mapping

from django.core.exceptions import ValidationError
from django.db import transaction

from src.apps.group.manager.models import Node_Group
from src.apps.node_manager.models import Node

from .models import (
    RuntimeHostKind,
    RuntimeHostStatus,
    RuntimeHost,
    RuntimePool,
    RuntimePoolHostMembership,
)


class RuntimeInventoryNotFound(ValueError):
    """库存对象不存在（Host/Pool/节点/节点组未找到）。"""

    pass


class RuntimeInventoryConflict(RuntimeError):
    """库存操作冲突（不可变字段被修改或模型校验失败）。"""

    pass


def _model_validation_message(error: ValidationError) -> str:
    """将 Django 模型校验异常拼接为按字段排序的可读消息串。"""
    try:
        message_dict = error.message_dict
    except AttributeError:
        message_dict = None
    if message_dict is not None:
        return "; ".join(
            f"{field}: {', '.join(messages)}"
            for field, messages in sorted(message_dict.items())
        )
    return "; ".join(error.messages)


def _host_record(host: RuntimeHost) -> dict[str, object]:
    """将 RuntimeHost 模型实例转换为可序列化的库存记录字典。"""
    return {
        "id": str(host.id),
        "display_name": host.display_name,
        "host_kind": host.host_kind,
        "node_id": str(host.node_id) if host.node_id is not None else None,
        "host_instance_id": str(host.host_instance_id),
        "status": host.status,
        "architecture": host.architecture,
        "labels": dict(host.labels),
        "storage_modes": list(host.storage_modes),
        "agent_version": host.agent_version,
        "capability_verified_at": (
            host.capability_verified_at.isoformat()
            if host.capability_verified_at is not None
            else None
        ),
        "probe_expires_at": (
            host.probe_expires_at.isoformat()
            if host.probe_expires_at is not None
            else None
        ),
        "last_seen_at": (
            host.last_seen_at.isoformat() if host.last_seen_at is not None else None
        ),
        "cpu_capacity_millicores": int(host.cpu_capacity_millicores),
        "memory_capacity_bytes": int(host.memory_capacity_bytes),
        "disk_capacity_bytes": int(host.disk_capacity_bytes),
        "allocated_cpu_millicores": int(host.allocated_cpu_millicores),
        "allocated_memory_bytes": int(host.allocated_memory_bytes),
        "allocated_disk_bytes": int(host.allocated_disk_bytes),
        "max_running": int(host.max_running),
        "max_starting": int(host.max_starting),
        "running_count": int(host.running_count),
        "starting_count": int(host.starting_count),
        "draining": bool(host.draining),
        "drain_reason": host.drain_reason,
    }


def _pool_record(pool: RuntimePool) -> dict[str, object]:
    """将 RuntimePool 模型实例转换为可序列化的库存记录字典（含专用主机列表）。"""
    host_ids = sorted(
        str(value)
        for value in pool.host_memberships.filter(enabled=True).values_list(
            "host_id", flat=True
        )
    )
    return {
        "id": str(pool.id),
        "name": pool.name,
        "enabled": bool(pool.enabled),
        "priority": int(pool.priority),
        "target_kind": pool.target_kind,
        "node_group_id": pool.node_group_id,
        "fixed_node_id": (
            str(pool.fixed_node_id) if pool.fixed_node_id is not None else None
        ),
        "architectures": list(pool.architectures),
        "label_selector": dict(pool.label_selector),
        "security_mode": pool.security_mode,
        "security_profile_version": int(pool.security_profile_version),
        "storage_mode": pool.storage_mode,
        "allowed_image_digests": list(pool.allowed_image_digests),
        "pre_pull_images": bool(pool.pre_pull_images),
        "cpu_capacity_millicores": int(pool.cpu_capacity_millicores),
        "memory_capacity_bytes": int(pool.memory_capacity_bytes),
        "disk_capacity_bytes": int(pool.disk_capacity_bytes),
        "max_running": int(pool.max_running),
        "max_starting": int(pool.max_starting),
        "network_policy": dict(pool.network_policy),
        "health": pool.health,
        "draining": bool(pool.draining),
        "drain_reason": pool.drain_reason,
        "allow_fallback": bool(pool.allow_fallback),
        "fallback_pool_id": (
            str(pool.fallback_pool_id)
            if pool.fallback_pool_id is not None
            else None
        ),
        "dedicated_host_ids": host_ids,
    }


class RuntimeInventoryService:
    """Runtime Host 与 Runtime Pool 的库存读写服务（含校验、审计与排空控制）。"""

    def list_ready_images(self) -> tuple[dict[str, str], ...]:
        """列出可用的容器镜像（含 digest 与展示标签），供 Pool 允许清单选择。

        Returns:
            镜像记录元组（digest + label），最多 128 条。
        """
        from src.apps.container_image.services.catalog import list_ready_container_images

        return tuple(
            {
                "digest": image.digest,
                "label": (
                    f"{image.repository}:{image.tag}"
                    f" ({image.architecture or '多架构'})"
                ),
            }
            for image in list_ready_container_images(limit=128)
            if image.digest
        )

    def list_placement_targets(self) -> dict[str, object]:
        """列出可作为放置目标的节点组与节点（ID + 名称）。

        Returns:
            含 ``node_groups`` 与 ``nodes`` 两个列表的字典。
        """
        return {
            "node_groups": [
                {"id": int(group_id), "name": str(name)}
                for group_id, name in Node_Group.objects.order_by("name", "id").values_list(
                    "id", "name"
                )
            ],
            "nodes": [
                {"id": str(node_id), "name": str(name)}
                for node_id, name in Node.objects.order_by("name", "uuid").values_list(
                    "uuid", "name"
                )
            ],
        }

    def list_hosts(self) -> tuple[dict[str, object], ...]:
        """列出全部 Runtime Host 库存记录（按显示名排序）。

        Returns:
            Host 记录元组。
        """
        return tuple(
            _host_record(host)
            for host in RuntimeHost.objects.select_related("node").order_by(
                "display_name", "id"
            )
        )

    def get_host(self, host_id: str) -> dict[str, object]:
        """按 ID 获取单个 Runtime Host 库存记录。

        Args:
            host_id: Host 主键。

        Returns:
            Host 记录字典。

        Raises:
            RuntimeInventoryNotFound: Host 不存在。
        """
        host = RuntimeHost.objects.select_related("node").filter(
            pk=host_id
        ).first()
        if host is None:
            raise RuntimeInventoryNotFound("Runtime Host 不存在")
        return _host_record(host)

    @transaction.atomic
    def create_host(
        self,
        value: Mapping[str, object],
        *,
        actor_user_id: int,
    ) -> dict[str, object]:
        """创建待注册的 Runtime Host 并记录审计。

        Args:
            value: Host 配置字段映射。
            actor_user_id: 操作者用户 ID。

        Returns:
            创建后的 Host 记录字典。

        Raises:
            RuntimeInventoryNotFound: 绑定节点不存在。
            RuntimeInventoryConflict: 模型校验失败。
        """
        node = self._resolve_node(value.get("node_id"))
        host = RuntimeHost(
            display_name=value["display_name"],
            host_kind=value["host_kind"],
            node=node,
            host_instance_id=uuid.uuid4(),
            status=RuntimeHostStatus.PENDING_ENROLLMENT,
            architecture=value["architecture"],
            labels=dict(value["labels"]),
            capabilities={},
            storage_modes=list(value["storage_modes"]),
            cpu_capacity_millicores=value["cpu_capacity_millicores"],
            memory_capacity_bytes=value["memory_capacity_bytes"],
            disk_capacity_bytes=value["disk_capacity_bytes"],
            max_running=value["max_running"],
            max_starting=value["max_starting"],
        )
        self._save_validated(host)
        self._audit(
            "runtime.host.created",
            actor_user_id=actor_user_id,
            target_type="runtime_host",
            target_id=str(host.id),
            payload={"host_id": str(host.id), "host_kind": host.host_kind},
        )
        return _host_record(host)

    @transaction.atomic
    def update_host(
        self,
        host_id: str,
        value: Mapping[str, object],
        *,
        actor_user_id: int,
    ) -> dict[str, object]:
        """更新 Runtime Host 配置（类型/节点绑定及已注册主机的架构与存储模式不可变）。

        Args:
            host_id: Host 主键。
            value: Host 配置字段映射。
            actor_user_id: 操作者用户 ID。

        Returns:
            更新后的 Host 记录字典。

        Raises:
            RuntimeInventoryNotFound: Host 不存在。
            RuntimeInventoryConflict: 不可变字段被修改或模型校验失败。
        """
        host = RuntimeHost.objects.select_for_update().filter(
            pk=host_id
        ).first()
        if host is None:
            raise RuntimeInventoryNotFound("Runtime Host 不存在")
        node = self._resolve_node(value.get("node_id"))
        if host.host_kind != value["host_kind"] or host.node_id != (
            node.pk if node is not None else None
        ):
            raise RuntimeInventoryConflict("Runtime Host 类型和节点绑定不可变")
        if host.status != RuntimeHostStatus.PENDING_ENROLLMENT and (
            host.architecture != value["architecture"]
            or set(host.storage_modes) != set(value["storage_modes"])
        ):
            raise RuntimeInventoryConflict("已注册 Runtime Host 的架构和存储模式不可变")
        host.display_name = value["display_name"]
        host.architecture = value["architecture"]
        host.labels = dict(value["labels"])
        host.storage_modes = list(value["storage_modes"])
        host.cpu_capacity_millicores = value["cpu_capacity_millicores"]
        host.memory_capacity_bytes = value["memory_capacity_bytes"]
        host.disk_capacity_bytes = value["disk_capacity_bytes"]
        host.max_running = value["max_running"]
        host.max_starting = value["max_starting"]
        self._save_validated(host)
        self._audit(
            "runtime.host.updated",
            actor_user_id=actor_user_id,
            target_type="runtime_host",
            target_id=str(host.id),
            payload={"host_id": str(host.id)},
        )
        return _host_record(host)

    @transaction.atomic
    def drain_host(
        self,
        host_id: str,
        *,
        draining: bool,
        reason: str,
        actor_user_id: int,
    ) -> dict[str, object]:
        """切换 Runtime Host 排空状态并同步其 READY/DRAINING 状态。

        Args:
            host_id: Host 主键。
            draining: 是否进入排空。
            reason: 排空原因（取消排空时置空）。
            actor_user_id: 操作者用户 ID。

        Returns:
            更新后的 Host 记录字典。

        Raises:
            RuntimeInventoryNotFound: Host 不存在。
            RuntimeInventoryConflict: Host 处于隔离或撤销状态。
        """
        host = RuntimeHost.objects.select_for_update().filter(
            pk=host_id
        ).first()
        if host is None:
            raise RuntimeInventoryNotFound("Runtime Host 不存在")
        if host.status in {RuntimeHostStatus.QUARANTINED, RuntimeHostStatus.REVOKED}:
            raise RuntimeInventoryConflict("隔离或撤销的 Runtime Host 不能修改排空状态")
        host.draining = draining
        host.drain_reason = reason if draining else ""
        if draining and host.status == RuntimeHostStatus.READY:
            host.status = RuntimeHostStatus.DRAINING
        elif not draining and host.status == RuntimeHostStatus.DRAINING:
            host.status = RuntimeHostStatus.READY
        self._save_validated(host)
        self._audit(
            "runtime.host.drain_changed",
            actor_user_id=actor_user_id,
            target_type="runtime_host",
            target_id=str(host.id),
            payload={"host_id": str(host.id), "draining": draining},
        )
        return _host_record(host)

    def list_pools(self) -> tuple[dict[str, object], ...]:
        """列出全部 Runtime Pool 库存记录（按优先级排序）。

        Returns:
            Pool 记录元组。
        """
        return tuple(
            _pool_record(pool)
            for pool in RuntimePool.objects.prefetch_related(
                "host_memberships"
            ).order_by("priority", "name", "id")
        )

    def get_pool(self, pool_id: str) -> dict[str, object]:
        """按 ID 获取单个 Runtime Pool 库存记录。

        Args:
            pool_id: Pool 主键。

        Returns:
            Pool 记录字典。

        Raises:
            RuntimeInventoryNotFound: Pool 不存在。
        """
        pool = RuntimePool.objects.prefetch_related(
            "host_memberships"
        ).filter(pk=pool_id).first()
        if pool is None:
            raise RuntimeInventoryNotFound("Runtime Pool 不存在")
        return _pool_record(pool)

    @transaction.atomic
    def create_pool(
        self,
        value: Mapping[str, object],
        *,
        actor_user_id: int,
    ) -> dict[str, object]:
        """创建 Runtime Pool 并重建其专用主机成员关系。

        Args:
            value: Pool 配置字段映射。
            actor_user_id: 操作者用户 ID。

        Returns:
            创建后的 Pool 记录字典。

        Raises:
            RuntimeInventoryNotFound: 绑定的节点/节点组/fallback Pool/专用 Host 不存在。
            RuntimeInventoryConflict: 成员校验失败或模型校验失败。
        """
        pool = RuntimePool()
        self._apply_pool(pool, value)
        self._save_validated(pool)
        self._replace_memberships(pool, value["dedicated_host_ids"])
        self._audit(
            "runtime.pool.created",
            actor_user_id=actor_user_id,
            target_type="runtime_pool",
            target_id=str(pool.id),
            payload={"pool_id": str(pool.id), "target_kind": pool.target_kind},
        )
        return _pool_record(pool)

    @transaction.atomic
    def update_pool(
        self,
        pool_id: str,
        value: Mapping[str, object],
        *,
        actor_user_id: int,
    ) -> dict[str, object]:
        """更新 Runtime Pool 配置并重建其专用主机成员关系。

        存在活动 Placement 时禁止修改 target_kind / storage_mode / security_mode。

        Args:
            pool_id: Pool 主键。
            value: Pool 配置字段映射。
            actor_user_id: 操作者用户 ID。

        Returns:
            更新后的 Pool 记录字典。

        Raises:
            RuntimeInventoryNotFound: Pool 或绑定的节点/节点组/fallback Pool 不存在。
            RuntimeInventoryConflict: 隔离边界被修改、成员校验失败或模型校验失败。
        """
        pool = RuntimePool.objects.select_for_update().filter(
            pk=pool_id
        ).first()
        if pool is None:
            raise RuntimeInventoryNotFound("Runtime Pool 不存在")
        if pool.placements.filter(is_current=True).exists() and (
            pool.target_kind != value["target_kind"]
            or pool.storage_mode != value["storage_mode"]
            or pool.security_mode != value["security_mode"]
        ):
            raise RuntimeInventoryConflict("存在活动 Placement 时不能修改 Pool 隔离边界")
        self._apply_pool(pool, value)
        self._save_validated(pool)
        self._replace_memberships(pool, value["dedicated_host_ids"])
        self._audit(
            "runtime.pool.updated",
            actor_user_id=actor_user_id,
            target_type="runtime_pool",
            target_id=str(pool.id),
            payload={"pool_id": str(pool.id)},
        )
        return _pool_record(pool)

    @transaction.atomic
    def drain_pool(
        self,
        pool_id: str,
        *,
        draining: bool,
        reason: str,
        actor_user_id: int,
    ) -> dict[str, object]:
        """切换 Runtime Pool 排空状态。

        Args:
            pool_id: Pool 主键。
            draining: 是否进入排空。
            reason: 排空原因（取消排空时置空）。
            actor_user_id: 操作者用户 ID。

        Returns:
            更新后的 Pool 记录字典。

        Raises:
            RuntimeInventoryNotFound: Pool 不存在。
            RuntimeInventoryConflict: 模型校验失败。
        """
        pool = RuntimePool.objects.select_for_update().filter(
            pk=pool_id
        ).first()
        if pool is None:
            raise RuntimeInventoryNotFound("Runtime Pool 不存在")
        pool.draining = draining
        pool.drain_reason = reason if draining else ""
        self._save_validated(pool)
        self._audit(
            "runtime.pool.drain_changed",
            actor_user_id=actor_user_id,
            target_type="runtime_pool",
            target_id=str(pool.id),
            payload={"pool_id": str(pool.id), "draining": draining},
        )
        return _pool_record(pool)

    @staticmethod
    def _resolve_node(node_id):
        """按 ID 解析绑定节点；未指定时返回 None，不存在时抛 NotFound。"""
        if node_id is None:
            return None
        node = Node.objects.filter(pk=node_id).first()
        if node is None:
            raise RuntimeInventoryNotFound("绑定节点不存在")
        return node

    def _apply_pool(
        self, pool: RuntimePool, value: Mapping[str, object]
    ) -> None:
        """校验绑定对象并将配置字段写入 Pool 模型实例。

        Args:
            pool: 待写入的 Pool 实例。
            value: Pool 配置字段映射。

        Raises:
            RuntimeInventoryNotFound: 节点/节点组/fallback Pool 不存在。
            RuntimeInventoryConflict: 绑定节点不存在。
        """
        group_id = value.get("node_group_id")
        node_id = value.get("fixed_node_id")
        group = (
            Node_Group.objects.filter(pk=group_id).first()
            if group_id is not None
            else None
        )
        if group_id is not None and group is None:
            raise RuntimeInventoryNotFound("绑定节点组不存在")
        node = self._resolve_node(node_id)
        fallback_id = value.get("fallback_pool_id")
        fallback = (
            RuntimePool.objects.filter(pk=fallback_id).first()
            if fallback_id is not None
            else None
        )
        if fallback_id is not None and fallback is None:
            raise RuntimeInventoryNotFound("fallback Pool 不存在")
        pool.name = value["name"]
        pool.enabled = value["enabled"]
        pool.priority = value["priority"]
        pool.target_kind = value["target_kind"]
        pool.security_mode = value["security_mode"]
        pool.storage_mode = value["storage_mode"]
        pool.pre_pull_images = value["pre_pull_images"]
        pool.cpu_capacity_millicores = value["cpu_capacity_millicores"]
        pool.memory_capacity_bytes = value["memory_capacity_bytes"]
        pool.disk_capacity_bytes = value["disk_capacity_bytes"]
        pool.max_running = value["max_running"]
        pool.max_starting = value["max_starting"]
        pool.allow_fallback = value["allow_fallback"]
        pool.node_group = group
        pool.fixed_node = node
        pool.architectures = list(value["architectures"])
        pool.label_selector = dict(value["label_selector"])
        pool.allowed_image_digests = list(value["allowed_image_digests"])
        pool.network_policy = dict(value["network_policy"])
        pool.fallback_pool = fallback

    @staticmethod
    def _replace_memberships(pool, host_ids) -> None:
        """整组重建 Pool 的专用主机成员关系（全部必须为 dedicated Host）。

        Args:
            pool: 目标 Pool 实例。
            host_ids: 专用主机 ID 列表。

        Raises:
            RuntimeInventoryNotFound: 存在不存在的专用 Host。
            RuntimeInventoryConflict: 列表中含非 dedicated 类型 Host。
        """
        normalized = [str(value) for value in host_ids]
        hosts = {
            str(host.id): host
            for host in RuntimeHost.objects.select_for_update().filter(
                id__in=normalized
            )
        }
        if set(hosts) != set(normalized):
            raise RuntimeInventoryNotFound("专用 Runtime Host 不存在")
        if any(host.host_kind != RuntimeHostKind.DEDICATED for host in hosts.values()):
            raise RuntimeInventoryConflict("专用主机池只能绑定 dedicated Host")
        RuntimePoolHostMembership.objects.filter(pool=pool).delete()
        RuntimePoolHostMembership.objects.bulk_create(
            [
                RuntimePoolHostMembership(pool=pool, host=hosts[host_id])
                for host_id in normalized
            ]
        )

    @staticmethod
    def _save_validated(instance) -> None:
        """执行模型 full_clean 校验后保存实例。

        Args:
            instance: 待保存的 Django 模型实例。

        Raises:
            RuntimeInventoryConflict: 模型校验失败。
        """
        try:
            instance.full_clean()
            instance.save()
        except ValidationError as error:
            raise RuntimeInventoryConflict(_model_validation_message(error)) from error

    @staticmethod
    def _audit(
        action_id: str,
        *,
        actor_user_id: int,
        target_type: str,
        target_id: str,
        payload: dict[str, object],
    ) -> None:
        """写入一条库存操作审计记录。

        Args:
            action_id: 审计动作标识。
            actor_user_id: 操作者用户 ID。
            target_type: 目标资源类型。
            target_id: 目标资源 ID。
            payload: 审计载荷。
        """
        from src.apps.core.audit.publisher import AuditPublisher

        AuditPublisher.write(
            action_id=action_id,
            actor=actor_user_id,
            payload=payload,
            target_type=target_type,
            target_id=target_id,
        )


__all__ = [
    "RuntimeInventoryConflict",
    "RuntimeInventoryNotFound",
    "RuntimeInventoryService",
]
