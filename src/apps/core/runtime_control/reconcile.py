"""运行时租约对账：确认过期租约对应的运行时已缺席后释放租约。"""

from __future__ import annotations

import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime

from django.db import transaction
from django.db.models import Q
from django.utils import timezone

from .models import (
    ACTIVE_LEASE_STATES,
    RuntimeLeaseState,
    RuntimeLease,
    RuntimeStartFence,
)
from .services import RuntimeLeaseService


@dataclass(frozen=True)
class RuntimeReconcileReport:
    """一次对账运行的结果报告：检查数、释放数与待确认数。"""

    examined: int
    released: int
    pending_confirmation: int
    released_resource_ids: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        """把对账报告序列化为字典。"""
        return {
            "examined": self.examined,
            "released": self.released,
            "pending_confirmation": self.pending_confirmation,
            "released_resource_ids": self.released_resource_ids,
        }


class RuntimeReconcileService:
    """租约对账服务：扫描过期/到期租约，向网关确认运行时已缺席后批量释放。"""

    def __init__(
        self,
        *,
        gateway_client=None,
        gateway_factory: Callable[[], object] | None = None,
        lease_service: RuntimeLeaseService | None = None,
        clock: Callable[[], datetime] = timezone.now,
    ) -> None:
        """初始化对账服务。

        Args:
            gateway_client: 已构造的网关客户端；与 gateway_factory 二选一。
            gateway_factory: 网关客户端工厂；与 gateway_client 二选一。
            lease_service: 租约服务；缺省时按 clock 构造默认服务。
            clock: 获取当前时间的可调用对象，缺省为 timezone.now。

        Raises:
            ValueError: 两个网关参数都未提供或同时提供时。
        """
        if gateway_client is None and gateway_factory is None:
            raise ValueError("gateway_client or gateway_factory is required")
        if gateway_client is not None and gateway_factory is not None:
            raise ValueError("gateway_client and gateway_factory are mutually exclusive")
        self._gateway = gateway_client
        self._gateway_factory = gateway_factory
        self._clock = clock
        self._leases = lease_service or RuntimeLeaseService(clock=clock)

    @classmethod
    def default(cls) -> "RuntimeReconcileService":
        """构造使用生产网关配置（延迟构造客户端）的默认对账服务。"""
        from .gateway_client import GatewayManagementClient, load_control_secret
        from .config import (
            RUNTIME_CONTROL_SECRET_FILE,
            RUNTIME_GATEWAY_CONTROL_TIMEOUT,
            RUNTIME_GATEWAY_CONTROL_URL,
        )

        def build_gateway() -> GatewayManagementClient:
            """按生产配置构造网关管理客户端。"""
            return GatewayManagementClient(
                base_url=RUNTIME_GATEWAY_CONTROL_URL,
                secret=load_control_secret(RUNTIME_CONTROL_SECRET_FILE),
                timeout_seconds=RUNTIME_GATEWAY_CONTROL_TIMEOUT,
            )

        return cls(gateway_factory=build_gateway)

    def run(self, *, limit: int = 100) -> RuntimeReconcileReport:
        """执行一轮对账：处理过期/到期租约并向网关确认缺席后释放。

        Args:
            limit: 本轮最多处理的候选租约数（1-1000）。

        Returns:
            本轮对账的结果报告。

        Raises:
            ValueError: limit 不是 1-1000 的整数时。
        """
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1000:
            raise ValueError("limit must be between 1 and 1000")
        now = self._clock()
        candidates = tuple(
            RuntimeLease.objects.select_related("host", "placement")
            .filter(
                Q(state=RuntimeLeaseState.EXPIRED)
                | Q(state__in=ACTIVE_LEASE_STATES, expires_at__lte=now)
            )
            # 对 fencing epoch N 的确认也证明同一资源所有更早的 epoch 均已缺席。
            # 优先处理最新的 epoch；当本地状态已到达 N 后，Agent 必须拒绝
            # 要求只移除更旧 epoch 的后续请求。
            .order_by("resource_id", "-fencing_epoch", "id")[:limit]
        )
        # 空队列不需要网关凭据。只有在确实存在待对账的过期运行时，
        # 配置失败才必须暴露出来。
        if candidates:
            self._gateway_client()
        released_resource_ids: list[str] = []
        handled_lease_ids: set[str] = set()
        pending_confirmation = 0
        for candidate in candidates:
            if str(candidate.id) in handled_lease_ids:
                continue
            lease = (
                RuntimeLease.objects.select_related("host", "placement")
                .filter(pk=candidate.id)
                .first()
            )
            if lease is None or lease.state not in (
                RuntimeLeaseState.EXPIRED,
                *ACTIVE_LEASE_STATES,
            ):
                continue
            try:
                if lease.state != RuntimeLeaseState.EXPIRED:
                    lease = self._leases.mark_expired(
                        lease_id=str(lease.id),
                        fencing_epoch=int(lease.fencing_epoch),
                        placement_version=int(lease.placement_version),
                        now=now,
                    )
                if RuntimeLease.objects.filter(
                    resource_id=lease.resource_id,
                    state__in=ACTIVE_LEASE_STATES,
                    fencing_epoch__gt=lease.fencing_epoch,
                ).exists():
                    pending_confirmation += 1
                    continue
                command = {
                    "schema_version": 1,
                    "request_id": str(
                        uuid.uuid5(
                            uuid.NAMESPACE_URL,
                            (
                                "runtime-absence:"
                                f"{lease.id}:{lease.fencing_epoch}"
                            ),
                        )
                    ),
                    "resource_id": str(lease.resource_id),
                    "lease_id": str(lease.id),
                    "maximum_fencing_epoch": int(lease.fencing_epoch),
                    "placement_version": int(lease.placement_version),
                    "reason": "lease_expired",
                }
                result = self._gateway.ensure_runtime_absent(
                    {
                        "host_id": str(lease.host_id),
                        "host_instance_id": str(lease.host.host_instance_id),
                        "command": command,
                    }
                )
                self._validate_absence_result(result, command)
                released_ids = self._release_confirmed_through(
                    resource_id=str(lease.resource_id),
                    maximum_fencing_epoch=int(lease.fencing_epoch),
                )
            except Exception:
                pending_confirmation += 1
                continue
            handled_lease_ids.update(released_ids)
            resource_id = str(lease.resource_id)
            if resource_id not in released_resource_ids:
                released_resource_ids.append(resource_id)
        return RuntimeReconcileReport(
            examined=len(candidates),
            released=len(released_resource_ids),
            pending_confirmation=pending_confirmation,
            released_resource_ids=tuple(released_resource_ids),
        )

    def _release_confirmed_through(
        self,
        *,
        resource_id: str,
        maximum_fencing_epoch: int,
    ) -> tuple[str, ...]:
        """释放被一次缺席证明覆盖的所有过期分配。

        Args:
            resource_id: 目标资源 ID。
            maximum_fencing_epoch: 缺席证明覆盖的最大 fencing epoch。

        Returns:
            已释放租约 ID 的元组。

        Raises:
            ValueError: 本次确认没有释放任何租约时。
        """
        released_ids: list[str] = []
        with transaction.atomic():
            leases = tuple(
                RuntimeLease.objects.select_for_update()
                .select_related("placement")
                .filter(
                    resource_id=resource_id,
                    state=RuntimeLeaseState.EXPIRED,
                    fencing_epoch__lte=maximum_fencing_epoch,
                )
                .order_by("-fencing_epoch", "id")
            )
            for lease in leases:
                dispatched = RuntimeStartFence.objects.filter(owner_plugin_id=lease.placement.owner_plugin_id,
                    idempotency_key=lease.idempotency_key).values_list('start_dispatched', flat=True).first()
                self._leases.release(
                    lease_id=str(lease.id),
                    fencing_epoch=int(lease.fencing_epoch),
                    placement_version=int(lease.placement_version),
                    reason="lease_lost",
                    forced_with_unsaved_risk=bool(lease.capacity_running or dispatched is not False),
                )
                released_ids.append(str(lease.id))
        if not released_ids:
            raise ValueError("Runtime absence confirmation released no lease")
        return tuple(released_ids)

    def _gateway_client(self):
        """惰性获取网关客户端：优先用已注入实例，否则通过工厂构造。

        Raises:
            RuntimeError: 既无网关客户端也无工厂时。
        """
        if self._gateway is None:
            if self._gateway_factory is None:
                raise RuntimeError("Runtime gateway is unavailable")
            self._gateway = self._gateway_factory()
        return self._gateway

    @staticmethod
    def _validate_absence_result(
        result: object,
        command: Mapping[str, object],
    ) -> None:
        """校验网关返回的缺席确认结果与请求命令一致。

        Args:
            result: 网关返回的缺席确认结果。
            command: 发起确认时使用的命令载荷。

        Raises:
            ValueError: 结果字段集合、status、resource_id、maximum_fencing_epoch
                或 absent 与命令不符时。
        """
        if (
            not isinstance(result, Mapping)
            or set(result)
            != {
                "status",
                "resource_id",
                "maximum_fencing_epoch",
                "absent",
            }
            or result["status"] != "absent"
            or result["resource_id"] != command["resource_id"]
            or result["maximum_fencing_epoch"]
            != command["maximum_fencing_epoch"]
            or result["absent"] is not True
        ):
            raise ValueError("Runtime absence confirmation differs")


def enqueue_runtime_reconcile() -> str:
    """把运行时对账任务入队（按 30 秒时间桶幂等去重）。

    Returns:
        入队任务的 ID。
    """
    import time

    from src.apps.workers.task_queue import TaskQueue

    bucket = int(time.time()) // 30
    return TaskQueue.enqueue(
        "default",
        "runtime.reconcile",
        {},
        idempotency_key=f"runtime-reconcile:{bucket}",
    )


__all__ = [
    "RuntimeReconcileReport",
    "RuntimeReconcileService",
    "enqueue_runtime_reconcile",
]
