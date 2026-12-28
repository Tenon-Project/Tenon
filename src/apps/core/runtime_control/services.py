"""运行时控制面租约服务：资源租约的获取、激活、续期、吊销、释放与容量预留。"""

from __future__ import annotations

import re
import uuid
from collections.abc import Callable, Collection
from contextlib import nullcontext
from dataclasses import dataclass
from datetime import datetime, timedelta
from threading import Lock

from django.db import (
    IntegrityError,
    OperationalError,
    close_old_connections,
    connection,
    transaction,
)
from django.utils import timezone

from .models import (
    ACTIVE_LEASE_STATES,
    RuntimeLeaseState,
    RuntimePlacement,
    RuntimeEpochCounter,
    RuntimeHost,
    RuntimeLease,
    RuntimePool,
)


class RuntimeLeaseError(RuntimeError):
    """运行时租约相关错误的基类。"""
    pass


class LeaseConflict(RuntimeLeaseError):
    """租约竞争冲突：资源已被占用或租约获取无法收敛。"""
    pass


class LeaseCapacityUnavailable(LeaseConflict):
    """资源池或主机容量不足，无法为租约预留资源。"""
    pass


class IdempotencyConflict(RuntimeLeaseError):
    """幂等键已被用于不同租约输入时的冲突。"""
    pass


class LeaseStateConflict(RuntimeLeaseError):
    """租约状态机不允许当前操作（如从错误状态激活或续期）。"""
    pass


class StaleRuntimeCommand(RuntimeLeaseError):
    """命令携带的 fencing epoch 或 placement 版本已过期。"""
    pass


@dataclass(frozen=True)
class LeaseTimingPolicy:
    """租约时间策略：续期间隔、TTL、丢失宽限期与配置版本。"""

    renew_interval_seconds: int = 30
    ttl_seconds: int = 180
    lost_grace_seconds: int = 180
    config_version: int = 1

    def __post_init__(self) -> None:
        """校验时间策略各字段为合法整数且满足区间约束。"""
        values = (
            self.renew_interval_seconds,
            self.ttl_seconds,
            self.lost_grace_seconds,
            self.config_version,
        )
        if any(isinstance(value, bool) or not isinstance(value, int) for value in values):
            raise ValueError("lease timing values must be integers")
        if not 5 <= self.renew_interval_seconds <= 300:
            raise ValueError("renew_interval_seconds is outside the allowed range")
        if self.ttl_seconds < 5 * self.renew_interval_seconds:
            raise ValueError("ttl_seconds must be at least five renew intervals")
        if self.ttl_seconds > 3600:
            raise ValueError("ttl_seconds is outside the allowed range")
        if not self.renew_interval_seconds <= self.lost_grace_seconds <= 3600:
            raise ValueError("lost_grace_seconds is outside the allowed range")
        if self.config_version < 1:
            raise ValueError("config_version must be positive")


@dataclass(frozen=True)
class LeaseAcquisitionResult:
    """租约获取结果：租约实例与是否为新建。"""

    lease: RuntimeLease
    created: bool


@dataclass(frozen=True)
class LeaseResourceReservation:
    """租约的资源预留量：CPU、内存与磁盘。"""

    cpu_millicores: int
    memory_bytes: int
    disk_bytes: int

    def __post_init__(self) -> None:
        """校验三项预留量均为正整数。"""
        for field, value in (
            ("cpu_millicores", self.cpu_millicores),
            ("memory_bytes", self.memory_bytes),
            ("disk_bytes", self.disk_bytes),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError(f"{field} must be a positive integer")


_IDEMPOTENCY_KEY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$")
_SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")
_IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_SQLITE_LEASE_ACQUIRE_LOCK = Lock()


def _uuid(value: object, field: str) -> uuid.UUID:
    """将输入解析为 UUID。

    Args:
        value: 待解析的输入值。
        field: 出错提示中使用的字段名。

    Returns:
        解析后的 UUID 对象。

    Raises:
        ValueError: 输入不是合法 UUID。
    """
    try:
        parsed = uuid.UUID(str(value))
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError(f"{field} must be a UUID") from exc
    return parsed


def _identifier(value: object, field: str, pattern: re.Pattern[str] = _IDENTIFIER) -> str:
    """校验输入为合法标识符字符串。

    Args:
        value: 待校验的输入值。
        field: 出错提示中使用的字段名。
        pattern: 匹配标识符的正则表达式。

    Returns:
        通过校验的字符串。

    Raises:
        ValueError: 输入不匹配指定模式。
    """
    text = str(value or "")
    if not pattern.fullmatch(text):
        raise ValueError(f"{field} is invalid")
    return text


def _sha256(value: object) -> str:
    """校验输入为 64 位小写十六进制 SHA-256 摘要。

    Args:
        value: 待校验的输入值。

    Returns:
        通过校验的十六进制摘要字符串。

    Raises:
        ValueError: 输入不是合法的 SHA-256 十六进制串。
    """
    text = str(value or "")
    if not _SHA256_HEX.fullmatch(text):
        raise ValueError("spec_sha256 is invalid")
    return text


def _datetime(value: object, field: str) -> datetime:
    """校验输入为 datetime 实例。

    Args:
        value: 待校验的输入值。
        field: 出错提示中使用的字段名。

    Returns:
        原样返回的 datetime 对象。

    Raises:
        ValueError: 输入不是 datetime 实例。
    """
    if not isinstance(value, datetime):
        raise ValueError(f"{field} must be a datetime")
    return value


class RuntimeLeaseService:
    """运行时资源租约服务：负责租约全生命周期与容量账目的一致性维护。"""

    def __init__(
        self,
        *,
        policy: LeaseTimingPolicy | None = None,
        clock: Callable[[], datetime] = timezone.now,
    ):
        """初始化租约服务。

        Args:
            policy: 租约时间策略，缺省使用默认策略。
            clock: 获取当前时间的时钟函数，可注入以便测试。
        """
        self._policy = policy or LeaseTimingPolicy()
        self._clock = clock

    def renewal_expiry(self, renewed_at: datetime) -> datetime:
        """按策略计算续期后的过期时间。

        Args:
            renewed_at: 本次续期的时间戳。

        Returns:
            renewed_at 加上 TTL 秒数后的过期时间。
        """
        return _datetime(renewed_at, "renewed_at") + timedelta(
            seconds=self._policy.ttl_seconds
        )

    def acquire(
        self,
        *,
        resource_id: object,
        placement_id: object,
        holder_gateway_id: object,
        idempotency_key: object,
        spec_sha256: object,
        reservation: LeaseResourceReservation | None = None,
        runtime_id: object = "",
    ) -> LeaseAcquisitionResult:
        """获取资源租约。

        Args:
            resource_id: 目标资源 UUID。
            placement_id: 当前生效的放置记录 UUID。
            holder_gateway_id: 持有租约的网关标识符。
            idempotency_key: 幂等键，相同键重复调用返回既有租约。
            spec_sha256: 期望运行时规格的 SHA-256 摘要。
            reservation: 资源预留量，为 None 表示不预留容量。
            runtime_id: 计划中的运行时标识符，可为空。

        Returns:
            租约获取结果，包含租约实例与是否新建。

        Raises:
            ValueError: 输入字段校验失败。
            TypeError: reservation 类型不是 LeaseResourceReservation。
            StaleRuntimeCommand: 当前放置记录不可用。
            LeaseConflict: 资源已有活跃租约或获取无法收敛。
            LeaseCapacityUnavailable: 资源池或主机容量不足。
        """
        normalized_resource_id = _uuid(resource_id, "resource_id")
        normalized_placement_id = _uuid(placement_id, "placement_id")
        gateway_id = _identifier(holder_gateway_id, "holder_gateway_id")
        key = _identifier(idempotency_key, "idempotency_key", _IDEMPOTENCY_KEY)
        spec_hash = _sha256(spec_sha256)
        if reservation is not None and not isinstance(
            reservation, LeaseResourceReservation
        ):
            raise TypeError("reservation must be LeaseResourceReservation")
        planned_runtime_id = (
            _identifier(runtime_id, "runtime_id") if runtime_id not in (None, "") else ""
        )

        guard = _SQLITE_LEASE_ACQUIRE_LOCK if connection.vendor == "sqlite" else nullcontext()
        with guard:
            return self._acquire_with_retry(
                resource_id=normalized_resource_id,
                placement_id=normalized_placement_id,
                holder_gateway_id=gateway_id,
                idempotency_key=key,
                spec_sha256=spec_hash,
                reservation=reservation,
                runtime_id=planned_runtime_id,
            )

    def _acquire_with_retry(
        self,
        *,
        resource_id: uuid.UUID,
        placement_id: uuid.UUID,
        holder_gateway_id: str,
        idempotency_key: str,
        spec_sha256: str,
        reservation: LeaseResourceReservation | None,
        runtime_id: str,
    ) -> LeaseAcquisitionResult:
        """带重试的租约获取：冲突或锁竞争时最多尝试三轮。

        Args:
            resource_id: 目标资源 UUID。
            placement_id: 当前生效的放置记录 UUID。
            holder_gateway_id: 持有租约的网关标识符。
            idempotency_key: 幂等键。
            spec_sha256: 期望运行时规格的 SHA-256 摘要。
            reservation: 资源预留量，可为 None。
            runtime_id: 计划中的运行时标识符。

        Returns:
            租约获取结果。

        Raises:
            LeaseConflict: 三轮尝试后仍无法收敛。
            StaleRuntimeCommand: 当前放置记录不可用。
            LeaseCapacityUnavailable: 容量不足。
        """
        for attempt in range(3):
            try:
                return self._acquire_once(
                    resource_id=resource_id,
                    placement_id=placement_id,
                    holder_gateway_id=holder_gateway_id,
                    idempotency_key=idempotency_key,
                    spec_sha256=spec_sha256,
                    reservation=reservation,
                    runtime_id=runtime_id,
                )
            except IntegrityError as exc:
                return self._resolve_acquire_race(
                    resource_id=resource_id,
                    placement_id=placement_id,
                    holder_gateway_id=holder_gateway_id,
                    idempotency_key=idempotency_key,
                    spec_sha256=spec_sha256,
                    reservation=reservation,
                    runtime_id=runtime_id,
                    original=exc,
                )
            except OperationalError as exc:
                if "locked" not in str(exc).lower():
                    raise
                close_old_connections()
                try:
                    return self._resolve_acquire_race(
                        resource_id=resource_id,
                        placement_id=placement_id,
                        holder_gateway_id=holder_gateway_id,
                        idempotency_key=idempotency_key,
                        spec_sha256=spec_sha256,
                        reservation=reservation,
                        runtime_id=runtime_id,
                        original=exc,
                    )
                except OperationalError as resolution_error:
                    if "locked" not in str(resolution_error).lower():
                        raise
                    if attempt == 2:
                        raise LeaseConflict(
                            "resource lease acquisition did not converge"
                        ) from resolution_error
                    continue
                except LeaseConflict as race:
                    if attempt == 2:
                        raise LeaseConflict(
                            "resource lease acquisition did not converge"
                        ) from race
                    continue
        raise LeaseConflict("resource lease acquisition did not converge")

    def _acquire_once(
        self,
        *,
        resource_id: uuid.UUID,
        placement_id: uuid.UUID,
        holder_gateway_id: str,
        idempotency_key: str,
        spec_sha256: str,
        reservation: LeaseResourceReservation | None,
        runtime_id: str,
    ) -> LeaseAcquisitionResult:
        """单轮租约获取：幂等检查、放置校验、容量预留并创建租约。

        Args:
            resource_id: 目标资源 UUID。
            placement_id: 当前生效的放置记录 UUID。
            holder_gateway_id: 持有租约的网关标识符。
            idempotency_key: 幂等键。
            spec_sha256: 期望运行时规格的 SHA-256 摘要。
            reservation: 资源预留量，可为 None。
            runtime_id: 计划中的运行时标识符。

        Returns:
            租约获取结果；命中幂等键时 created 为 False。

        Raises:
            StaleRuntimeCommand: 当前放置记录不可用。
            LeaseConflict: 资源已有活跃租约。
            LeaseCapacityUnavailable: 资源池或主机容量不足。
        """
        now = _datetime(self._clock(), "clock")
        with transaction.atomic():
            repeated = RuntimeLease.objects.select_for_update().filter(
                idempotency_key=idempotency_key,
            ).first()
            if repeated is not None:
                self._assert_idempotent_match(
                    repeated,
                    resource_id=resource_id,
                    placement_id=placement_id,
                    holder_gateway_id=holder_gateway_id,
                    spec_sha256=spec_sha256,
                    reservation=reservation,
                    runtime_id=runtime_id,
                )
                return LeaseAcquisitionResult(lease=repeated, created=False)

            placement = RuntimePlacement.objects.select_for_update().select_related("host").filter(
                pk=placement_id,
                resource_id=resource_id,
            ).first()
            if placement is None or not placement.is_current:
                raise StaleRuntimeCommand("current placement is unavailable")

            active = RuntimeLease.objects.select_for_update().filter(
                resource_id=resource_id,
                state__in=ACTIVE_LEASE_STATES,
            ).first()
            if active is not None:
                raise LeaseConflict(f"resource already has active lease {active.id}")

            allocated_cpu = reservation.cpu_millicores if reservation else 0
            allocated_memory = reservation.memory_bytes if reservation else 0
            allocated_disk = reservation.disk_bytes if reservation else 0
            if reservation is not None:
                self._reserve_capacity(
                    placement=placement,
                    reservation=reservation,
                )

            RuntimeEpochCounter.objects.get_or_create(
                resource_id=resource_id,
                defaults={"last_epoch": 0},
            )
            counter = RuntimeEpochCounter.objects.select_for_update().get(
                resource_id=resource_id,
            )
            counter.last_epoch += 1
            counter.save(update_fields=["last_epoch", "updated_at"])

            lease = RuntimeLease.objects.create(
                resource_id=resource_id,
                placement=placement,
                placement_version=placement.version,
                host=placement.host,
                holder_gateway_id=holder_gateway_id,
                fencing_epoch=counter.last_epoch,
                state=RuntimeLeaseState.ACQUIRING,
                idempotency_key=idempotency_key,
                spec_sha256=spec_sha256,
                config_version=self._policy.config_version,
                allocated_cpu_millicores=allocated_cpu,
                allocated_memory_bytes=allocated_memory,
                allocated_disk_bytes=allocated_disk,
                runtime_id=runtime_id,
                issued_at=now,
                renewed_at=now,
                expires_at=now + timedelta(seconds=self._policy.ttl_seconds),
            )
            return LeaseAcquisitionResult(lease=lease, created=True)

    def _resolve_acquire_race(
        self,
        *,
        resource_id: uuid.UUID,
        placement_id: uuid.UUID,
        holder_gateway_id: str,
        idempotency_key: str,
        spec_sha256: str,
        reservation: LeaseResourceReservation | None,
        runtime_id: str,
        original: Exception,
    ) -> LeaseAcquisitionResult:
        """租约获取竞争失败后的裁决：区分幂等重放与真实冲突。

        Args:
            resource_id: 目标资源 UUID。
            placement_id: 当前生效的放置记录 UUID。
            holder_gateway_id: 持有租约的网关标识符。
            idempotency_key: 幂等键。
            spec_sha256: 期望运行时规格的 SHA-256 摘要。
            reservation: 资源预留量，可为 None。
            runtime_id: 计划中的运行时标识符。
            original: 触发竞争的原始异常。

        Returns:
            幂等重放命中时返回既有租约（created 为 False）。

        Raises:
            LeaseConflict: 幂等键对应的输入不一致或资源确有活跃租约。
        """
        close_old_connections()
        repeated = RuntimeLease.objects.filter(idempotency_key=idempotency_key).first()
        if repeated is not None:
            self._assert_idempotent_match(
                repeated,
                resource_id=resource_id,
                placement_id=placement_id,
                holder_gateway_id=holder_gateway_id,
                spec_sha256=spec_sha256,
                reservation=reservation,
                runtime_id=runtime_id,
            )
            return LeaseAcquisitionResult(lease=repeated, created=False)
        active = RuntimeLease.objects.filter(
            resource_id=resource_id,
            state__in=ACTIVE_LEASE_STATES,
        ).first()
        if active is not None:
            raise LeaseConflict(f"resource already has active lease {active.id}") from original
        raise LeaseConflict("resource lease acquisition conflicted") from original

    def _assert_idempotent_match(
        self,
        lease: RuntimeLease,
        *,
        resource_id: uuid.UUID,
        placement_id: uuid.UUID,
        holder_gateway_id: str,
        spec_sha256: str,
        reservation: LeaseResourceReservation | None,
        runtime_id: str,
    ) -> None:
        """校验幂等键对应的既有租约与本次请求输入完全一致。

        Args:
            lease: 幂等键命中的既有租约。
            resource_id: 目标资源 UUID。
            placement_id: 当前生效的放置记录 UUID。
            holder_gateway_id: 持有租约的网关标识符。
            spec_sha256: 期望运行时规格的 SHA-256 摘要。
            reservation: 资源预留量，可为 None。
            runtime_id: 计划中的运行时标识符。

        Raises:
            IdempotencyConflict: 既有租约与本次输入不一致。
        """
        if (
            lease.resource_id != resource_id
            or lease.placement_id != placement_id
            or lease.holder_gateway_id != holder_gateway_id
            or lease.spec_sha256 != spec_sha256
            or lease.config_version != self._policy.config_version
            or lease.allocated_cpu_millicores
            != (reservation.cpu_millicores if reservation else 0)
            or lease.allocated_memory_bytes
            != (reservation.memory_bytes if reservation else 0)
            or lease.allocated_disk_bytes
            != (reservation.disk_bytes if reservation else 0)
            or lease.runtime_id != runtime_id
        ):
            raise IdempotencyConflict("idempotency key was already used with different lease input")

    @staticmethod
    def _reserve_capacity(
        *,
        placement: RuntimePlacement,
        reservation: LeaseResourceReservation,
    ) -> None:
        """为租约在资源池与目标主机上预留容量账目。

        Args:
            placement: 租约所属的放置记录。
            reservation: 资源预留量。

        Raises:
            StaleRuntimeCommand: 放置记录指向的主机不可用。
            LeaseCapacityUnavailable: 资源池或主机容量不足。
        """
        from .registry import OrmRuntimeHostProvider

        pool = RuntimePool.objects.select_for_update().get(pk=placement.pool_id)
        target_hosts = OrmRuntimeHostProvider._filter_target(
            RuntimeHost.objects.select_for_update(),
            pool,
        )
        hosts = list(target_hosts.order_by("id"))
        host = next((item for item in hosts if item.id == placement.host_id), None)
        if host is None or host.host_instance_id != placement.host_instance_id:
            raise StaleRuntimeCommand("placement host is unavailable")
        used_cpu = sum(item.allocated_cpu_millicores for item in hosts)
        used_memory = sum(item.allocated_memory_bytes for item in hosts)
        used_disk = sum(item.allocated_disk_bytes for item in hosts)
        running = sum(item.running_count for item in hosts)
        starting = sum(item.starting_count for item in hosts)
        if (
            min(
                pool.cpu_capacity_millicores,
                pool.memory_capacity_bytes,
                pool.disk_capacity_bytes,
                pool.max_running,
                pool.max_starting,
            ) <= 0
            or used_cpu + reservation.cpu_millicores > pool.cpu_capacity_millicores
            or used_memory + reservation.memory_bytes > pool.memory_capacity_bytes
            or used_disk + reservation.disk_bytes > pool.disk_capacity_bytes
            or starting >= pool.max_starting
            or running + starting >= pool.max_running
            or host.starting_count >= host.max_starting
            or host.running_count + host.starting_count >= host.max_running
            or host.allocated_cpu_millicores + reservation.cpu_millicores
            > host.cpu_capacity_millicores
            or host.allocated_memory_bytes + reservation.memory_bytes
            > host.memory_capacity_bytes
            or host.allocated_disk_bytes + reservation.disk_bytes
            > host.disk_capacity_bytes
        ):
            raise LeaseCapacityUnavailable("runtime capacity is unavailable")
        host.allocated_cpu_millicores += reservation.cpu_millicores
        host.allocated_memory_bytes += reservation.memory_bytes
        host.allocated_disk_bytes += reservation.disk_bytes
        host.starting_count += 1
        host.save(
            update_fields=[
                "allocated_cpu_millicores",
                "allocated_memory_bytes",
                "allocated_disk_bytes",
                "starting_count",
                "updated_at",
            ]
        )

    def activate(
        self,
        *,
        lease_id: object,
        fencing_epoch: int,
        placement_version: int,
        runtime_id: object,
    ) -> RuntimeLease:
        """将 ACQUIRING 租约激活为 ACTIVE，并结转被取代的过期租约。

        Args:
            lease_id: 租约 UUID。
            fencing_epoch: 命令携带的 fencing epoch，必须与租约一致。
            placement_version: 命令携带的放置版本，必须与租约一致。
            runtime_id: 运行时标识符。

        Returns:
            已激活的租约实例。

        Raises:
            ValueError: runtime_id 不是合法标识符。
            StaleRuntimeCommand: 租约不存在或 fencing/放置版本过期。
            LeaseStateConflict: 租约状态不允许激活或运行时代码不一致。
        """
        runtime = _identifier(runtime_id, "runtime_id")
        with transaction.atomic():
            lease = self._locked_lease(lease_id)
            self._assert_identity(lease, fencing_epoch=fencing_epoch, placement_version=placement_version)
            self._assert_current_placement(lease)
            if lease.state == RuntimeLeaseState.ACTIVE:
                if lease.runtime_id != runtime:
                    raise LeaseStateConflict("active lease runtime_id differs")
                return lease
            if lease.state != RuntimeLeaseState.ACQUIRING:
                raise LeaseStateConflict(f"lease cannot activate from {lease.state}")
            if lease.runtime_id and lease.runtime_id != runtime:
                raise LeaseStateConflict("acquiring lease runtime_id differs")
            superseded = tuple(
                RuntimeLease.objects.select_for_update()
                .select_related("placement")
                .filter(
                    resource_id=lease.resource_id,
                    state=RuntimeLeaseState.EXPIRED,
                    fencing_epoch__lt=lease.fencing_epoch,
                )
                .order_by("fencing_epoch")
            )
            released_at = _datetime(self._clock(), "clock")
            for expired in superseded:
                if expired.allocated_cpu_millicores:
                    self._release_capacity(expired)
                expired.state = RuntimeLeaseState.RELEASED
                expired.release_reason = "superseded_by_new_lease"
                expired.released_at = released_at
                expired.save(
                    update_fields=[
                        "state",
                        "release_reason",
                        "released_at",
                        "updated_at",
                    ]
                )
            if lease.allocated_cpu_millicores:
                host = RuntimeHost.objects.select_for_update().get(
                    pk=lease.host_id
                )
                if host.starting_count < 1:
                    raise LeaseStateConflict("runtime starting capacity is inconsistent")
                host.starting_count -= 1
                host.running_count += 1
                host.save(
                    update_fields=["starting_count", "running_count", "updated_at"]
                )
            lease.runtime_id = runtime
            lease.capacity_running = bool(lease.allocated_cpu_millicores)
            lease.state = RuntimeLeaseState.ACTIVE
            lease.save(
                update_fields=[
                    "runtime_id",
                    "capacity_running",
                    "state",
                    "updated_at",
                ]
            )
            return lease

    def renew(
        self,
        *,
        lease_id: object,
        fencing_epoch: int,
        placement_version: int,
        now: datetime | None = None,
    ) -> RuntimeLease:
        """续期租约：刷新续期时间并按 TTL 顺延过期时间。

        Args:
            lease_id: 租约 UUID。
            fencing_epoch: 命令携带的 fencing epoch，必须与租约一致。
            placement_version: 命令携带的放置版本，必须与租约一致。
            now: 续期时间戳，缺省取当前时钟。

        Returns:
            已续期的租约实例。

        Raises:
            StaleRuntimeCommand: 租约不存在、版本过期或续期时间倒退。
            LeaseStateConflict: 租约不是 ACTIVE 或已过期。
        """
        renewed_at = _datetime(now if now is not None else self._clock(), "now")
        with transaction.atomic():
            lease = self._locked_lease(lease_id)
            self._assert_identity(lease, fencing_epoch=fencing_epoch, placement_version=placement_version)
            self._assert_current_placement(lease)
            if lease.state != RuntimeLeaseState.ACTIVE:
                raise LeaseStateConflict(f"lease cannot renew from {lease.state}")
            if renewed_at < lease.renewed_at:
                raise StaleRuntimeCommand("lease renewal time moved backwards")
            if renewed_at >= lease.expires_at:
                raise LeaseStateConflict("lease already expired")
            lease.renewed_at = renewed_at
            lease.expires_at = renewed_at + timedelta(seconds=self._policy.ttl_seconds)
            lease.save(update_fields=["renewed_at", "expires_at", "updated_at"])
            return lease

    def begin_revoke(
        self,
        *,
        lease_id: object,
        fencing_epoch: int,
        placement_version: int,
        reason: object,
    ) -> RuntimeLease:
        """将租约置为 REVOKING 状态并记录吊销原因。

        Args:
            lease_id: 租约 UUID。
            fencing_epoch: 命令携带的 fencing epoch，必须与租约一致。
            placement_version: 命令携带的放置版本，必须与租约一致。
            reason: 吊销原因标识符。

        Returns:
            处于 REVOKING 状态的租约实例；已在吊销中且原因相同时幂等返回。

        Raises:
            ValueError: reason 不是合法标识符。
            StaleRuntimeCommand: 租约不存在或版本过期。
            LeaseStateConflict: 租约状态不允许吊销或吊销原因不同。
        """
        normalized_reason = _identifier(reason, "reason")
        with transaction.atomic():
            lease = self._locked_lease(lease_id)
            self._assert_identity(lease, fencing_epoch=fencing_epoch, placement_version=placement_version)
            if lease.state == RuntimeLeaseState.REVOKING:
                if lease.release_reason != normalized_reason:
                    raise LeaseStateConflict("lease is revoking for another reason")
                return lease
            if lease.state not in {RuntimeLeaseState.ACQUIRING, RuntimeLeaseState.ACTIVE}:
                raise LeaseStateConflict(f"lease cannot revoke from {lease.state}")
            lease.state = RuntimeLeaseState.REVOKING
            lease.release_reason = normalized_reason
            lease.save(update_fields=["state", "release_reason", "updated_at"])
            return lease

    def restore_save_blocked_stop(
        self,
        *,
        lease_id: object,
        fencing_epoch: int,
        placement_version: int,
        reason: str,
    ) -> RuntimeLease:
        """恢复因保存失败而中止的自愿停机租约为 ACTIVE。

        Args:
            lease_id: 租约 UUID。
            fencing_epoch: 命令携带的 fencing epoch，必须与租约一致。
            placement_version: 命令携带的放置版本，必须与租约一致。
            reason: 停机原因，仅允许 user_requested 或 idle_timeout。

        Returns:
            恢复为 ACTIVE 的租约实例。

        Raises:
            LeaseStateConflict: 停机原因不允许恢复或租约已不可恢复。
            StaleRuntimeCommand: 租约不存在或版本过期。
        """
        if reason not in {"user_requested", "idle_timeout"}:
            raise LeaseStateConflict("only voluntary stops may be restored")
        now = _datetime(self._clock(), "clock")
        with transaction.atomic():
            lease = self._locked_lease(lease_id)
            self._assert_identity(lease, fencing_epoch=fencing_epoch, placement_version=placement_version)
            self._assert_current_placement(lease)
            if (
                lease.state != RuntimeLeaseState.REVOKING
                or lease.release_reason != reason
                or lease.expires_at <= now
                or lease.released_at is not None
                or not lease.capacity_running
                or not lease.runtime_id
            ):
                raise LeaseStateConflict("save-blocked stop lease is no longer restorable")
            lease.state = RuntimeLeaseState.ACTIVE
            lease.release_reason = ""
            lease.save(update_fields=["state", "release_reason", "updated_at"])
            return lease

    def mark_expired(
        self,
        *,
        lease_id: object,
        fencing_epoch: int,
        placement_version: int,
        now: datetime | None = None,
    ) -> RuntimeLease:
        """将已到期且未正常释放的租约标记为 EXPIRED。

        Args:
            lease_id: 租约 UUID。
            fencing_epoch: 命令携带的 fencing epoch，必须与租约一致。
            placement_version: 命令携带的放置版本，必须与租约一致。
            now: 判定时间，缺省取当前时钟。

        Returns:
            已标记过期的租约实例；已是 EXPIRED 且原因兼容时幂等返回。

        Raises:
            StaleRuntimeCommand: 租约不存在或版本过期。
            LeaseStateConflict: 租约状态不允许过期、已有其他释放原因或尚未到期。
        """
        expired_at = _datetime(now if now is not None else self._clock(), "now")
        with transaction.atomic():
            lease = self._locked_lease(lease_id)
            self._assert_identity(
                lease,
                fencing_epoch=fencing_epoch,
                placement_version=placement_version,
            )
            if lease.state == RuntimeLeaseState.EXPIRED:
                if lease.release_reason not in {"", "lease_lost"}:
                    raise LeaseStateConflict(
                        "expired lease has another release reason"
                    )
                return lease
            if lease.state not in ACTIVE_LEASE_STATES:
                raise LeaseStateConflict(
                    f"lease cannot expire from {lease.state}"
                )
            if lease.expires_at > expired_at:
                raise LeaseStateConflict("lease has not expired")
            lease.state = RuntimeLeaseState.EXPIRED
            lease.release_reason = "lease_lost"
            lease.save(update_fields=["state", "release_reason", "updated_at"])
            return lease

    def release(
        self,
        *,
        lease_id: object,
        fencing_epoch: int,
        placement_version: int,
        reason: object,
        forced_with_unsaved_risk: bool = False,
    ) -> RuntimeLease:
        """释放租约并归还其占用的容量账目。

        Args:
            lease_id: 租约 UUID。
            fencing_epoch: 命令携带的 fencing epoch，必须与租约一致。
            placement_version: 命令携带的放置版本，必须与租约一致。
            reason: 释放原因标识符。
            forced_with_unsaved_risk: 是否为带未保存数据风险的强制释放。

        Returns:
            已释放的租约实例；已是 RELEASED 且原因相同时幂等返回。

        Raises:
            ValueError: reason 不是合法标识符。
            TypeError: forced_with_unsaved_risk 不是 bool。
            StaleRuntimeCommand: 租约不存在或版本过期。
            LeaseStateConflict: 租约状态不允许释放、释放原因不同或容量账目不一致。
        """
        normalized_reason = _identifier(reason, "reason")
        if not isinstance(forced_with_unsaved_risk, bool):
            raise TypeError("forced_with_unsaved_risk must be a bool")
        released_at = _datetime(self._clock(), "clock")
        with transaction.atomic():
            lease = self._locked_lease(lease_id)
            self._assert_identity(lease, fencing_epoch=fencing_epoch, placement_version=placement_version)
            if lease.state == RuntimeLeaseState.RELEASED:
                if lease.release_reason != normalized_reason:
                    raise LeaseStateConflict("lease was released for another reason")
                return lease
            if lease.state not in {
                RuntimeLeaseState.ACQUIRING,
                RuntimeLeaseState.ACTIVE,
                RuntimeLeaseState.REVOKING,
                RuntimeLeaseState.EXPIRED,
                RuntimeLeaseState.FAILED,
            }:
                raise LeaseStateConflict(f"lease cannot release from {lease.state}")
            if lease.allocated_cpu_millicores:
                self._release_capacity(lease)
            lease.state = RuntimeLeaseState.RELEASED
            lease.release_reason = normalized_reason
            lease.forced_with_unsaved_risk = forced_with_unsaved_risk
            lease.released_at = released_at
            lease.save(
                update_fields=[
                    "state",
                    "release_reason",
                    "forced_with_unsaved_risk",
                    "released_at",
                    "updated_at",
                ]
            )
            return lease

    @staticmethod
    def _release_capacity(lease: RuntimeLease) -> None:
        """归还租约占用的主机容量并回减运行/启动计数。

        Args:
            lease: 待释放容量的租约。

        Raises:
            LeaseStateConflict: 主机容量账目与租约预留量不一致。
        """
        RuntimePool.objects.select_for_update().get(
            pk=lease.placement.pool_id
        )
        host = RuntimeHost.objects.select_for_update().get(pk=lease.host_id)
        if (
            host.allocated_cpu_millicores < lease.allocated_cpu_millicores
            or host.allocated_memory_bytes < lease.allocated_memory_bytes
            or host.allocated_disk_bytes < lease.allocated_disk_bytes
        ):
            raise LeaseStateConflict("runtime allocation counters are inconsistent")
        if lease.capacity_running:
            if host.running_count < 1:
                raise LeaseStateConflict("runtime running capacity is inconsistent")
            host.running_count -= 1
        else:
            if host.starting_count < 1:
                raise LeaseStateConflict("runtime starting capacity is inconsistent")
            host.starting_count -= 1
        host.allocated_cpu_millicores -= lease.allocated_cpu_millicores
        host.allocated_memory_bytes -= lease.allocated_memory_bytes
        host.allocated_disk_bytes -= lease.allocated_disk_bytes
        host.save(
            update_fields=[
                "allocated_cpu_millicores",
                "allocated_memory_bytes",
                "allocated_disk_bytes",
                "starting_count",
                "running_count",
                "updated_at",
            ]
        )

    def assert_command_current(
        self,
        *,
        lease_id: object,
        resource_id: object,
        fencing_epoch: int,
        placement_version: int,
        allowed_states: Collection[str],
    ) -> RuntimeLease:
        """校验下发给节点的控制命令仍然对当前租约有效。

        Args:
            lease_id: 租约 UUID。
            resource_id: 命令期望的资源 UUID。
            fencing_epoch: 命令携带的 fencing epoch。
            placement_version: 命令携带的放置版本。
            allowed_states: 允许执行该命令的租约状态集合。

        Returns:
            校验通过的租约实例。

        Raises:
            ValueError: resource_id 非法或 allowed_states 不在租约状态枚举内。
            StaleRuntimeCommand: 租约不存在、资源不符或版本过期。
            LeaseStateConflict: 租约当前状态不在允许集合内。
        """
        normalized_resource_id = _uuid(resource_id, "resource_id")
        states = set(allowed_states)
        if not states or not states <= set(RuntimeLeaseState.values):
            raise ValueError("allowed_states is invalid")
        lease = RuntimeLease.objects.select_related("placement").filter(
            pk=_uuid(lease_id, "lease_id"),
        ).first()
        if lease is None:
            raise StaleRuntimeCommand("lease is unavailable")
        if lease.resource_id != normalized_resource_id:
            raise StaleRuntimeCommand("lease resource differs")
        self._assert_identity(lease, fencing_epoch=fencing_epoch, placement_version=placement_version)
        self._assert_current_placement(lease)
        if lease.state not in states:
            raise LeaseStateConflict(f"lease state {lease.state} is not allowed")
        return lease

    @staticmethod
    def _locked_lease(lease_id: object) -> RuntimeLease:
        """按 UUID 加行锁读取租约及其放置记录。

        Args:
            lease_id: 租约 UUID。

        Returns:
            加锁后的租约实例。

        Raises:
            StaleRuntimeCommand: 租约不存在。
        """
        lease = RuntimeLease.objects.select_for_update().select_related("placement").filter(
            pk=_uuid(lease_id, "lease_id"),
        ).first()
        if lease is None:
            raise StaleRuntimeCommand("lease is unavailable")
        return lease

    @staticmethod
    def _assert_identity(
        lease: RuntimeLease,
        *,
        fencing_epoch: int,
        placement_version: int,
    ) -> None:
        """校验命令携带的 fencing epoch 与放置版本与租约一致。

        Args:
            lease: 目标租约。
            fencing_epoch: 命令携带的 fencing epoch。
            placement_version: 命令携带的放置版本。

        Raises:
            ValueError: epoch 或版本不是整数。
            StaleRuntimeCommand: epoch 或放置版本已过期。
        """
        if isinstance(fencing_epoch, bool) or not isinstance(fencing_epoch, int):
            raise ValueError("fencing_epoch must be an integer")
        if isinstance(placement_version, bool) or not isinstance(placement_version, int):
            raise ValueError("placement_version must be an integer")
        if lease.fencing_epoch != fencing_epoch:
            raise StaleRuntimeCommand("fencing epoch is stale")
        if lease.placement_version != placement_version:
            raise StaleRuntimeCommand("placement version is stale")

    @staticmethod
    def _assert_current_placement(lease: RuntimeLease) -> None:
        """校验租约绑定的放置记录仍是当前生效版本。

        Args:
            lease: 目标租约。

        Raises:
            StaleRuntimeCommand: 当前放置记录已变更或不再是 is_current。
        """
        if not RuntimePlacement.objects.filter(
            pk=lease.placement_id,
            resource_id=lease.resource_id,
            version=lease.placement_version,
            is_current=True,
        ).exists():
            raise StaleRuntimeCommand("current placement changed")


__all__ = [
    "IdempotencyConflict",
    "LeaseAcquisitionResult",
    "LeaseConflict",
    "LeaseStateConflict",
    "LeaseTimingPolicy",
    "LeaseResourceReservation",
    "StaleRuntimeCommand",
    "RuntimeLeaseError",
    "RuntimeLeaseService",
]
