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
    pass


class LeaseConflict(RuntimeLeaseError):
    pass


class LeaseCapacityUnavailable(LeaseConflict):
    pass


class IdempotencyConflict(RuntimeLeaseError):
    pass


class LeaseStateConflict(RuntimeLeaseError):
    pass


class StaleRuntimeCommand(RuntimeLeaseError):
    pass


@dataclass(frozen=True)
class LeaseTimingPolicy:
    renew_interval_seconds: int = 30
    ttl_seconds: int = 180
    lost_grace_seconds: int = 180
    config_version: int = 1

    def __post_init__(self) -> None:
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
    lease: RuntimeLease
    created: bool


@dataclass(frozen=True)
class LeaseResourceReservation:
    cpu_millicores: int
    memory_bytes: int
    disk_bytes: int

    def __post_init__(self) -> None:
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
    try:
        parsed = uuid.UUID(str(value))
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError(f"{field} must be a UUID") from exc
    return parsed


def _identifier(value: object, field: str, pattern: re.Pattern[str] = _IDENTIFIER) -> str:
    text = str(value or "")
    if not pattern.fullmatch(text):
        raise ValueError(f"{field} is invalid")
    return text


def _sha256(value: object) -> str:
    text = str(value or "")
    if not _SHA256_HEX.fullmatch(text):
        raise ValueError("spec_sha256 is invalid")
    return text


def _datetime(value: object, field: str) -> datetime:
    if not isinstance(value, datetime):
        raise ValueError(f"{field} must be a datetime")
    return value


class RuntimeLeaseService:
    def __init__(
        self,
        *,
        policy: LeaseTimingPolicy | None = None,
        clock: Callable[[], datetime] = timezone.now,
    ):
        self._policy = policy or LeaseTimingPolicy()
        self._clock = clock

    def renewal_expiry(self, renewed_at: datetime) -> datetime:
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
