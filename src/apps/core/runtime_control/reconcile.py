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
    examined: int
    released: int
    pending_confirmation: int
    released_resource_ids: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "examined": self.examined,
            "released": self.released,
            "pending_confirmation": self.pending_confirmation,
            "released_resource_ids": self.released_resource_ids,
        }


class RuntimeReconcileService:
    def __init__(
        self,
        *,
        gateway_client=None,
        gateway_factory: Callable[[], object] | None = None,
        lease_service: RuntimeLeaseService | None = None,
        clock: Callable[[], datetime] = timezone.now,
    ) -> None:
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
        from .gateway_client import GatewayManagementClient, load_control_secret
        from .config import (
            RUNTIME_CONTROL_SECRET_FILE,
            RUNTIME_GATEWAY_CONTROL_TIMEOUT,
            RUNTIME_GATEWAY_CONTROL_URL,
        )

        def build_gateway() -> GatewayManagementClient:
            return GatewayManagementClient(
                base_url=RUNTIME_GATEWAY_CONTROL_URL,
                secret=load_control_secret(RUNTIME_CONTROL_SECRET_FILE),
                timeout_seconds=RUNTIME_GATEWAY_CONTROL_TIMEOUT,
            )

        return cls(gateway_factory=build_gateway)

    def run(self, *, limit: int = 100) -> RuntimeReconcileReport:
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1000:
            raise ValueError("limit must be between 1 and 1000")
        now = self._clock()
        candidates = tuple(
            RuntimeLease.objects.select_related("host", "placement")
            .filter(
                Q(state=RuntimeLeaseState.EXPIRED)
                | Q(state__in=ACTIVE_LEASE_STATES, expires_at__lte=now)
            )
            # A confirmation through fencing epoch N also proves all earlier
            # epochs for the same resource absent.  Process the newest epoch
            # first; an Agent must reject a later request that asks it to
            # remove only an older epoch after local state already reached N.
            .order_by("resource_id", "-fencing_epoch", "id")[:limit]
        )
        # Empty queues do not need gateway credentials. Configuration failures must
        # still surface when there is an actual expired runtime to reconcile.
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
        """Release every expired allocation covered by one absence proof."""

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
