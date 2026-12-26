from __future__ import annotations

import datetime as dt
import re
import uuid
from collections.abc import Mapping

from django.db import transaction

from .contracts import parse_runtime_host_capability
from .models import (
    RuntimeHostStatus,
    RuntimeHost,
    RuntimeHostCertificate,
)


_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
_FINGERPRINT = re.compile(r"^[0-9a-f]{64}$")
_FIELDS = frozenset(
    {
        "schema_version",
        "host_id",
        "host_instance_id",
        "agent_version",
        "agent_digest",
        "certificate_fingerprint_sha256",
        "certificate_serial",
        "observed_at",
    }
)


class RuntimeHostCapabilityReportStale(ValueError):
    """An authenticated, previously unaccepted report exceeded its freshness window."""


class RuntimeHostHeartbeatService:
    def __init__(
        self,
        *,
        clock=lambda: dt.datetime.now(dt.UTC),
        liveness_seconds: int = 90,
    ) -> None:
        if (
            isinstance(liveness_seconds, bool)
            or not isinstance(liveness_seconds, int)
            or not 30 <= liveness_seconds <= 300
        ):
            raise ValueError("Runtime Host liveness window is invalid")
        self._clock = clock
        self._liveness_seconds = liveness_seconds

    @transaction.atomic
    def touch(self, value: Mapping[str, object]) -> dict[str, object]:
        payload = self._parse(value)
        now = self._now()
        if abs(payload["observed_at"] - int(now.timestamp())) > 30:
            raise ValueError("Runtime Host heartbeat timestamp is stale")
        host = RuntimeHost.objects.select_for_update().filter(
            pk=payload["host_id"]
        ).first()
        if host is None:
            raise ValueError("Runtime Host heartbeat identity is unknown")
        if host.status not in {RuntimeHostStatus.READY, RuntimeHostStatus.DRAINING}:
            raise ValueError("Runtime Host status rejects heartbeat")
        expected = (
            str(host.host_instance_id),
            host.agent_version,
            host.agent_digest,
            host.client_cert_sha256,
            host.certificate_serial,
        )
        supplied = (
            payload["host_instance_id"],
            payload["agent_version"],
            payload["agent_digest"],
            payload["certificate_fingerprint_sha256"],
            payload["certificate_serial"],
        )
        if supplied != expected:
            raise ValueError("Runtime Host heartbeat identity differs")
        certificate = RuntimeHostCertificate.objects.filter(
            host=host,
            host_instance_id=host.host_instance_id,
            fingerprint_sha256=payload["certificate_fingerprint_sha256"],
            certificate_serial=payload["certificate_serial"],
            state="active",
            expires_at__gt=now,
        ).first()
        if certificate is None:
            raise ValueError("Runtime Host heartbeat certificate is not active")
        host.last_seen_at = now
        host.probe_expires_at = now + dt.timedelta(seconds=self._liveness_seconds)
        fields = ["last_seen_at", "probe_expires_at", "updated_at"]
        if "capability" in payload:
            capability = parse_runtime_host_capability(payload["capability"])
            from .registry import _canonical_architecture
            if (capability.storage_backend is None or capability.host_id != str(host.id) or capability.host_instance_id != str(host.host_instance_id)
                    or capability.agent_digest != host.agent_digest or capability.agent_version != host.agent_version
                    or _canonical_architecture(capability.architecture) != _canonical_architecture(host.architecture)
                    or not set(host.storage_modes).issubset(capability.storage_modes)
                    or not capability.reverse_tunnel):
                raise ValueError("Runtime Host heartbeat capability identity differs")
            from .enrollment import RuntimeEnrollmentService
            if (RuntimeEnrollmentService._requires_hostile_multitenant(host)
                    and not capability.supports_hostile_multitenant):
                raise ValueError("Runtime Host heartbeat capability is insufficient for hostile pool")
            if capability.to_dict() != host.capabilities:
                # The TLS Gateway authenticated the exact one-use challenge and
                # forwarded it in its authenticated heartbeat. Cache only a fresh
                # report, never turn a repeated heartbeat into a fresh probe.
                report_age = int(now.timestamp()) - capability.reported_at
                if report_age > 90:
                    raise RuntimeHostCapabilityReportStale("Runtime Host heartbeat capability report is stale")
                if report_age < -30:
                    raise ValueError("Runtime Host heartbeat capability report is from the future")
                previous = (host.capabilities.get("reported_at") if isinstance(host.capabilities, dict)
                            and host.capabilities.get("challenge") != "panel_local_bootstrap_verified_v1" else None)
                if type(previous) is int and previous > capability.reported_at:
                    raise ValueError("Runtime Host heartbeat capability report is superseded")
                prior = host.capabilities if isinstance(host.capabilities, dict) else {}
                same_storage_epoch = (capability.storage_backend is not None
                    and prior.get("storage_backend") == capability.storage_backend
                    and prior.get("disk_quota_metric") == capability.disk_quota_metric
                    and prior.get("disk_hard_quota") == capability.disk_hard_quota
                    and prior.get("agent_digest") == capability.agent_digest
                    and host.capability_verified_at is not None)
                host.capabilities = capability.to_dict()
                if not same_storage_epoch:
                    host.capability_verified_at = dt.datetime.fromtimestamp(capability.reported_at, tz=dt.UTC)
                fields += ["capabilities", "capability_verified_at"]
        host.save(update_fields=fields)
        return {"accepted": True}

    @staticmethod
    def _parse(value: Mapping[str, object]) -> dict[str, object]:
        if not isinstance(value, Mapping) or set(value) not in (_FIELDS, _FIELDS | {"capability"}):
            raise ValueError("Runtime Host heartbeat fields are invalid")
        payload = dict(value)
        if payload["schema_version"] != 1:
            raise ValueError("Runtime Host heartbeat schema is invalid")
        for field in ("host_id", "host_instance_id"):
            if not isinstance(payload[field], str):
                raise ValueError(f"Runtime Host heartbeat {field} is invalid")
            try:
                canonical = str(uuid.UUID(payload[field]))
            except ValueError as error:
                raise ValueError(
                    f"Runtime Host heartbeat {field} is invalid"
                ) from error
            if canonical != payload[field]:
                raise ValueError(f"Runtime Host heartbeat {field} is invalid")
        if (
            not isinstance(payload["agent_version"], str)
            or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", payload["agent_version"])
            or not isinstance(payload["agent_digest"], str)
            or not _DIGEST.fullmatch(payload["agent_digest"])
            or not isinstance(payload["certificate_fingerprint_sha256"], str)
            or not _FINGERPRINT.fullmatch(
                payload["certificate_fingerprint_sha256"]
            )
            or not isinstance(payload["certificate_serial"], str)
            or not re.fullmatch(r"[1-9][0-9]{0,79}", payload["certificate_serial"])
            or isinstance(payload["observed_at"], bool)
            or not isinstance(payload["observed_at"], int)
            or payload["observed_at"] < 1
        ):
            raise ValueError("Runtime Host heartbeat identity is invalid")
        return payload

    def _now(self) -> dt.datetime:
        value = self._clock()
        if not isinstance(value, dt.datetime) or value.tzinfo is None:
            raise ValueError("Runtime Host heartbeat clock must be aware")
        return value.astimezone(dt.UTC)


__all__ = ["RuntimeHostHeartbeatService", "RuntimeHostCapabilityReportStale"]
