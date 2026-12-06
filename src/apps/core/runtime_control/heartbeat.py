from __future__ import annotations

import datetime as dt
import re
import uuid
from collections.abc import Mapping

from django.db import transaction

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
        host.save(update_fields=["last_seen_at", "probe_expires_at", "updated_at"])
        return {"accepted": True}

    @staticmethod
    def _parse(value: Mapping[str, object]) -> dict[str, object]:
        if not isinstance(value, Mapping) or set(value) != _FIELDS:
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


__all__ = ["RuntimeHostHeartbeatService"]
