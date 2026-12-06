from __future__ import annotations

import uuid
from collections.abc import Mapping
from dataclasses import dataclass


_FIELDS = frozenset(
    {
        "schema_version",
        "request_id",
        "resource_id",
        "lease_id",
        "maximum_fencing_epoch",
        "placement_version",
        "reason",
    }
)
_REASONS = frozenset({"lease_expired", "panel_reconcile", "host_drain"})


def _uuid(value: object, field: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{field} must be a UUID")
    try:
        normalized = str(uuid.UUID(value))
    except (AttributeError, TypeError, ValueError) as error:
        raise ValueError(f"{field} must be a UUID") from error
    if normalized != value:
        raise ValueError(f"{field} must be canonical")
    return value


def _positive_integer(value: object, field: str) -> int:
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or not 1 <= value <= 1_000_000_000
    ):
        raise ValueError(f"{field} must be a bounded positive integer")
    return value


@dataclass(frozen=True)
class RuntimeEnsureAbsentCommand:
    schema_version: int
    request_id: str
    resource_id: str
    lease_id: str
    maximum_fencing_epoch: int
    placement_version: int
    reason: str

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_version": self.schema_version,
            "request_id": self.request_id,
            "resource_id": self.resource_id,
            "lease_id": self.lease_id,
            "maximum_fencing_epoch": self.maximum_fencing_epoch,
            "placement_version": self.placement_version,
            "reason": self.reason,
        }


def parse_runtime_ensure_absent_command(
    value: object,
) -> RuntimeEnsureAbsentCommand:
    if not isinstance(value, Mapping) or set(value) != _FIELDS:
        raise ValueError("Runtime absence command fields are invalid")
    payload = dict(value)
    if payload["schema_version"] != 1:
        raise ValueError("Runtime absence schema version is unsupported")
    reason = payload["reason"]
    if not isinstance(reason, str) or reason not in _REASONS:
        raise ValueError("Runtime absence reason is invalid")
    return RuntimeEnsureAbsentCommand(
        schema_version=1,
        request_id=_uuid(payload["request_id"], "request_id"),
        resource_id=_uuid(payload["resource_id"], "resource_id"),
        lease_id=_uuid(payload["lease_id"], "lease_id"),
        maximum_fencing_epoch=_positive_integer(
            payload["maximum_fencing_epoch"],
            "maximum_fencing_epoch",
        ),
        placement_version=_positive_integer(
            payload["placement_version"],
            "placement_version",
        ),
        reason=reason,
    )


__all__ = [
    "RuntimeEnsureAbsentCommand",
    "parse_runtime_ensure_absent_command",
]
