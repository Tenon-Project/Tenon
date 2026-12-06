from __future__ import annotations

import re
import uuid
from collections.abc import Mapping
from dataclasses import asdict, dataclass
from urllib.parse import urlsplit


class RuntimeVolumeContractError(ValueError):
    pass


_OWNER = re.compile(r"^[a-z0-9][a-z0-9._-]{0,99}$")
_IDEMPOTENCY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{15,127}$")
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
_COMMON_FIELDS = frozenset({
    "schema_version",
    "request_id",
    "owner_plugin_id",
    "placement_id",
    "placement_version",
    "resource_id",
    "volume_ref",
    "source_template_id",
    "target_template_id",
    "idempotency_key",
})
_RECOVERY_FIELDS = _COMMON_FIELDS | {
    "source_image_digest",
    "source_extension_digest",
    "source_config_schema_version",
    "source_volume_schema_version",
    "target_config_schema_version",
    "target_volume_schema_version",
}
_MIGRATION_FIELDS = _COMMON_FIELDS | {
    "recovery_ref",
    "source_config_schema_version",
    "source_volume_schema_version",
    "target_config_schema_version",
    "target_volume_schema_version",
}
_RESTORE_FIELDS = _COMMON_FIELDS | {"recovery_ref", "reason"}
_DELETE_FIELDS = _COMMON_FIELDS | {"recovery_ref"}
_VOLUME_DELETE_FIELDS = frozenset({
    "schema_version", "request_id", "owner_plugin_id", "placement_id",
    "placement_version", "resource_id", "volume_ref",
    "idempotency_key",
})


def _uuid(value: object, field: str) -> str:
    if not isinstance(value, str):
        raise RuntimeVolumeContractError(f"{field} must be a UUID")
    try:
        normalized = str(uuid.UUID(value))
    except (AttributeError, TypeError, ValueError) as error:
        raise RuntimeVolumeContractError(
            f"{field} must be a UUID"
        ) from error
    if normalized != value:
        raise RuntimeVolumeContractError(f"{field} must be canonical")
    return value


def _positive(value: object, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 1_000_000:
        raise RuntimeVolumeContractError(f"{field} is invalid")
    return value


def _volume_ref(value: object, resource_id: str) -> str:
    expected = {
        f"resource-volume://{resource_id}",
        f"shared-volume://{resource_id}",
    }
    if value not in expected:
        raise RuntimeVolumeContractError(
            "volume_ref does not match resource"
        )
    return str(value)


def _recovery_ref(value: object, resource_id: str) -> str:
    if not isinstance(value, str) or len(value) > 500:
        raise RuntimeVolumeContractError("recovery_ref is invalid")
    parsed = urlsplit(value)
    if (
        parsed.scheme != "resource-recovery"
        or parsed.netloc != resource_id
        or not parsed.path.startswith("/")
        or parsed.path in {"", "/"}
        or parsed.query
        or parsed.fragment
        or any(part in {"", ".", ".."} for part in parsed.path.split("/")[1:])
    ):
        raise RuntimeVolumeContractError("recovery_ref is invalid")
    return value


@dataclass(frozen=True)
class RuntimeVolumeCommandBase:
    schema_version: int
    request_id: str
    owner_plugin_id: str
    placement_id: str
    placement_version: int
    resource_id: str
    volume_ref: str
    source_template_id: str
    target_template_id: str
    idempotency_key: str

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass(frozen=True)
class RuntimeRecoveryCreateCommand(RuntimeVolumeCommandBase):
    source_image_digest: str
    source_extension_digest: str
    source_config_schema_version: int
    source_volume_schema_version: int
    target_config_schema_version: int
    target_volume_schema_version: int


@dataclass(frozen=True)
class RuntimeVolumeMigrateCommand(RuntimeVolumeCommandBase):
    recovery_ref: str
    source_config_schema_version: int
    source_volume_schema_version: int
    target_config_schema_version: int
    target_volume_schema_version: int


@dataclass(frozen=True)
class RuntimeRecoveryRestoreCommand(RuntimeVolumeCommandBase):
    recovery_ref: str
    reason: str


@dataclass(frozen=True)
class RuntimeRecoveryDeleteCommand(RuntimeVolumeCommandBase):
    recovery_ref: str


@dataclass(frozen=True)
class RuntimeVolumeDeleteCommand:
    schema_version: int
    request_id: str
    owner_plugin_id: str
    placement_id: str
    placement_version: int
    resource_id: str
    volume_ref: str
    idempotency_key: str

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


RuntimeVolumeCommand = (
    RuntimeRecoveryCreateCommand
    | RuntimeVolumeMigrateCommand
    | RuntimeRecoveryRestoreCommand
    | RuntimeRecoveryDeleteCommand
    | RuntimeVolumeDeleteCommand
)


def parse_runtime_volume_command(
    value: object,
    *,
    operation: str,
) -> RuntimeVolumeCommand:
    if operation == "delete":
        if not isinstance(value, Mapping) or set(value) != _VOLUME_DELETE_FIELDS:
            raise RuntimeVolumeContractError("volume delete command fields are invalid")
        data = dict(value)
        if data["schema_version"] != 1:
            raise RuntimeVolumeContractError("volume delete schema version is invalid")
        resource_id = _uuid(data["resource_id"], "resource_id")
        owner_plugin_id = str(data["owner_plugin_id"] or "")
        idempotency_key = str(data["idempotency_key"] or "")
        if not _OWNER.fullmatch(owner_plugin_id) or not _IDEMPOTENCY.fullmatch(idempotency_key):
            raise RuntimeVolumeContractError("volume delete owner or idempotency key is invalid")
        return RuntimeVolumeDeleteCommand(
            schema_version=1,
            request_id=_uuid(data["request_id"], "request_id"),
            owner_plugin_id=owner_plugin_id,
            placement_id=_uuid(data["placement_id"], "placement_id"),
            placement_version=_positive(data["placement_version"], "placement_version"),
            resource_id=resource_id,
            volume_ref=_volume_ref(data["volume_ref"], resource_id),
            idempotency_key=idempotency_key,
        )
    fields = {
        "recovery.create": _RECOVERY_FIELDS,
        "migrate": _MIGRATION_FIELDS,
        "recovery.restore": _RESTORE_FIELDS,
        "recovery.delete": _DELETE_FIELDS,
    }.get(operation)
    if fields is None:
        raise RuntimeVolumeContractError(
            "volume operation is unsupported"
        )
    if not isinstance(value, Mapping) or set(value) != fields:
        raise RuntimeVolumeContractError(
            "volume command fields are invalid"
        )
    data = dict(value)
    if data["schema_version"] != 1:
        raise RuntimeVolumeContractError(
            "volume command schema version is invalid"
        )
    resource_id = _uuid(data["resource_id"], "resource_id")
    common = {
        "schema_version": 1,
        "request_id": _uuid(data["request_id"], "request_id"),
        "owner_plugin_id": str(data["owner_plugin_id"] or ""),
        "placement_id": _uuid(data["placement_id"], "placement_id"),
        "placement_version": _positive(
            data["placement_version"],
            "placement_version",
        ),
        "resource_id": resource_id,
        "volume_ref": _volume_ref(data["volume_ref"], resource_id),
        "source_template_id": _uuid(
            data["source_template_id"],
            "source_template_id",
        ),
        "target_template_id": _uuid(
            data["target_template_id"],
            "target_template_id",
        ),
        "idempotency_key": str(data["idempotency_key"] or ""),
    }
    if not _OWNER.fullmatch(common["owner_plugin_id"]):
        raise RuntimeVolumeContractError("owner_plugin_id is invalid")
    if common["source_template_id"] == common["target_template_id"]:
        raise RuntimeVolumeContractError(
            "source and target templates must differ"
        )
    if not _IDEMPOTENCY.fullmatch(common["idempotency_key"]):
        raise RuntimeVolumeContractError("idempotency_key is invalid")
    if operation == "recovery.create":
        for field in ("source_image_digest", "source_extension_digest"):
            if not _DIGEST.fullmatch(str(data[field] or "")):
                raise RuntimeVolumeContractError(f"{field} is invalid")
        return RuntimeRecoveryCreateCommand(
            **common,
            source_image_digest=str(data["source_image_digest"]),
            source_extension_digest=str(data["source_extension_digest"]),
            source_config_schema_version=_positive(
                data["source_config_schema_version"],
                "source_config_schema_version",
            ),
            source_volume_schema_version=_positive(
                data["source_volume_schema_version"],
                "source_volume_schema_version",
            ),
            target_config_schema_version=_positive(
                data["target_config_schema_version"],
                "target_config_schema_version",
            ),
            target_volume_schema_version=_positive(
                data["target_volume_schema_version"],
                "target_volume_schema_version",
            ),
        )
    recovery_ref = _recovery_ref(data["recovery_ref"], resource_id)
    if operation == "recovery.delete":
        return RuntimeRecoveryDeleteCommand(
            **common,
            recovery_ref=recovery_ref,
        )
    if operation == "migrate":
        source_config = _positive(
            data["source_config_schema_version"],
            "source_config_schema_version",
        )
        source_volume = _positive(
            data["source_volume_schema_version"],
            "source_volume_schema_version",
        )
        target_config = _positive(
            data["target_config_schema_version"],
            "target_config_schema_version",
        )
        target_volume = _positive(
            data["target_volume_schema_version"],
            "target_volume_schema_version",
        )
        if source_config == target_config and source_volume == target_volume:
            raise RuntimeVolumeContractError(
                "volume migration does not change schema"
            )
        return RuntimeVolumeMigrateCommand(
            **common,
            recovery_ref=recovery_ref,
            source_config_schema_version=source_config,
            source_volume_schema_version=source_volume,
            target_config_schema_version=target_config,
            target_volume_schema_version=target_volume,
        )
    reason = str(data["reason"] or "")
    if reason not in {
        "migration_failed",
        "admin_rollback",
        "security_rollback",
    }:
        raise RuntimeVolumeContractError("restore reason is invalid")
    return RuntimeRecoveryRestoreCommand(
        **common,
        recovery_ref=recovery_ref,
        reason=reason,
    )


__all__ = [
    "RuntimeRecoveryCreateCommand",
    "RuntimeRecoveryDeleteCommand",
    "RuntimeRecoveryRestoreCommand",
    "RuntimeVolumeCommand",
    "RuntimeVolumeDeleteCommand",
    "RuntimeVolumeContractError",
    "RuntimeVolumeMigrateCommand",
    "parse_runtime_volume_command",
]
