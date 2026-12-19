from __future__ import annotations

import re
import uuid
from collections.abc import Mapping
from urllib.parse import urlsplit

from .models import (
    ACTIVE_LEASE_STATES,
    RuntimeHostStatus,
    RuntimePlacement,
    RuntimeLease,
)


class RuntimeVolumeControlError(RuntimeError):
    pass


_OWNER = re.compile(r"^[a-z0-9][a-z0-9._-]{0,99}$")
_IDEMPOTENCY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{15,127}$")
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
_RECOVERY_FIELDS = frozenset({
    "schema_version",
    "resource_id",
    "volume_ref",
    "source_template_id",
    "target_template_id",
    "source_image_digest",
    "source_extension_digest",
    "source_config_schema_version",
    "source_volume_schema_version",
    "target_config_schema_version",
    "target_volume_schema_version",
    "idempotency_key",
})
_MIGRATION_FIELDS = frozenset({
    "schema_version",
    "resource_id",
    "volume_ref",
    "recovery_ref",
    "source_template_id",
    "target_template_id",
    "source_config_schema_version",
    "source_volume_schema_version",
    "target_config_schema_version",
    "target_volume_schema_version",
    "idempotency_key",
})
_RESTORE_FIELDS = frozenset({
    "schema_version",
    "resource_id",
    "volume_ref",
    "recovery_ref",
    "source_template_id",
    "target_template_id",
    "idempotency_key",
    "reason",
})
_DELETE_FIELDS = frozenset({
    "schema_version",
    "resource_id",
    "volume_ref",
    "recovery_ref",
    "source_template_id",
    "target_template_id",
    "idempotency_key",
})
_VOLUME_DELETE_FIELDS = frozenset({
    "schema_version", "resource_id", "volume_ref", "idempotency_key",
})
_RESPONSE_FIELDS = {
    "recovery.create": frozenset({
        "status",
        "resource_id",
        "recovery_ref",
        "volume_ref",
        "git_head",
        "dirty_hash",
        "extensions",
    }),
    "migrate": frozenset({
        "status",
        "resource_id",
        "recovery_ref",
        "volume_ref",
        "target_config_schema_version",
        "target_volume_schema_version",
        "healthcheck_passed",
    }),
    "recovery.restore": frozenset({
        "status",
        "resource_id",
        "recovery_ref",
        "volume_ref",
        "restored",
    }),
    "recovery.delete": frozenset({
        "status",
        "resource_id",
        "recovery_ref",
        "volume_ref",
        "deleted",
    }),
    "delete": frozenset({"status", "resource_id", "volume_ref", "deleted"}),
}
_EXPECTED_STATUS = {
    "recovery.create": "recovery_ready",
    "migrate": "migration_ready",
    "recovery.restore": "restored",
    "recovery.delete": "recovery_deleted",
    "delete": "volume_deleted",
}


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


def _positive(value: object, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 1_000_000:
        raise ValueError(f"{field} is invalid")
    return value


def _reference(value: object, field: str, schemes: set[str]) -> str:
    if not isinstance(value, str) or not value or len(value) > 500:
        raise ValueError(f"{field} is invalid")
    parsed = urlsplit(value)
    if (
        parsed.scheme not in schemes
        or not parsed.netloc
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or any(part in {"", ".", ".."} for part in parsed.path.split("/") if part)
    ):
        raise ValueError(f"{field} is invalid")
    return value


class RuntimeVolumeControlService:
    def __init__(self, *, gateway_client) -> None:
        self._gateway = gateway_client

    @classmethod
    def default(cls) -> "RuntimeVolumeControlService":
        from .gateway_client import GatewayManagementClient, load_control_secret
        from .config import (
            RUNTIME_CONTROL_SECRET_FILE,
            RUNTIME_GATEWAY_CONTROL_TIMEOUT,
            RUNTIME_GATEWAY_CONTROL_URL,
        )

        return cls(
            gateway_client=GatewayManagementClient(
                base_url=RUNTIME_GATEWAY_CONTROL_URL,
                secret=load_control_secret(RUNTIME_CONTROL_SECRET_FILE),
                timeout_seconds=RUNTIME_GATEWAY_CONTROL_TIMEOUT,
            )
        )

    def create_recovery_point(
        self,
        *,
        owner_plugin_id: str,
        value: object,
    ) -> dict[str, object]:
        command = self._parse(value, "recovery.create")
        return self._execute(owner_plugin_id, command, "recovery.create")

    def migrate_volume(
        self,
        *,
        owner_plugin_id: str,
        value: object,
    ) -> dict[str, object]:
        command = self._parse(value, "migrate")
        return self._execute(owner_plugin_id, command, "migrate")

    def restore_recovery_point(
        self,
        *,
        owner_plugin_id: str,
        value: object,
    ) -> dict[str, object]:
        command = self._parse(value, "recovery.restore")
        return self._execute(owner_plugin_id, command, "recovery.restore")

    def delete_recovery_point(
        self,
        *,
        owner_plugin_id: str,
        value: object,
    ) -> dict[str, object]:
        command = self._parse(value, "recovery.delete")
        return self._execute(owner_plugin_id, command, "recovery.delete")

    def delete_volume(self, *, owner_plugin_id: str, value: object) -> dict[str, object]:
        command = self._parse(value, "delete")
        return self._execute(owner_plugin_id, command, "delete")

    @staticmethod
    def _parse(value: object, operation: str) -> dict[str, object]:
        fields = {
            "recovery.create": _RECOVERY_FIELDS,
            "migrate": _MIGRATION_FIELDS,
            "recovery.restore": _RESTORE_FIELDS,
            "recovery.delete": _DELETE_FIELDS,
            "delete": _VOLUME_DELETE_FIELDS,
        }[operation]
        if not isinstance(value, Mapping) or set(value) != fields:
            raise ValueError("resource volume operation fields are invalid")
        command = dict(value)
        if command["schema_version"] != 1:
            raise ValueError("resource volume operation schema is invalid")
        command["resource_id"] = _uuid(command["resource_id"], "resource_id")
        if operation == "delete":
            command["volume_ref"] = _reference(command["volume_ref"], "volume_ref", {"resource-volume", "shared-volume"})
            if not isinstance(command["idempotency_key"], str) or not _IDEMPOTENCY.fullmatch(command["idempotency_key"]):
                raise ValueError("resource volume idempotency key is invalid")
            return command
        command["source_template_id"] = _uuid(
            command["source_template_id"],
            "source_template_id",
        )
        command["target_template_id"] = _uuid(
            command["target_template_id"],
            "target_template_id",
        )
        if command["source_template_id"] == command["target_template_id"]:
            raise ValueError("resource volume template versions must differ")
        command["volume_ref"] = _reference(
            command["volume_ref"],
            "volume_ref",
            {"resource-volume", "shared-volume"},
        )
        idempotency_key = command["idempotency_key"]
        if not isinstance(idempotency_key, str) or not _IDEMPOTENCY.fullmatch(
            idempotency_key
        ):
            raise ValueError("resource volume idempotency key is invalid")
        for field in (
            "source_config_schema_version",
            "source_volume_schema_version",
            "target_config_schema_version",
            "target_volume_schema_version",
        ):
            if field in command:
                command[field] = _positive(command[field], field)
        if operation == "recovery.create":
            for field in ("source_image_digest", "source_extension_digest"):
                if not _DIGEST.fullmatch(str(command[field] or "")):
                    raise ValueError(f"{field} is invalid")
        else:
            command["recovery_ref"] = _reference(
                command["recovery_ref"],
                "recovery_ref",
                {"resource-recovery"},
            )
        if operation == "recovery.restore" and command["reason"] not in {
            "migration_failed",
            "admin_rollback",
            "security_rollback",
        }:
            raise ValueError("resource recovery reason is invalid")
        return command

    def _execute(
        self,
        owner_plugin_id: str,
        command: dict[str, object],
        operation: str,
    ) -> dict[str, object]:
        owner = str(owner_plugin_id or "")
        if not _OWNER.fullmatch(owner):
            raise RuntimeVolumeControlError(
                "resource Runtime owner is invalid"
            )
        placement = RuntimePlacement.objects.select_related("host").filter(
            resource_id=command["resource_id"],
            is_current=True,
        ).first()
        if placement is None:
            if operation == "delete" and not RuntimePlacement.objects.filter(
                resource_id=command["resource_id"],
            ).exists():
                return {
                    "resource_id": command["resource_id"],
                    "volume_ref": command["volume_ref"],
                    "deleted": True,
                }
            raise RuntimeVolumeControlError(
                "resource current Placement is unavailable"
            )
        if placement.owner_plugin_id != owner:
            raise RuntimeVolumeControlError(
                "resource Runtime owner differs"
            )
        if placement.storage_location_ref != command["volume_ref"]:
            raise RuntimeVolumeControlError(
                "resource volume Placement differs"
            )
        if placement.host.status != RuntimeHostStatus.READY or placement.host.draining:
            raise RuntimeVolumeControlError(
                "resource Runtime Host is unavailable"
            )
        if RuntimeLease.objects.filter(
            resource_id=command["resource_id"],
            state__in=ACTIVE_LEASE_STATES,
        ).exists():
            raise RuntimeVolumeControlError(
                "resource Runtime must be absent before volume migration"
            )
        request_id = str(
            uuid.uuid5(
                uuid.NAMESPACE_URL,
                f"resource-volume:{operation}:{command['idempotency_key']}",
            )
        )
        bound_command = {
            **command,
            "request_id": request_id,
            "owner_plugin_id": owner,
            "placement_id": str(placement.id),
            "placement_version": int(placement.version),
        }
        payload = {
            "host_id": str(placement.host_id),
            "host_instance_id": str(placement.host_instance_id),
            "placement_version": int(placement.version),
            "command": bound_command,
        }
        if operation == "recovery.create":
            method = self._gateway.create_recovery_point
        elif operation == "migrate":
            method = self._gateway.migrate_volume
        elif operation == "recovery.restore":
            method = self._gateway.restore_recovery_point
        elif operation == "recovery.delete":
            method = self._gateway.delete_recovery_point
        else:
            method = self._gateway.delete_volume
        result = method(payload)
        expected_fields = _RESPONSE_FIELDS[operation]
        if (
            not isinstance(result, Mapping)
            or set(result) != expected_fields
            or result.get("status") != _EXPECTED_STATUS[operation]
            or result.get("resource_id") != command["resource_id"]
            or result.get("volume_ref") != command["volume_ref"]
        ):
            raise RuntimeVolumeControlError(
                "resource Runtime volume response differs"
            )
        if operation not in {"recovery.create", "delete"} and result.get("recovery_ref") != command.get(
            "recovery_ref"
        ):
            raise RuntimeVolumeControlError(
                "resource Runtime recovery response differs"
            )
        if operation == "recovery.delete" and result.get("deleted") is not True:
            raise RuntimeVolumeControlError(
                "resource Runtime recovery deletion failed"
            )
        if operation == "delete" and result.get("deleted") is not True:
            raise RuntimeVolumeControlError("resource Runtime volume deletion failed")
        return {key: result[key] for key in expected_fields if key != "status"}


__all__ = [
    "RuntimeVolumeControlError",
    "RuntimeVolumeControlService",
]
