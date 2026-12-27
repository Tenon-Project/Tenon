"""资源卷（volume）生命周期控制：恢复点创建、卷迁移、恢复与删除。"""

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
    """资源卷控制操作失败时抛出的错误。"""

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
    """校验字段为规范形式的 UUID 字符串并原样返回。

    Args:
        value: 待校验的字段值。
        field: 字段名，用于错误信息。

    Returns:
        规范化后的 UUID 字符串。

    Raises:
        ValueError: 值不是字符串、无法解析为 UUID 或非规范形式。
    """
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
    """校验字段为 1 到 1_000_000 之间的正整数并返回。

    Args:
        value: 待校验的字段值。
        field: 字段名，用于错误信息。

    Returns:
        校验通过的正整数。

    Raises:
        ValueError: 值为布尔、非整数或超出允许范围。
    """
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 1_000_000:
        raise ValueError(f"{field} is invalid")
    return value


def _reference(value: object, field: str, schemes: set[str]) -> str:
    """校验字段为安全受控的引用 URL 并返回。

    要求：scheme 在允许集合内、有 netloc、不含凭据/查询/片段，
    路径段不得出现空段或 `.`/`..`。

    Args:
        value: 待校验的字段值。
        field: 字段名，用于错误信息。
        schemes: 允许的 URL scheme 集合。

    Returns:
        校验通过的引用字符串。

    Raises:
        ValueError: 值非字符串、为空、超长或不符合引用格式。
    """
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
    """资源卷控制服务：校验卷操作命令并转发至 Runtime 网关执行。"""

    def __init__(self, *, gateway_client) -> None:
        """保存用于执行卷操作的网关客户端。"""
        self._gateway = gateway_client

    @classmethod
    def default(cls) -> "RuntimeVolumeControlService":
        """按全局配置构造默认服务实例。

        Returns:
            使用默认网关地址与共享密钥构建的服务实例。
        """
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
        """为资源卷创建恢复点。

        Args:
            owner_plugin_id: 卷当前绑定的 owner 插件 ID。
            value: 原始卷操作命令载荷。

        Returns:
            网关返回的恢复点创建结果（不含 status 字段）。

        Raises:
            ValueError: 命令字段校验失败。
            RuntimeVolumeControlError: owner、放置、主机状态或网关响应校验失败。
        """
        command = self._parse(value, "recovery.create")
        return self._execute(owner_plugin_id, command, "recovery.create")

    def migrate_volume(
        self,
        *,
        owner_plugin_id: str,
        value: object,
    ) -> dict[str, object]:
        """对资源卷执行配置/卷 schema 版本迁移。

        Args:
            owner_plugin_id: 卷当前绑定的 owner 插件 ID。
            value: 原始卷操作命令载荷。

        Returns:
            网关返回的迁移结果（不含 status 字段）。

        Raises:
            ValueError: 命令字段校验失败。
            RuntimeVolumeControlError: owner、放置、主机状态或网关响应校验失败。
        """
        command = self._parse(value, "migrate")
        return self._execute(owner_plugin_id, command, "migrate")

    def restore_recovery_point(
        self,
        *,
        owner_plugin_id: str,
        value: object,
    ) -> dict[str, object]:
        """从恢复点恢复资源卷。

        Args:
            owner_plugin_id: 卷当前绑定的 owner 插件 ID。
            value: 原始卷操作命令载荷。

        Returns:
            网关返回的恢复结果（不含 status 字段）。

        Raises:
            ValueError: 命令字段校验失败。
            RuntimeVolumeControlError: owner、放置、主机状态或网关响应校验失败。
        """
        command = self._parse(value, "recovery.restore")
        return self._execute(owner_plugin_id, command, "recovery.restore")

    def delete_recovery_point(
        self,
        *,
        owner_plugin_id: str,
        value: object,
    ) -> dict[str, object]:
        """删除指定的资源卷恢复点。

        Args:
            owner_plugin_id: 卷当前绑定的 owner 插件 ID。
            value: 原始卷操作命令载荷。

        Returns:
            网关返回的删除结果（不含 status 字段）。

        Raises:
            ValueError: 命令字段校验失败。
            RuntimeVolumeControlError: owner、放置、主机状态或网关响应校验失败。
        """
        command = self._parse(value, "recovery.delete")
        return self._execute(owner_plugin_id, command, "recovery.delete")

    def delete_volume(self, *, owner_plugin_id: str, value: object) -> dict[str, object]:
        """删除资源卷。

        Args:
            owner_plugin_id: 卷当前绑定的 owner 插件 ID。
            value: 原始卷操作命令载荷。

        Returns:
            网关返回的删除结果（不含 status 字段）；若资源已无任何放置记录则直接返回删除成功。

        Raises:
            ValueError: 命令字段校验失败。
            RuntimeVolumeControlError: owner、放置、主机状态或网关响应校验失败。
        """
        command = self._parse(value, "delete")
        return self._execute(owner_plugin_id, command, "delete")

    @staticmethod
    def _parse(value: object, operation: str) -> dict[str, object]:
        """按操作类型严格校验并规范化卷操作命令载荷。

        Args:
            value: 原始命令载荷（Mapping）。
            operation: 操作类型（recovery.create/migrate/recovery.restore/recovery.delete/delete）。

        Returns:
            规范化后的命令字典。

        Raises:
            ValueError: 字段集合不匹配、schema 版本错误、UUID/引用/幂等键/摘要/
                schema 版本取值或恢复原因非法。
        """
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
        """校验 owner、放置与主机前置条件后向网关下发卷操作命令并核验响应。

        Args:
            owner_plugin_id: 调用方声明的 owner 插件 ID。
            command: 已解析规范化的命令字典。
            operation: 操作类型。

        Returns:
            网关响应中除 status 外的约定字段子集。

        Raises:
            RuntimeVolumeControlError: owner 非法、当前放置缺失或 owner/卷引用不匹配、
                主机不可用、存在活跃租约、响应字段/状态/引用不一致或删除未确认。
        """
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
