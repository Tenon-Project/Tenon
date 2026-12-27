"""Runtime 卷操作命令的类型化契约：恢复卷创建/迁移/还原/删除与卷删除的严格解析。"""
from __future__ import annotations

import re
import uuid
from collections.abc import Mapping
from dataclasses import asdict, dataclass
from urllib.parse import urlsplit


class RuntimeVolumeContractError(ValueError):
    """卷命令契约校验失败异常。"""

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
    """校验字段为规范形态的 UUID 字符串并返回。

    Args:
        value: 待校验的值。
        field: 字段名（用于错误消息）。

    Returns:
        规范化的 UUID 字符串。

    Raises:
        RuntimeVolumeContractError: 非字符串、非法 UUID 或非规范形态。
    """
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
    """校验字段为 1-1000000 的正整数并返回。

    Args:
        value: 待校验的值。
        field: 字段名（用于错误消息）。

    Returns:
        校验通过的整数值。

    Raises:
        RuntimeVolumeContractError: 非整数（含 bool）或越界。
    """
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 1_000_000:
        raise RuntimeVolumeContractError(f"{field} is invalid")
    return value


def _volume_ref(value: object, resource_id: str) -> str:
    """校验 volume_ref 与资源 ID 匹配（resource-volume:// 或 shared-volume:// 形态）。

    Args:
        value: 待校验的引用值。
        resource_id: 资源 UUID。

    Returns:
        校验通过的引用字符串。

    Raises:
        RuntimeVolumeContractError: 引用与资源不匹配。
    """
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
    """校验 recovery_ref 为绑定到资源的合法恢复引用 URI。

    Args:
        value: 待校验的引用值。
        resource_id: 资源 UUID。

    Returns:
        校验通过的引用字符串。

    Raises:
        RuntimeVolumeContractError: 非法长度、错误 scheme、主机不匹配、
            含查询/片段或路径含空段/``.``/``..``。
    """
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
    """卷命令的公共字段集合（schema 版本、请求关联、放置与幂等标识等）。"""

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
        """将命令对象转换为字典。"""
        return asdict(self)


@dataclass(frozen=True)
class RuntimeRecoveryCreateCommand(RuntimeVolumeCommandBase):
    """恢复卷创建命令：按源镜像/扩展摘要与 schema 版本创建恢复卷。"""

    source_image_digest: str
    source_extension_digest: str
    source_config_schema_version: int
    source_volume_schema_version: int
    target_config_schema_version: int
    target_volume_schema_version: int


@dataclass(frozen=True)
class RuntimeVolumeMigrateCommand(RuntimeVolumeCommandBase):
    """卷迁移命令：在 schema 版本变化时于恢复引用间迁移卷数据。"""

    recovery_ref: str
    source_config_schema_version: int
    source_volume_schema_version: int
    target_config_schema_version: int
    target_volume_schema_version: int


@dataclass(frozen=True)
class RuntimeRecoveryRestoreCommand(RuntimeVolumeCommandBase):
    """恢复卷还原命令：按指定原因从恢复点还原卷。"""

    recovery_ref: str
    reason: str


@dataclass(frozen=True)
class RuntimeRecoveryDeleteCommand(RuntimeVolumeCommandBase):
    """恢复卷删除命令：删除指定恢复引用。"""

    recovery_ref: str


@dataclass(frozen=True)
class RuntimeVolumeDeleteCommand:
    """卷删除命令（不携带模板与恢复引用）。"""

    schema_version: int
    request_id: str
    owner_plugin_id: str
    placement_id: str
    placement_version: int
    resource_id: str
    volume_ref: str
    idempotency_key: str

    def to_dict(self) -> dict[str, object]:
        """将命令对象转换为字典。"""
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
    """按操作类型严格解析卷命令载荷为类型化命令对象。

    字段集合必须与对应操作完全匹配（未知字段即拒绝），并逐项校验
    schema 版本、UUID、引用匹配、幂等键与摘要格式。

    Args:
        value: 原始命令载荷（应为 Mapping）。
        operation: 操作类型（delete / recovery.create / migrate /
            recovery.restore / recovery.delete）。

    Returns:
        与操作对应的命令 dataclass 实例。

    Raises:
        RuntimeVolumeContractError: 操作不受支持、字段非法或任一校验失败。
    """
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
