"""Runtime 资源缺席（ensure-absent）对账命令的类型化契约与严格解析。"""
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
    """校验字段为规范形态的 UUID 字符串并返回。

    Args:
        value: 待校验的值。
        field: 字段名（用于错误消息）。

    Returns:
        规范化的 UUID 字符串。

    Raises:
        ValueError: 非字符串、非法 UUID 或非规范形态。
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


def _positive_integer(value: object, field: str) -> int:
    """校验字段为 1-10 亿的正整数并返回。

    Args:
        value: 待校验的值。
        field: 字段名（用于错误消息）。

    Returns:
        校验通过的整数值。

    Raises:
        ValueError: 非整数（含 bool）或越界。
    """
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or not 1 <= value <= 1_000_000_000
    ):
        raise ValueError(f"{field} must be a bounded positive integer")
    return value


@dataclass(frozen=True)
class RuntimeEnsureAbsentCommand:
    """确保资源缺席的对账命令（携带租约与 fencing 上界）。"""

    schema_version: int
    request_id: str
    resource_id: str
    lease_id: str
    maximum_fencing_epoch: int
    placement_version: int
    reason: str

    def to_dict(self) -> dict[str, object]:
        """将命令对象转换为字典。"""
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
    """严格解析缺席对账命令载荷为类型化命令对象。

    字段集合必须与契约完全匹配，schema 版本须为 1，reason 须在
    允许集合内，UUID 与正整数逐项校验。

    Args:
        value: 原始命令载荷（应为 Mapping）。

    Returns:
        :class:`RuntimeEnsureAbsentCommand` 实例。

    Raises:
        ValueError: 字段非法、schema 版本不支持或 reason 非法。
    """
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
