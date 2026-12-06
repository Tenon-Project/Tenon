"""Node → Panel V2 文件分发回执的严格类型化契约。"""
from __future__ import annotations

import math
import posixpath
from dataclasses import dataclass
from typing import Any
from uuid import UUID


MAX_DEPLOY_FILES = 5000
PROGRESS_FIELDS = frozenset(
    ("task_uuid", "event", "file", "downloaded", "timestamp")
)
COMPLETE_FIELDS = frozenset(
    ("task_uuid", "status", "error", "downloaded", "skipped", "timestamp")
)


class NodeCallbackPayloadError(ValueError):
    """Node 回执不符合冻结协议契约。"""


@dataclass(frozen=True)
class DeployBundleProgressPayload:
    task_uuid: str
    event: str
    file: str
    downloaded: int
    timestamp: float


@dataclass(frozen=True)
class DeployBundleCompletePayload:
    task_uuid: str
    status: str
    error: str
    downloaded: int
    skipped: int
    timestamp: float


def _require_exact_dict(data: Any, expected_fields: frozenset[str]) -> dict:
    if type(data) is not dict:
        raise NodeCallbackPayloadError("回执必须是 JSON 对象")
    actual_fields = frozenset(data)
    if actual_fields != expected_fields:
        raise NodeCallbackPayloadError("回执字段集合不符合协议")
    return data


def _parse_task_uuid(value: Any) -> str:
    if not isinstance(value, str):
        raise NodeCallbackPayloadError("task_uuid 类型非法")
    try:
        normalized = str(UUID(value))
    except (TypeError, ValueError) as error:
        raise NodeCallbackPayloadError("task_uuid 格式非法") from error
    if value != normalized:
        raise NodeCallbackPayloadError("task_uuid 必须使用规范格式")
    return normalized


def _parse_count(value: Any, field_name: str) -> int:
    if type(value) is not int or not 0 <= value <= MAX_DEPLOY_FILES:
        raise NodeCallbackPayloadError(f"{field_name} 类型或范围非法")
    return value


def _parse_timestamp(value: Any) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise NodeCallbackPayloadError("timestamp 类型非法")
    normalized = float(value)
    if not math.isfinite(normalized) or normalized <= 0:
        raise NodeCallbackPayloadError("timestamp 范围非法")
    return normalized


def _parse_relative_path(value: Any) -> str:
    if not isinstance(value, str):
        raise NodeCallbackPayloadError("file 类型非法")
    normalized = posixpath.normpath(value)
    if (
        not value
        or len(value) > 1024
        or value.startswith("/")
        or "\\" in value
        or "\x00" in value
        or any(part in (".", "..") for part in value.split("/"))
        or normalized in (".", "..")
        or normalized.startswith("../")
    ):
        raise NodeCallbackPayloadError("file 路径非法")
    return normalized


def parse_deploy_bundle_progress(data: Any) -> DeployBundleProgressPayload:
    raw = _require_exact_dict(data, PROGRESS_FIELDS)
    if raw["event"] != "file_done":
        raise NodeCallbackPayloadError("event 枚举非法")
    return DeployBundleProgressPayload(
        task_uuid=_parse_task_uuid(raw["task_uuid"]),
        event="file_done",
        file=_parse_relative_path(raw["file"]),
        downloaded=_parse_count(raw["downloaded"], "downloaded"),
        timestamp=_parse_timestamp(raw["timestamp"]),
    )


def parse_deploy_bundle_complete(data: Any) -> DeployBundleCompletePayload:
    raw = _require_exact_dict(data, COMPLETE_FIELDS)
    status = raw["status"]
    if status not in ("success", "failure"):
        raise NodeCallbackPayloadError("status 枚举非法")
    error_message = raw["error"]
    if (
        not isinstance(error_message, str)
        or len(error_message) > 1024
        or "\x00" in error_message
    ):
        raise NodeCallbackPayloadError("error 类型或长度非法")
    return DeployBundleCompletePayload(
        task_uuid=_parse_task_uuid(raw["task_uuid"]),
        status=status,
        error=error_message,
        downloaded=_parse_count(raw["downloaded"], "downloaded"),
        skipped=_parse_count(raw["skipped"], "skipped"),
        timestamp=_parse_timestamp(raw["timestamp"]),
    )


__all__ = [
    "DeployBundleCompletePayload",
    "DeployBundleProgressPayload",
    "NodeCallbackPayloadError",
    "parse_deploy_bundle_complete",
    "parse_deploy_bundle_progress",
]
