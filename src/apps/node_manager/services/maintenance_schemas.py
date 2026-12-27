"""节点维护回传与任务进程事件结构化严格校验。"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone as datetime_timezone
import re
from uuid import UUID

from src.apps.node_manager.services.telemetry_schemas import (
    MAX_UNIX_TIMESTAMP_SECONDS,
    _SYSTEM_PROFILE_FIELDS,
    _is_number,
    _required_field_errors,
    _unknown_field_errors,
)

_MAINTENANCE_PROGRESS_FIELDS = frozenset({
    "request_id", "phase", "current_package", "completed", "total",
    "output", "stream", "output_truncated", "profile", "preflight",
})
_MAINTENANCE_RESULT_FIELDS = frozenset({
    "request_id", "status", "error_code", "error_message",
    "exit_code", "preflight", "reboot_required", "result",
})
_MAINTENANCE_PREFLIGHT_FIELDS = frozenset({
    "ok", "blockers", "disk_free_bytes", "requires_privilege",
})
_SYSTEM_PROFILE_BOOL_FIELDS = frozenset({
    "elevated", "supports_sudo", "reboot_required",
    "windows_update_api_supported", "windows_update_wsus_managed",
})
_SYSTEM_PROFILE_ARRAY_FIELDS = frozenset({"id_like", "capabilities"})


def _canonical_uuid(value: object, label: str) -> tuple[str | None, list[str]]:
    """校验并归一化 UUID 字符串，要求输入即为规范形式。"""
    if not isinstance(value, str):
        return None, [f"{label} 必须是 UUID 字符串"]
    try:
        normalized = str(UUID(value))
    except ValueError:
        return None, [f"{label} 必须是 UUID"]
    if normalized != value:
        return None, [f"{label} 必须是规范 UUID"]
    return normalized, []


def _unix_timestamp_seconds(value: object, label: str) -> tuple[float | None, list[str]]:
    """校验数值是否落在可表示的 Unix 时间戳范围内。"""
    if not _is_number(value):
        return None, [f"{label} 必须是有限数字"]
    timestamp = float(value)
    if not 0 <= timestamp <= MAX_UNIX_TIMESTAMP_SECONDS:
        return None, [f"{label} 超出 Unix 时间戳范围"]
    try:
        datetime.fromtimestamp(timestamp, tz=datetime_timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None, [f"{label} 超出 Unix 时间戳范围"]
    return timestamp, []


def _validate_maintenance_profile(value: object, field: str) -> list[str]:
    """校验维护回传中的系统画像对象，返回错误列表。"""
    if value is None:
        return []
    if not isinstance(value, dict):
        return [f"{field} 必须是对象"]
    errors = _unknown_field_errors(field, value, _SYSTEM_PROFILE_FIELDS)
    for name in _SYSTEM_PROFILE_FIELDS - _SYSTEM_PROFILE_ARRAY_FIELDS - _SYSTEM_PROFILE_BOOL_FIELDS:
        item = value.get(name, "")
        if not isinstance(item, str) or len(item) > 256:
            errors.append(f"{field}.{name} 必须是长度不超过 256 的字符串")
    for name in _SYSTEM_PROFILE_ARRAY_FIELDS:
        item = value.get(name, [])
        if not isinstance(item, list) or len(item) > 64 or any(not isinstance(entry, str) or len(entry) > 128 for entry in item):
            errors.append(f"{field}.{name} 必须是受限字符串数组")
    for name in _SYSTEM_PROFILE_BOOL_FIELDS:
        if not isinstance(value.get(name, False), bool):
            errors.append(f"{field}.{name} 必须是布尔值")
    return errors


def _validate_maintenance_preflight(value: object, field: str) -> list[str]:
    """校验维护预检对象（ok、blockers、磁盘空间等），返回错误列表。"""
    if value is None:
        return []
    if not isinstance(value, dict):
        return [f"{field} 必须是对象"]
    errors = _unknown_field_errors(field, value, _MAINTENANCE_PREFLIGHT_FIELDS)
    if not isinstance(value.get("ok"), bool):
        errors.append(f"{field}.ok 必须是布尔值")
    blockers = value.get("blockers", [])
    if not isinstance(blockers, list) or len(blockers) > 32:
        errors.append(f"{field}.blockers 必须是受限数组")
    elif any(
        not isinstance(item, dict)
        or set(item) != {"code", "message"}
        or not isinstance(item.get("code"), str)
        or not isinstance(item.get("message"), str)
        or len(item["code"]) > 64
        or len(item["message"]) > 512
        for item in blockers
    ):
        errors.append(f"{field}.blockers 包含非法项")
    disk = value.get("disk_free_bytes")
    if disk is not None and (not isinstance(disk, int) or isinstance(disk, bool) or disk < 0):
        errors.append(f"{field}.disk_free_bytes 必须是非负整数")
    if "requires_privilege" in value and not isinstance(value["requires_privilege"], bool):
        errors.append(f"{field}.requires_privilege 必须是布尔值")
    return errors


def _validate_maintenance_result(value: object, field: str) -> list[str]:
    """校验维护结果对象（状态、更新、软件包等），返回错误列表。"""
    if value is None:
        return []
    if not isinstance(value, dict):
        return [f"{field} 必须是对象"]
    allowed = frozenset({"status", "result_code", "reboot_required", "updates", "packages"})
    errors = _unknown_field_errors(field, value, allowed)
    if "status" in value and (not isinstance(value["status"], str) or len(value["status"]) > 64):
        errors.append(f"{field}.status 必须是受限字符串")
    if "result_code" in value and (not isinstance(value["result_code"], int) or isinstance(value["result_code"], bool)):
        errors.append(f"{field}.result_code 必须是整数")
    if "reboot_required" in value and not isinstance(value["reboot_required"], bool):
        errors.append(f"{field}.reboot_required 必须是布尔值")
    updates = value.get("updates", [])
    if not isinstance(updates, list) or len(updates) > 256:
        errors.append(f"{field}.updates 必须是受限数组")
    else:
        for item in updates:
            if not isinstance(item, dict) or set(item) != {"id", "title", "kb", "categories", "size_bytes", "reboot_required"}:
                errors.append(f"{field}.updates 包含非法项")
                break
            if (
                not isinstance(item["id"], str)
                or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 ._+-]{0,127}", item["id"])
                or not isinstance(item["title"], str)
                or len(item["title"]) > 512
                or not isinstance(item["size_bytes"], int)
                or isinstance(item["size_bytes"], bool)
                or item["size_bytes"] < 0
                or not isinstance(item["reboot_required"], bool)
            ):
                errors.append(f"{field}.updates 包含非法字段")
                break
            if (
                not isinstance(item["kb"], list)
                or len(item["kb"]) > 16
                or not isinstance(item["categories"], list)
                or len(item["categories"]) > 32
                or any(not isinstance(entry, str) or len(entry) > 128 for entry in [*item["kb"], *item["categories"]])
            ):
                errors.append(f"{field}.updates 包含非法列表")
                break
    packages = value.get("packages", [])
    if not isinstance(packages, list) or len(packages) > 100:
        errors.append(f"{field}.packages 必须是受限数组")
    else:
        for item in packages:
            if not isinstance(item, dict) or set(item) != {"id", "name", "version", "kind"}:
                errors.append(f"{field}.packages 包含非法项")
                break
            if (
                not isinstance(item["id"], str)
                or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9+_.@-]{0,127}", item["id"])
                or not isinstance(item["name"], str)
                or len(item["name"]) > 256
                or not isinstance(item["version"], str)
                or len(item["version"]) > 128
                or item["kind"] not in {"formula", "cask"}
            ):
                errors.append(f"{field}.packages 包含非法字段")
                break
    return errors


def parse_system_maintenance_event(data: dict, *, result: bool) -> tuple[dict[str, object] | None, list[str]]:
    """校验节点维护回传，拒绝未知字段和不受限的日志载荷。"""
    if not isinstance(data, dict):
        return None, ["payload 必须是对象"]
    allowed = _MAINTENANCE_RESULT_FIELDS if result else _MAINTENANCE_PROGRESS_FIELDS
    errors = _unknown_field_errors("payload", data, allowed)
    request_id, uuid_errors = _canonical_uuid(data.get("request_id"), "request_id")
    errors.extend(uuid_errors)
    if result:
        if data.get("status") not in {"succeeded", "failed", "partially_succeeded", "cancelled"}:
            errors.append("status 非法")
        for field, limit in (("error_code", 64), ("error_message", 1024)):
            value = data.get(field, "")
            if not isinstance(value, str) or len(value) > limit:
                errors.append(f"{field} 必须是受限字符串")
        exit_code = data.get("exit_code")
        if exit_code is not None and (not isinstance(exit_code, int) or isinstance(exit_code, bool)):
            errors.append("exit_code 必须是整数")
        if "reboot_required" in data and not isinstance(data["reboot_required"], bool):
            errors.append("reboot_required 必须是布尔值")
        errors.extend(_validate_maintenance_preflight(data.get("preflight"), "preflight"))
        errors.extend(_validate_maintenance_result(data.get("result"), "result"))
    else:
        phase = data.get("phase")
        if not isinstance(phase, str) or len(phase) > 64:
            errors.append("phase 必须是受限字符串")
        for field, limit in (("current_package", 128), ("output", 8192), ("stream", 16)):
            value = data.get(field)
            if value is not None and (not isinstance(value, str) or len(value) > limit):
                errors.append(f"{field} 必须是受限字符串")
        for field in ("completed", "total"):
            value = data.get(field)
            if value is not None and (not isinstance(value, int) or isinstance(value, bool) or value < 0):
                errors.append(f"{field} 必须是非负整数")
        if "output_truncated" in data and not isinstance(data["output_truncated"], bool):
            errors.append("output_truncated 必须是布尔值")
        errors.extend(_validate_maintenance_profile(data.get("profile"), "profile"))
        errors.extend(_validate_maintenance_preflight(data.get("preflight"), "preflight"))
    if errors or request_id is None:
        return None, errors
    normalized = dict(data)
    normalized["request_id"] = request_id
    return normalized, []


_TASK_PROCESS_EVENT_FIELDS = {
    "task:process_start": frozenset({"uuid", "mark", "timestamp"}),
    "task:process_output": frozenset({"uuid", "mark", "line", "timestamp"}),
    "task:process_stop": frozenset({"uuid", "mark", "code", "error", "timestamp", "interrupted"}),
}
_TASK_PROCESS_REQUIRED_FIELDS = {
    "task:process_start": frozenset({"uuid", "mark", "timestamp"}),
    "task:process_output": frozenset({"uuid", "mark", "line", "timestamp"}),
    "task:process_stop": frozenset({"uuid", "mark", "code", "error", "timestamp"}),
}


@dataclass(frozen=True)
class TaskProcessPayload:
    """节点任务进程异步载荷的冻结解析结果。"""

    task_uuid: str
    process_mark: str
    timestamp: float
    line: str | None = None
    code: int | None = None
    error: str | None = None
    interrupted: bool = False

    def to_data(self) -> dict[str, object]:
        """转换为节点任务进程事件字典，仅包含已设置的可选字段。"""
        data: dict[str, object] = {
            "uuid": self.task_uuid,
            "mark": self.process_mark,
            "timestamp": self.timestamp,
        }
        if self.line is not None:
            data["line"] = self.line
        if self.code is not None:
            data["code"] = self.code
        if self.error is not None:
            data["error"] = self.error
        if self.interrupted:
            data["interrupted"] = True
        return data


def parse_task_process_payload(
    data: dict,
    action: str,
) -> tuple[TaskProcessPayload | None, list[str]]:
    """严格解析节点上报的任务进程消息，拒绝未知字段与异常时间戳。"""
    allowed = _TASK_PROCESS_EVENT_FIELDS.get(action)
    required = _TASK_PROCESS_REQUIRED_FIELDS.get(action)
    if allowed is None or required is None:
        return None, [f"不支持的任务进程 action: {action}"]
    if not isinstance(data, dict):
        return None, ["payload 必须是对象"]

    errors = _unknown_field_errors("payload", data, allowed)
    errors.extend(_required_field_errors("payload", data, required))
    task_uuid, uuid_errors = _canonical_uuid(data.get("uuid"), "uuid")
    process_mark, mark_errors = _canonical_uuid(data.get("mark"), "mark")
    timestamp, timestamp_errors = _unix_timestamp_seconds(data.get("timestamp"), "timestamp")
    errors.extend(uuid_errors)
    errors.extend(mark_errors)
    errors.extend(timestamp_errors)

    line = data.get("line")
    if action == "task:process_output" and not isinstance(line, str):
        errors.append("line 必须是字符串")

    code = data.get("code")
    error = data.get("error")
    interrupted = data.get("interrupted", False)
    if action == "task:process_stop":
        if not isinstance(code, int) or isinstance(code, bool):
            errors.append("code 必须是整数")
        if not isinstance(error, str):
            errors.append("error 必须是字符串")
        if not isinstance(interrupted, bool):
            errors.append("interrupted 必须是布尔值")

    if errors or task_uuid is None or process_mark is None or timestamp is None:
        return None, errors
    return TaskProcessPayload(
        task_uuid=task_uuid,
        process_mark=process_mark,
        timestamp=timestamp,
        line=line if isinstance(line, str) else None,
        code=code if isinstance(code, int) and not isinstance(code, bool) else None,
        error=error if isinstance(error, str) else None,
        interrupted=interrupted if isinstance(interrupted, bool) else False,
    ), []
