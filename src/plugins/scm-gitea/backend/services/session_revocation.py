"""用户会话撤销事件的解析与校验。

订阅宿主发布的 ``identity.user_sessions_revoked`` 事件，严格校验事件
负载后供插件清理该用户在 Gitea 侧派生的 SSO 会话。
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime, timezone

from src.plugin_sdk.events import PluginEvent


EVENT_NAME = "identity.user_sessions_revoked"
SCHEMA_VERSION = 1
# 与宿主 contracts 的 USER_SESSION_REVOCATION_REASONS 对齐（P1-13 扩展）：
# deleted=用户被删除、password_reset=密码被重置，同样要求插件清理该用户
# 在 Gitea 侧的派生 SSO 会话。
ALLOWED_REASONS = frozenset({"logout", "disable", "deleted", "password_reset"})
PAYLOAD_FIELDS = frozenset(
    {"schema_version", "event_id", "user_id", "reason", "occurred_at"}
)


@dataclass(frozen=True)
class UserSessionsRevokedEvent:
    """用户会话撤销事件的类型化表示。

    Attributes:
        event_id: 事件唯一标识（规范化 UUID 字符串）。
        user_id: 被撤销会话的 Panel 用户主键。
        reason: 撤销原因，取值见 ``ALLOWED_REASONS``。
        occurred_at: 事件发生时间（UTC）。
    """

    event_id: str
    user_id: int
    reason: str
    occurred_at: datetime

    @classmethod
    def parse(cls, event: PluginEvent) -> "UserSessionsRevokedEvent":
        """从插件事件总线事件严格解析会话撤销事件。

        Args:
            event: 待解析的 ``PluginEvent``，事件名与来源必须匹配。

        Returns:
            校验通过的 ``UserSessionsRevokedEvent`` 实例。

        Raises:
            TypeError: event 不是 ``PluginEvent`` 实例。
            ValueError: 事件名、负载字段集合、schema 版本、event_id、
                user_id、reason 或 occurred_at 不合法。
            PermissionError: 事件来源插件不是 ``system``。
        """
        if not isinstance(event, PluginEvent):
            raise TypeError("session revocation event must be PluginEvent")
        if event.name != EVENT_NAME:
            raise ValueError("session revocation event name is invalid")
        if event.source_plugin != "system":
            raise PermissionError("session revocation event source is invalid")
        payload = event.data
        if not isinstance(payload, dict) or set(payload) != PAYLOAD_FIELDS:
            raise ValueError("session revocation payload fields are invalid")
        if type(payload["schema_version"]) is not int or payload["schema_version"] != SCHEMA_VERSION:
            raise ValueError("session revocation schema version is invalid")
        event_id = _canonical_uuid(payload["event_id"])
        user_id = _positive_user_id(payload["user_id"])
        if type(payload["reason"]) is not str:
            raise ValueError("session revocation reason is invalid")
        reason = payload["reason"]
        if reason not in ALLOWED_REASONS:
            raise ValueError("session revocation reason is invalid")
        occurred_at = _utc_datetime(payload["occurred_at"])
        return cls(
            event_id=event_id,
            user_id=user_id,
            reason=reason,
            occurred_at=occurred_at,
        )


def _canonical_uuid(value: object) -> str:
    """校验并返回规范形式的 UUID 字符串。

    Args:
        value: 待校验的 event_id 原始值。

    Returns:
        与输入完全一致且可被 ``uuid.UUID`` 规范表示的字符串。

    Raises:
        ValueError: 值不是字符串、无法解析为 UUID 或规范形式与原文不一致。
    """
    if type(value) is not str:
        raise ValueError("session revocation event_id is invalid")
    text = value
    try:
        parsed = uuid.UUID(text)
    except (TypeError, ValueError, AttributeError) as exc:
        raise ValueError("session revocation event_id is invalid") from exc
    if str(parsed) != text:
        raise ValueError("session revocation event_id is invalid")
    return text


def _positive_user_id(value: object) -> int:
    """校验并返回正整数用户 ID。

    Args:
        value: 待校验的 user_id 原始值。

    Returns:
        大于 0 的整数用户 ID。

    Raises:
        ValueError: 值不是整数或非正数。
    """
    if type(value) is not int or value <= 0:
        raise ValueError("session revocation user_id is invalid")
    return value


def _utc_datetime(value: object) -> datetime:
    """解析严格的 UTC ISO 8601 时间字符串（以 ``Z`` 结尾）。

    Args:
        value: 待解析的时间字符串。

    Returns:
        带 UTC 时区的 ``datetime`` 对象。

    Raises:
        ValueError: 值不是字符串、不以 ``Z`` 结尾、无法解析、
            不是 UTC 时区或规范形式与原文不一致。
    """
    if type(value) is not str:
        raise ValueError("session revocation occurred_at is invalid")
    text = value
    if not text.endswith("Z"):
        raise ValueError("session revocation occurred_at is invalid")
    try:
        parsed = datetime.fromisoformat(text[:-1] + "+00:00")
    except ValueError as exc:
        raise ValueError("session revocation occurred_at is invalid") from exc
    if parsed.tzinfo is None or parsed.utcoffset() != timezone.utc.utcoffset(parsed):
        raise ValueError("session revocation occurred_at is invalid")
    if parsed.isoformat().replace("+00:00", "Z") != text:
        raise ValueError("session revocation occurred_at is invalid")
    return parsed


__all__ = ["EVENT_NAME", "UserSessionsRevokedEvent"]
