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
    event_id: str
    user_id: int
    reason: str
    occurred_at: datetime

    @classmethod
    def parse(cls, event: PluginEvent) -> "UserSessionsRevokedEvent":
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
    if type(value) is not int or value <= 0:
        raise ValueError("session revocation user_id is invalid")
    return value


def _utc_datetime(value: object) -> datetime:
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
