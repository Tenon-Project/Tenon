"""身份域事件契约：用户会话吊销事件的载荷与常量。"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime, timezone


USER_SESSIONS_REVOKED_EVENT = "identity.user_sessions_revoked"
USER_SESSIONS_REVOKED_SCHEMA_VERSION = 1
# logout/disable 由登出与禁用流程发布；deleted/password_reset 由删除用户
# 与（自助/管理员）修改密码流程发布（P1-13），订阅方据此清理该用户的
# 派生状态（插件侧会话、缓存与授权凭据）。
USER_SESSION_REVOCATION_REASONS = frozenset({"logout", "disable", "deleted", "password_reset"})


@dataclass(frozen=True)
class UserSessionsRevokedPayload:
    """用户会话吊销事件载荷：发布给订阅方清理派生状态。"""

    event_id: str
    user_id: int
    reason: str
    occurred_at: datetime
    schema_version: int = USER_SESSIONS_REVOKED_SCHEMA_VERSION

    def __post_init__(self) -> None:
        """构造时校验字段：UUID 规范、正整数 user_id、合法 reason 与时区感知时间。

        Raises:
            ValueError: event_id 非规范 UUID、user_id 非正整数、reason 不在
                允许集合、schema_version 不匹配或 occurred_at 非时区感知时。
        """
        try:
            parsed_event_id = uuid.UUID(str(self.event_id))
        except (TypeError, ValueError, AttributeError) as exc:
            raise ValueError("event_id must be a UUID") from exc
        if str(parsed_event_id) != str(self.event_id):
            raise ValueError("event_id must be a canonical UUID")
        if type(self.user_id) is not int or self.user_id <= 0:
            raise ValueError("user_id must be a positive integer")
        if self.reason not in USER_SESSION_REVOCATION_REASONS:
            raise ValueError("reason is invalid")
        if type(self.schema_version) is not int or self.schema_version != USER_SESSIONS_REVOKED_SCHEMA_VERSION:
            raise ValueError("schema_version is invalid")
        if not isinstance(self.occurred_at, datetime) or self.occurred_at.utcoffset() is None:
            raise ValueError("occurred_at must be timezone-aware")

    def to_dict(self) -> dict[str, object]:
        """序列化为事件字典（occurred_at 转 UTC 并输出 Z 后缀）。"""
        occurred_at = self.occurred_at.astimezone(timezone.utc)
        return {
            "schema_version": self.schema_version,
            "event_id": self.event_id,
            "user_id": self.user_id,
            "reason": self.reason,
            "occurred_at": occurred_at.isoformat().replace("+00:00", "Z"),
        }


__all__ = [
    "USER_SESSION_REVOCATION_REASONS",
    "USER_SESSIONS_REVOKED_EVENT",
    "USER_SESSIONS_REVOKED_SCHEMA_VERSION",
    "UserSessionsRevokedPayload",
]
