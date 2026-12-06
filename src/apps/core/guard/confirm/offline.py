"""离线确认票据。

票据存 Redis，TTL 由 ``guard.offline_ticket_ttl_seconds`` 控制，一次性使用，
绑定确认单、收件人与修订版。票据只是入口，不代表授权；打开后仍需登录并
按策略完成确认强度。
"""
from __future__ import annotations

import json
import secrets

from django.core.exceptions import ImproperlyConfigured
from redis.exceptions import RedisError

from src.apps.core.guard.config import get_offline_ticket_ttl_seconds
from src.apps.core.guard.contracts import GuardDenied
from src.util.cache_keys import CACHE_PREFIX_GUARD_OFFLINE_TICKET
from src.util.logger import Log
from src.util.redis_client import get_redis_client


def issue_ticket(
    *,
    guard_id: str,
    recipient_user_id: int,
    revision: int,
) -> str | None:
    """签发离线确认票据；Redis 不可用时返回 None，不阻断确认创建。"""
    ticket = secrets.token_urlsafe(24)
    payload = {
        "guard_id": str(guard_id),
        "recipient_user_id": int(recipient_user_id),
        "revision": int(revision),
    }
    try:
        client = get_redis_client(write=True)
        client.set(
            f"{CACHE_PREFIX_GUARD_OFFLINE_TICKET}{ticket}",
            json.dumps(payload, ensure_ascii=False),
            ex=get_offline_ticket_ttl_seconds(),
        )
    except (ImproperlyConfigured, AttributeError, ConnectionError, RedisError) as exc:
        Log.warning(f"离线确认票据签发跳过: {exc}")
        return None
    return ticket


def load_ticket(ticket: str) -> dict[str, object]:
    """读取票据内容。"""
    try:
        client = get_redis_client(write=True)
        raw = client.get(f"{CACHE_PREFIX_GUARD_OFFLINE_TICKET}{ticket}")
    except (ImproperlyConfigured, AttributeError, ConnectionError, RedisError) as exc:
        raise GuardDenied("离线确认暂不可用") from exc
    if raw is None:
        raise GuardDenied("确认链接已过期或已使用")
    try:
        data = json.loads(raw.decode("utf-8") if isinstance(raw, bytes) else raw)
    except (ValueError, UnicodeDecodeError) as exc:
        raise GuardDenied("确认链接无效") from exc
    if not isinstance(data, dict):
        raise GuardDenied("确认链接无效")
    return data


def consume_ticket(ticket: str) -> dict[str, object]:
    """原子消费票据。"""
    try:
        client = get_redis_client(write=True)
        raw = client.getdel(f"{CACHE_PREFIX_GUARD_OFFLINE_TICKET}{ticket}")
    except (ImproperlyConfigured, AttributeError, ConnectionError, RedisError) as exc:
        raise GuardDenied("离线确认暂不可用") from exc
    if raw is None:
        raise GuardDenied("确认链接已过期或已使用")
    try:
        data = json.loads(raw.decode("utf-8") if isinstance(raw, bytes) else raw)
    except (ValueError, UnicodeDecodeError) as exc:
        raise GuardDenied("确认链接无效") from exc
    if not isinstance(data, dict):
        raise GuardDenied("确认链接无效")
    return data
