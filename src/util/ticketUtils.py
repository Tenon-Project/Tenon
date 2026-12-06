import secrets
import threading
import time
from typing import Any

from django.core.cache import cache, caches


TICKET_PREFIX = "auth_ticket"
WS_TICKET_TTL = 60
DOWNLOAD_TICKET_TTL = 120


_LOCAL_CONSUME_LOCKS_GUARD = threading.Lock()
_LOCAL_CONSUME_LOCKS: dict[str, threading.Lock] = {}


def _local_consume_lock(key: str) -> threading.Lock:
    """为进程内缓存后端提供原子消费保护。

    生产配置使用 Redis，并走下方的 Lua 原子 ``GET`` + ``DEL``；本地
    ``LocMemCache`` 没有跨进程语义，仍需在同一进程内避免并发双取。
    """
    with _LOCAL_CONSUME_LOCKS_GUARD:
        return _LOCAL_CONSUME_LOCKS.setdefault(key, threading.Lock())


def consume_cache_mapping(key: str) -> dict[str, Any] | None:
    """原子消费一个缓存中的字典载荷。

    Redis 后端使用单条 Lua 脚本，确保两个并发消费者不可能都读取到
    同一份一次性票据。非 Redis 的进程内缓存仅用于本地开发/测试，通过
    进程锁保持其可观测语义；未知分布式后端按失败关闭处理，不能回退为
    有竞态的 ``get`` 后 ``delete``。
    """
    backend = caches["default"]
    redis_cache_client = getattr(backend, "_cache", None)
    get_client = getattr(redis_cache_client, "get_client", None)
    serializer = getattr(redis_cache_client, "_serializer", None)
    make_key = getattr(backend, "make_and_validate_key", None)
    if callable(get_client) and serializer is not None and callable(make_key):
        try:
            redis_key = make_key(key)
            client = get_client(redis_key, write=True)
            raw = client.eval(
                "local value = redis.call('GET', KEYS[1]); "
                "if value then redis.call('DEL', KEYS[1]); end; return value",
                1,
                redis_key,
            )
            if raw is None:
                return None
            value = serializer.loads(raw)
            return dict(value) if isinstance(value, dict) else None
        except Exception:
            # 一次性认证票据不能在 Redis 出错时降级为非原子读删。
            return None

    backend_module = type(backend).__module__
    if backend_module.startswith("django.core.cache.backends.locmem"):
        with _local_consume_lock(key):
            value = backend.get(key)
            if value is not None:
                backend.delete(key)
            return dict(value) if isinstance(value, dict) else None
    return None


def issue_ticket(kind: str, payload: dict[str, Any], ttl: int) -> str:
    ticket = secrets.token_urlsafe(32)
    cache.set(f"{TICKET_PREFIX}:{kind}:{ticket}", payload, timeout=ttl)
    return ticket


def peek_ticket(kind: str, ticket: str) -> dict[str, Any] | None:
    """非破坏性读取一次性票据载荷（不消费）。

    Args:
        kind: 票据种类（如 ``mcp_stepup``）。
        ticket: 票据字符串。

    Returns:
        载荷字典；不存在或类型异常时返回 None。
    """
    if not ticket:
        return None
    value = cache.get(f"{TICKET_PREFIX}:{kind}:{ticket}")
    return dict(value) if isinstance(value, dict) else None


def discard_ticket(kind: str, ticket: str) -> None:
    """丢弃一次性票据（不消费即作废）。

    Args:
        kind: 票据种类。
        ticket: 票据字符串。
    """
    if ticket:
        cache.delete(f"{TICKET_PREFIX}:{kind}:{ticket}")


def consume_ticket(kind: str, ticket: str) -> dict[str, Any] | None:
    if not ticket:
        return None
    key = f"{TICKET_PREFIX}:{kind}:{ticket}"
    return consume_cache_mapping(key)


def issue_ws_ticket(
    payload: dict[str, Any],
    purpose: str = "general",
    path: str = "",
    session_id: str = "",
) -> str:
    """签发 WebSocket ticket，支持 path/purpose/session_id 绑定
    
    Args:
        payload: 基础payload（user_id, username等）
        purpose: ticket用途（general/plugin_ws等）
        path: 绑定的WS路径（用于防跨path重放）
        session_id: 绑定的会话ID（可选）
    
    Returns:
        ticket字符串
    """
    ticket = secrets.token_urlsafe(32)
    enhanced_payload = {
        **payload,
        "purpose": purpose,
        "path": path,
        "session_id": session_id,
        "issued_at": time.time(),
    }
    cache.set(f"{TICKET_PREFIX}:ws:{ticket}", enhanced_payload, timeout=WS_TICKET_TTL)
    return ticket


def consume_ws_ticket(
    ticket: str,
    expected_path: str = "",
    expected_purpose: str = "",
) -> dict[str, Any] | None:
    """消费 WebSocket ticket，校验 path/purpose 绑定
    
    Args:
        ticket: ticket字符串
        expected_path: 期望的WS路径（从scope["path"]获取）
        expected_purpose: 期望的purpose
    
    Returns:
        payload字典或None（校验失败）
    """
    if not ticket:
        return None
    
    key = f"{TICKET_PREFIX}:ws:{ticket}"
    payload = consume_cache_mapping(key)

    if not isinstance(payload, dict):
        return None
    
    ticket_purpose = payload.get("purpose", "general")
    if expected_purpose and ticket_purpose != expected_purpose:
        return None
    
    # 校验path绑定（防跨path重放）
    ticket_path = payload.get("path", "")
    if expected_path and ticket_path and ticket_path != expected_path:
        return None
    
    return payload


def issue_download_ticket(payload: dict[str, Any]) -> str:
    return issue_ticket("download", payload, DOWNLOAD_TICKET_TTL)


def consume_download_ticket(ticket: str) -> dict[str, Any] | None:
    return consume_ticket("download", ticket)
