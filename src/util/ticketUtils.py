"""一次性票据签发与原子消费工具（认证票据、WebSocket 票据、下载票据）。"""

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

    Args:
        key: 缓存键。

    Returns:
        载荷字典；不存在、类型异常或后端不支持原子消费时返回 None。

    Note:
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
    """签发一次性票据并写入缓存。

    Args:
        kind: 票据种类。
        payload: 票据载荷字典。
        ttl: 有效期秒数。

    Returns:
        票据字符串。
    """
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
    """原子消费指定种类的一次性票据。

    Args:
        kind: 票据种类。
        ticket: 票据字符串。

    Returns:
        载荷字典；票据为空或消费失败时返回 None。
    """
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
    """签发 WebSocket ticket，支持 path/purpose/session_id 绑定。

    Args:
        payload: 基础载荷（user_id、username 等）。
        purpose: ticket 用途（general、plugin_ws 等）。
        path: 绑定的 WS 路径，用于防跨 path 重放。
        session_id: 绑定的会话 ID，可选。

    Returns:
        ticket 字符串。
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
    """消费 WebSocket ticket，校验 path/purpose 绑定。

    Args:
        ticket: ticket 字符串。
        expected_path: 期望的 WS 路径，取自 ``scope["path"]``。
        expected_purpose: 期望的 purpose。

    Returns:
        载荷字典；票据无效或绑定校验失败时返回 None。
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
    """签发限时下载票据。

    Args:
        payload: 票据载荷字典。

    Returns:
        票据字符串。
    """
    return issue_ticket("download", payload, DOWNLOAD_TICKET_TTL)


def consume_download_ticket(ticket: str) -> dict[str, Any] | None:
    """原子消费限时下载票据。

    Args:
        ticket: 票据字符串。

    Returns:
        载荷字典；票据无效时返回 None。
    """
    return consume_ticket("download", ticket)


# 新版声明式插件下载流票据沿用既有原子缓存消费语义，
# 同时把不透明 capability 额外绑定到宿主密钥上。
def _stream_download_signature(ticket,payload):
    """计算下载流票据的宿主侧 HMAC-SHA256 签名。

    Args:
        ticket: 票据字符串。
        payload: 票据载荷字典。

    Returns:
        十六进制编码的签名字符串。
    """
    import json
    from django.utils.crypto import salted_hmac
    value=json.dumps({'ticket':ticket,'payload':payload},sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False)
    return salted_hmac('tenon.declared-download-stream-ticket.v1',value,algorithm='sha256').hexdigest()


def issue_guarded_stream_download_ticket(*,user_id:int,username:str,path:str)->str:
    """签发受守护的下载流票据，并附带宿主侧签名。

    Args:
        user_id: 最终用户主键。
        username: 用户名。
        path: 绑定的目标路径。

    Returns:
        票据字符串。
    """
    ticket=secrets.token_urlsafe(32)
    payload={'user_id':user_id,'username':username,'is_node':False,'path':path,'guarded_stream_version':1,
             'expires':int(time.time())+DOWNLOAD_TICKET_TTL}
    signed={**payload,'signature':_stream_download_signature(ticket,payload)}
    cache.set(f"{TICKET_PREFIX}:download:{ticket}",signed,timeout=DOWNLOAD_TICKET_TTL)
    return ticket


def verify_guarded_stream_download_ticket(ticket,payload,path)->bool:
    """校验受守护下载流票据的字段形状、有效期与宿主签名。

    Args:
        ticket: 票据字符串。
        payload: 待校验的载荷字典。
        path: 期望绑定的目标路径。

    Returns:
        全部校验通过返回 True，否则返回 False。
    """
    from django.utils.crypto import constant_time_compare
    try:
        if (type(ticket) is not str or not isinstance(payload,dict) or set(payload)!={'user_id','username','is_node','path','guarded_stream_version','expires','signature'}
                or type(payload['user_id']) is not int or payload['user_id']<=0 or type(payload['username']) is not str
                or payload['is_node'] is not False or payload['path']!=path or type(payload['guarded_stream_version']) is not int or payload['guarded_stream_version']!=1
                or type(payload['expires']) is not int or not int(time.time())<=payload['expires']<=int(time.time())+DOWNLOAD_TICKET_TTL or type(payload['signature']) is not str):
            return False
        body={k:v for k,v in payload.items() if k!='signature'}
        return constant_time_compare(payload['signature'],_stream_download_signature(ticket,body))
    except Exception:return False
