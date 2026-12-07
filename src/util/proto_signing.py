"""Protobuf gRPC 信封 HMAC-SHA512 签验与防重放工具。

签名口径与 Go Gateway / Node gRPC 拦截器一致：
- Canonical message: ``"{full_method}:{ts}:{nonce}:{sha512_hex(wire_bytes)}"``
- Metadata headers:
  - ``x-tenon-sign-ts``: 请求 Unix 秒级时间戳字符串
  - ``x-tenon-sign-nonce``: 随机防重放 nonce（建议 ≥ 16 hex 字符）
  - ``x-tenon-sign-hmac``: 小写 hex 编码的 HMAC-SHA512 摘要
- 时间容差：±300 秒，同时通过 Redis ``SET NX EX``（单元测试非 Redis 后端回退
  ``cache.add``）原子占用 nonce 阻止窗口内重放。
"""
from __future__ import annotations

import hashlib
import hmac
import math
import secrets
import time
from collections.abc import Mapping

from django.core.cache import cache
from django.core.exceptions import ImproperlyConfigured

from src.util.cache_keys import (
    CACHE_PREFIX_PROTO_SIGNING_NONCE,
    CACHE_TTL_PROTO_SIGNING_NONCE,
)
from src.util.redis_client import get_redis_client

ALLOWED_TIME_DRIFT = 300
META_TS_HEADER = "x-tenon-sign-ts"
META_NONCE_HEADER = "x-tenon-sign-nonce"
META_HMAC_HEADER = "x-tenon-sign-hmac"

_MIN_NONCE_LEN = 8
_MAX_NONCE_LEN = 128
_SHA512_HEX_LEN = 128


def _coerce_wire_bytes(wire_bytes: bytes | bytearray | memoryview) -> bytes:
    if isinstance(wire_bytes, bytes):
        return wire_bytes
    if isinstance(wire_bytes, (bytearray, memoryview)):
        return bytes(wire_bytes)
    raise TypeError("wire_bytes 必须是 bytes-like 对象")


def _canonical_message(full_method: str, ts: str, nonce: str, wire_bytes: bytes) -> bytes:
    payload_sha512 = hashlib.sha512(wire_bytes).hexdigest()
    return f"{full_method}:{ts}:{nonce}:{payload_sha512}".encode("utf-8")


def sign_proto_envelope(node_token: str, full_method: str, wire_bytes: bytes) -> dict[str, str]:
    """为 Protobuf 序列化载荷生成 gRPC metadata HMAC-SHA512 签名头。"""
    if not isinstance(node_token, str) or not node_token:
        raise ValueError("node_token 不能为空")
    if not isinstance(full_method, str) or not full_method:
        raise ValueError("full_method 不能为空")
    raw = _coerce_wire_bytes(wire_bytes)

    ts = str(int(time.time()))
    nonce = secrets.token_hex(16)
    message = _canonical_message(full_method, ts, nonce, raw)
    sig = hmac.new(node_token.encode("utf-8"), message, hashlib.sha512).hexdigest()
    return {
        META_TS_HEADER: ts,
        META_NONCE_HEADER: nonce,
        META_HMAC_HEADER: sig,
    }


def _claim_nonce(nonce_scope: str, full_method: str, nonce: str) -> bool:
    """原子占领签名 nonce；返回 False 表示重放或缓存后端不可用（fail-closed）。"""
    scope_hash = hashlib.sha256(nonce_scope.encode("utf-8")).hexdigest()[:16]
    method_hash = hashlib.sha256(full_method.encode("utf-8")).hexdigest()[:16]
    nonce_hash = hashlib.sha256(nonce.encode("utf-8")).hexdigest()[:32]
    key = f"{CACHE_PREFIX_PROTO_SIGNING_NONCE}{scope_hash}:{method_hash}:{nonce_hash}"
    ttl = max(CACHE_TTL_PROTO_SIGNING_NONCE, ALLOWED_TIME_DRIFT + 30)

    try:
        client = get_redis_client(key=key, write=True)
        return bool(client.set(key, "1", ex=ttl, nx=True))
    except ImproperlyConfigured:
        # 仅当测试使用非 Redis 缓存（如 LocMemCache）时走 cache.add。
        try:
            return bool(cache.add(key, "1", timeout=ttl))
        except Exception:
            return False
    except Exception:
        return False


def verify_proto_envelope(
    node_token: str,
    full_method: str,
    wire_bytes: bytes,
    metadata: Mapping[str, str],
    nonce_scope: str,
) -> bool:
    """校验 Protobuf 信封 HMAC-SHA512 签名、时间窗与防重放 nonce。"""
    if not isinstance(node_token, str) or not node_token:
        return False
    if not isinstance(full_method, str) or not full_method:
        return False
    if not isinstance(nonce_scope, str) or not nonce_scope:
        return False
    if not isinstance(metadata, Mapping):
        return False

    try:
        raw = _coerce_wire_bytes(wire_bytes)
    except TypeError:
        return False

    normalized: dict[str, str] = {}
    for k, v in metadata.items():
        if isinstance(k, str) and isinstance(v, str):
            normalized[k.lower()] = v

    ts = normalized.get(META_TS_HEADER, "").strip()
    nonce = normalized.get(META_NONCE_HEADER, "").strip()
    sig = normalized.get(META_HMAC_HEADER, "").strip()

    if not ts or not nonce or not sig:
        return False
    if not (_MIN_NONCE_LEN <= len(nonce) <= _MAX_NONCE_LEN):
        return False
    if len(sig) != _SHA512_HEX_LEN:
        return False

    try:
        req_time = float(ts)
    except (TypeError, ValueError):
        return False
    if not math.isfinite(req_time) or abs(time.time() - req_time) > ALLOWED_TIME_DRIFT:
        return False

    message = _canonical_message(full_method, ts, nonce, raw)
    expected = hmac.new(node_token.encode("utf-8"), message, hashlib.sha512).hexdigest()
    if not hmac.compare_digest(expected, sig):
        return False

    return _claim_nonce(nonce_scope, full_method, nonce)


__all__ = [
    "ALLOWED_TIME_DRIFT",
    "META_HMAC_HEADER",
    "META_NONCE_HEADER",
    "META_TS_HEADER",
    "sign_proto_envelope",
    "verify_proto_envelope",
]
