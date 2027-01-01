"""不透明分页游标：HMAC-SHA256 签名，绑定主体、授权版本、查询摘要、路由代次与删除版本。"""
from __future__ import annotations

import base64
from dataclasses import dataclass
from hashlib import sha256
import hmac
import json
from typing import Any

from django.conf import settings


class CursorInvalidError(ValueError):
    """游标被篡改、过期、跨用户复用或查询条件不匹配（映射 HTTP 409）。"""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class CursorPayload:
    """解码后的分页游标内容。"""

    actor_ref: str
    auth_version: int
    query_hash: str
    epoch: int
    deletion_revision: int
    direction: str
    sort_key: tuple[str, ...]
    as_of: str = ""


def _signing_key() -> bytes:
    secret = getattr(settings, "SECRET_KEY", "tenon-business-logs-cursor")
    return sha256(f"business_logs.cursor:{secret}".encode("utf-8")).digest()


def compute_query_hash(payload: dict[str, Any]) -> str:
    """对规范化查询参数计算摘要。"""
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
    return sha256(canonical.encode("utf-8")).hexdigest()[:32]


def encode_cursor(cursor: CursorPayload) -> str:
    """把游标序列化并附带 HMAC 签名，输出 URL 安全的字符串。"""
    raw = json.dumps(
        {
            "a": cursor.actor_ref,
            "av": int(cursor.auth_version),
            "q": cursor.query_hash,
            "e": int(cursor.epoch),
            "d": int(cursor.deletion_revision),
            "dir": cursor.direction,
            "k": list(cursor.sort_key),
            "t": cursor.as_of,
        },
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    sig = hmac.new(_signing_key(), raw, sha256).digest()[:16]
    return base64.urlsafe_b64encode(raw + sig).decode("ascii").rstrip("=")


def decode_cursor(
    token: str,
    *,
    expected_actor_ref: str,
    expected_auth_version: int,
    expected_query_hash: str,
    expected_epoch: int,
    expected_deletion_revision: int,
    expected_direction: str,
) -> CursorPayload:
    """解码并严格校验游标签名与上下文绑定。"""
    if not token or not isinstance(token, str):
        raise CursorInvalidError("CURSOR_INVALID", "cursor token is empty")
    padded = token + "=" * (-len(token) % 4)
    try:
        blob = base64.urlsafe_b64decode(padded.encode("ascii"))
    except Exception as exc:
        raise CursorInvalidError("CURSOR_INVALID", "cursor encoding invalid") from exc
    if len(blob) <= 16:
        raise CursorInvalidError("CURSOR_INVALID", "cursor truncated")
    raw, sig = blob[:-16], blob[-16:]
    expected_sig = hmac.new(_signing_key(), raw, sha256).digest()[:16]
    if not hmac.compare_digest(sig, expected_sig):
        raise CursorInvalidError("CURSOR_TAMPERED", "cursor signature mismatch")
    try:
        data = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise CursorInvalidError("CURSOR_INVALID", "cursor json invalid") from exc
    if data.get("a") != expected_actor_ref or int(data.get("av", -1)) != int(expected_auth_version):
        raise CursorInvalidError("CURSOR_AUTH_MISMATCH", "cursor does not belong to current actor/auth")
    if data.get("q") != expected_query_hash:
        raise CursorInvalidError("CURSOR_QUERY_MISMATCH", "cursor does not match query filter")
    if int(data.get("e", -1)) != int(expected_epoch):
        raise CursorInvalidError("CURSOR_EPOCH_STALE", "cursor backend epoch expired")
    if int(data.get("d", -1)) != int(expected_deletion_revision):
        raise CursorInvalidError("CURSOR_DELETION_STALE", "cursor deletion revision expired")
    if data.get("dir") != expected_direction:
        raise CursorInvalidError("CURSOR_DIRECTION_MISMATCH", "cursor direction mismatch")
    sort_key = data.get("k")
    if not isinstance(sort_key, list):
        raise CursorInvalidError("CURSOR_INVALID", "cursor sort key malformed")
    return CursorPayload(
        actor_ref=str(data["a"]),
        auth_version=int(data["av"]),
        query_hash=str(data["q"]),
        epoch=int(data["e"]),
        deletion_revision=int(data["d"]),
        direction=str(data["dir"]),
        sort_key=tuple(str(part) for part in sort_key),
        as_of=str(data.get("t", "")),
    )
