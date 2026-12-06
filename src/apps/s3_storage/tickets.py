"""S3 降级/本地模式的票据代理（capability URL）。

本地文件系统无法生成预签名 URL，改用 Panel 签发的 HMAC-SHA256 票据：
``base64url(payload).base64url(hmac)``，载荷含 ``op``（get/put）、
``bucket``、``key``、``exp``（到期秒级时间戳）、``max_size``（PUT 上限）。

安全语义与预签名 URL 对齐：
- 免登录头即可访问（浏览器/节点直连模型），因此票据本身即凭证；
- 票据绑定 bucket + key，跨对象重用无效；
- TTL 短（默认 ≤900s），过期即拒；
- PUT 带大小上限，超限拒绝。

签名密钥用 Django ``SECRET_KEY``：它与会话/密码等安全材料同源，且
票据不持久化、重启后旧票据自然失效（SECRET_KEY 轮换即全部作废）。
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import time
from dataclasses import dataclass
from typing import Final

from django.conf import settings

OBJECT_PROXY_PREFIX: Final[str] = '/api/s3/storage/object/'
_TICKET_PATH = re.compile(r'(/api/s3/storage/object/)[A-Za-z0-9_.-]+')


def redact_ticket_path(message: str) -> str:
    """隐藏日志消息里的对象票据。"""
    return _TICKET_PATH.sub(r'\1<ticket>', message)

# 票据默认 TTL（秒）与上限：与预签名 URL 的常规有效期一致。
DEFAULT_TICKET_TTL: Final[int] = 900
MAX_TICKET_TTL: Final[int] = 3600
# PUT 票据默认大小上限（256 MiB）；0 表示不限制（调用方显式选择）。
DEFAULT_MAX_SIZE: Final[int] = 256 * 1024 * 1024


class TicketError(Exception):
    """票据签发或校验失败。"""


@dataclass(frozen=True)
class ObjectTicket:
    """解析后的票据载荷。"""

    op: str
    bucket: str
    key: str
    exp: int
    max_size: int


def _signing_key() -> bytes:
    """票据签名密钥（SECRET_KEY 的域分离派生）。"""
    secret = str(getattr(settings, 'SECRET_KEY', '') or '')
    return hashlib.sha256(f"s3-object-ticket:v1:{secret}".encode("utf-8")).digest()


def _b64encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64decode(text: str) -> bytes:
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


def issue_ticket(
    *,
    op: str,
    bucket: str,
    key: str,
    expires: int = DEFAULT_TICKET_TTL,
    max_size: int = DEFAULT_MAX_SIZE,
) -> str:
    """签发对象票据。

    Args:
        op: ``get`` 或 ``put``。
        bucket: 目标 bucket。
        key: 目标对象键。
        expires: TTL 秒数，不得超过 ``MAX_TICKET_TTL``。
        max_size: PUT 票据的大小上限（字节）。

    Returns:
        str: ``payload.signature`` 形式的票据串。
    """
    if op not in ("get", "put"):
        raise TicketError(f"不支持的票据操作: {op!r}")
    if not bucket or not key:
        raise TicketError("票据必须绑定 bucket 与对象键")
    ttl = int(expires)
    if ttl <= 0 or ttl > MAX_TICKET_TTL:
        raise TicketError(f"票据 TTL 必须在 1..{MAX_TICKET_TTL} 秒之间")
    size_limit = int(max_size)
    if size_limit < 0:
        raise TicketError("max_size 不能为负（0 表示不限制）")
    payload = {
        "op": op,
        "bucket": str(bucket),
        "key": str(key),
        "exp": int(time.time()) + ttl,
        "max_size": size_limit,
    }
    body = _b64encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    signature = _b64encode(hmac.new(_signing_key(), body.encode("ascii"), hashlib.sha256).digest())
    return f"{body}.{signature}"


def verify_ticket(ticket: str) -> ObjectTicket:
    """校验票据并返回载荷。

    Raises:
        TicketError: 票据格式非法、签名不匹配或已过期。
    """
    if not ticket or ticket.count(".") != 1:
        raise TicketError("票据格式非法")
    body, signature = ticket.split(".", 1)
    expected = _b64encode(hmac.new(_signing_key(), body.encode("ascii"), hashlib.sha256).digest())
    if not hmac.compare_digest(signature, expected):
        raise TicketError("票据签名校验失败")
    try:
        payload = json.loads(_b64decode(body).decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise TicketError("票据载荷解析失败") from exc
    if not isinstance(payload, dict):
        raise TicketError("票据载荷必须是对象")
    op = str(payload.get("op") or "")
    bucket = str(payload.get("bucket") or "")
    key = str(payload.get("key") or "")
    exp = int(payload.get("exp") or 0)
    max_size = int(payload.get("max_size") or 0)
    if op not in ("get", "put") or not bucket or not key or exp <= 0:
        raise TicketError("票据载荷字段非法")
    if exp < int(time.time()):
        raise TicketError("票据已过期")
    return ObjectTicket(op=op, bucket=bucket, key=key, exp=exp, max_size=max_size)
