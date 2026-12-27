"""S3 降级和纯本地模式的能力票据（capability URL）。

由于本地文件系统无法生成预签名 URL，Panel 改签 HMAC-SHA256 票据：
``base64url(payload).base64url(hmac)``，载荷包含 ``op``（get/put）、``bucket``、
``key``、``exp``（秒级过期时间戳）与 ``max_size``（PUT 大小上限）。

安全语义与预签名 URL 对齐：
- 免登录头即可访问（浏览器或节点直连模型），票据本身即凭证；
- 绑定 ``bucket`` + ``key``，跨对象重用无效；
- TTL 较短（默认 <= 900s），过期即拒；
- PUT 票据携带大小上限，超限拒绝。

签名密钥派生自 Django ``SECRET_KEY``：与会话和密码材料同源，且票据不持久化，
轮换 ``SECRET_KEY`` 即全部作废。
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
    """隐藏日志消息中的对象代理票据。

    Args:
        message: 可能包含票据 URL 路径的日志或错误文本。

    Returns:
        str: 将票据令牌替换为 ``<ticket>`` 后的文本。
    """
    return _TICKET_PATH.sub(r'\1<ticket>', message)

# 默认和最大票据 TTL（秒），与预签名 URL 常规有效期保持一致。
DEFAULT_TICKET_TTL: Final[int] = 900
MAX_TICKET_TTL: Final[int] = 3600
# PUT 票据默认大小上限（256 MiB）；0 表示不限制（需调用方显式指定）。
DEFAULT_MAX_SIZE: Final[int] = 256 * 1024 * 1024


class TicketError(Exception):
    """签发或校验对象票据失败时抛出的异常。"""


@dataclass(frozen=True)
class ObjectTicket:
    """校验后的对象能力票据载荷。"""

    op: str
    bucket: str
    key: str
    exp: int
    max_size: int


def _signing_key() -> bytes:
    """基于 ``SECRET_KEY`` 做域分离派生票据签名密钥。

    Returns:
        bytes: 用于 HMAC 签名的 32 字节 SHA-256 摘要。
    """
    secret = str(getattr(settings, 'SECRET_KEY', '') or '')
    return hashlib.sha256(f"s3-object-ticket:v1:{secret}".encode("utf-8")).digest()


def _b64encode(raw: bytes) -> str:
    """将原始字节编码为无填充的 URL 安全 Base64 ASCII 字符串。

    Args:
        raw: 待编码的原始字节。

    Returns:
        str: 无填充的 URL 安全 Base64 字符串。
    """
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64decode(text: str) -> bytes:
    """将无填充的 URL 安全 Base64 字符串解码回原始字节。

    Args:
        text: 无填充的 URL 安全 Base64 字符串。

    Returns:
        bytes: 解码后的原始字节。
    """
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
    """签发签名后的对象能力票据。

    Args:
        op: 操作权限，仅支持 ``get`` 或 ``put``。
        bucket: 目标存储桶名。
        key: 目标对象键。
        expires: 票据有效期（秒），必须在 ``1..MAX_TICKET_TTL`` 范围内。
        max_size: PUT 票据允许的最大上传字节数（0 表示不限制）。

    Returns:
        str: ``payload.signature`` 格式的签名票据串。

    Raises:
        TicketError: 当 ``op``、``bucket``、``key``、``expires`` 或 ``max_size`` 非法时抛出。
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
    """校验对象票据签名与有效期并返回解析载荷。

    Args:
        ticket: ``payload.signature`` 格式的票据字符串。

    Returns:
        ObjectTicket: 校验通过后的票据载荷。

    Raises:
        TicketError: 票据格式非法、签名不匹配、载荷字段非法或已过期时抛出。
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
