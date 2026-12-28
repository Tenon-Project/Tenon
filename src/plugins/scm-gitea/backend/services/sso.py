"""Gitea SSO 单点登录服务。

实现 Panel 与 Gitea 之间的 SSO 票据签发/兑换、会话断言（assertion）
解析与撤销，票据使用 HMAC-SHA256 签名并带 nonce 防重放。
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import time
import uuid
from collections.abc import Callable
from datetime import datetime, timezone


# SSO 受众标识与票据/断言的存活秒数。
AUDIENCE = "gitea-sso"
TICKET_TTL_SECONDS = 60
ASSERTION_TTL_SECONDS = 7200
_USERNAME = re.compile(r"^sm-u-[1-9][0-9]{0,34}$")


class GiteaSsoService:
    """Gitea SSO 服务：票据签发/兑换、断言解析与会话撤销。"""

    def __init__(
        self,
        *,
        store,
        signing_secret: bytes | str,
        clock: Callable[[], int | float] = time.time,
        nonce_factory: Callable[[], str] | None = None,
        assertion_factory: Callable[[], str] | None = None,
    ):
        """初始化服务并校验签名密钥。

        Args:
            store: SSO 票据/断言存储仓储。
            signing_secret: HMAC 签名密钥，至少 32 字节。
            clock: Unix 时间戳提供函数，缺省使用 ``time.time``。
            nonce_factory: nonce 生成函数，缺省使用 32 字节随机串。
            assertion_factory: 断言生成函数，缺省使用 32 字节随机串。

        Raises:
            ValueError: 签名密钥不是字节串或长度不足 32 字节。
        """
        secret = signing_secret.encode("utf-8") if isinstance(signing_secret, str) else signing_secret
        if not isinstance(secret, bytes) or len(secret) < 32:
            raise ValueError("SSO signing secret must contain at least 32 bytes")
        self._store = store
        self._secret = secret
        self._signing_key_fingerprint = hashlib.sha256(secret).hexdigest()
        self._clock = clock
        self._nonce_factory = nonce_factory or (lambda: secrets.token_urlsafe(32))
        self._assertion_factory = assertion_factory or (lambda: secrets.token_urlsafe(32))

    def issue_ticket(
        self,
        *,
        user_id: int,
        gitea_username: str,
        email: str,
        next_path: str = "/",
    ) -> str:
        """签发一张短期 SSO 票据（HMAC 签名 + nonce 落库）。

        Args:
            user_id: Panel 用户主键（正整数）。
            gitea_username: 稳定的 Gitea 用户名。
            email: 用户邮箱。
            next_path: 登录后的跳转路径，默认 ``/``。

        Returns:
            ``payload.signature`` 形式的票据字符串（base64url 编码）。

        Raises:
            ValueError: 任一字段不合法。
        """
        user_id = _positive_user_id(user_id)
        username = _username(gitea_username)
        email = _email(email)
        next_path = _next_path(next_path)
        now = int(self._clock())
        nonce = _opaque(self._nonce_factory(), "nonce")
        claims = {
            "aud": AUDIENCE,
            "exp": now + TICKET_TTL_SECONDS,
            "iat": now,
            "nonce": nonce,
            "user_id": user_id,
            "username": username,
            "email": email,
            "next": next_path,
        }
        payload = json.dumps(claims, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8")
        encoded = _b64encode(payload)
        signature = hmac.new(self._secret, b"sm-gitea-sso-v1\0" + encoded.encode("ascii"), hashlib.sha256).digest()
        self._store.issue_sso_ticket_nonce({
            "nonce_hash": _sha256(nonce),
            "user_id": user_id,
            "gitea_username": username,
            "audience": AUDIENCE,
            "issued_at": claims["iat"],
            "expires_at": claims["exp"],
        })
        return f"{encoded}.{_b64encode(signature)}"

    def exchange_ticket(self, ticket: object) -> dict:
        """兑换 SSO 票据为会话断言（一次性消费）。

        Args:
            ticket: 待兑换的票据字符串。

        Returns:
            含 ``assertion``、``next_path`` 与 ``expires_in`` 的字典。

        Raises:
            PermissionError: 票据无效、签名错误、已过期或已被消费。
        """
        claims = self._verify_ticket(ticket)
        now = int(self._clock())
        assertion = _opaque(self._assertion_factory(), "assertion")
        exchanged = self._store.exchange_sso_ticket(
            nonce_hash=_sha256(claims["nonce"]),
            user_id=int(claims["user_id"]),
            audience=AUDIENCE,
            ticket_issued_at=int(claims["iat"]),
            now=now,
            assertion={
                "assertion_hash": _sha256(assertion),
                "user_id": int(claims["user_id"]),
                "gitea_username": _username(claims["username"]),
                "email": _email(claims["email"]),
                "signing_key_fingerprint": self._signing_key_fingerprint,
                "expires_at": now + ASSERTION_TTL_SECONDS,
            },
        )
        if not exchanged:
            raise PermissionError("SSO ticket is expired or already consumed")
        return {
            "assertion": assertion,
            "next_path": _next_path(claims.get("next") or "/"),
            "expires_in": ASSERTION_TTL_SECONDS,
        }

    def resolve_assertion(self, assertion: object) -> dict:
        """解析并校验会话断言，返回断言记录。

        Args:
            assertion: 待解析的断言字符串。

        Returns:
            断言记录字典（含 user_id、gitea_username 等）。

        Raises:
            ValueError: 断言格式不合法。
            PermissionError: 断言已过期、已撤销或签名密钥指纹不匹配。
        """
        value = _opaque(assertion, "assertion")
        record = self._store.get_sso_assertion(
            assertion_hash=_sha256(value),
            now=int(self._clock()),
        )
        if not record:
            raise PermissionError("SSO assertion is expired or revoked")
        if record.get("signing_key_fingerprint") != self._signing_key_fingerprint:
            raise PermissionError("SSO assertion is expired or revoked")
        return record

    def revoke_assertion_sessions(self, assertion: object) -> int:
        """按断言撤销对应用户的全部 SSO 会话（Gitea 登出场景）。

        Args:
            assertion: 当前会话的断言字符串。

        Returns:
            实际撤销的会话数量。

        Raises:
            PermissionError: 断言无效或已过期。
        """
        record = self.resolve_assertion(assertion)
        return self.revoke_user_sessions(
            record["user_id"],
            reason="gitea_logout",
        )

    def revoke_user_sessions(
        self,
        user_id: object,
        *,
        event_id: object | None = None,
        reason: object = "logout",
        occurred_at: object | None = None,
    ) -> int:
        """以单调水位幂等撤销一个 Panel 用户当前及更早签发的 SSO 会话。

        Args:
            user_id: Panel 用户主键（正整数）。
            event_id: 撤销事件 ID（规范 UUID），缺省自动生成。
            reason: 撤销原因，须在允许集合内。
            occurred_at: 事件发生时间（带时区），缺省取当前 UTC 时间。

        Returns:
            本次撤销影响的会话数量。

        Raises:
            ValueError: user_id、reason、event_id 或 occurred_at 非法。
        """
        if type(user_id) is not int:
            raise ValueError("user_id is invalid")
        normalized_reason = str(reason or "")
        if normalized_reason not in {"logout", "disable", "deleted", "password_reset", "gitea_logout"}:
            raise ValueError("revocation reason is invalid")
        normalized_event_id = _canonical_uuid(
            event_id if event_id is not None else str(uuid.uuid4())
        )
        normalized_occurred_at = (
            _utc_datetime(occurred_at)
            if occurred_at is not None
            else datetime.fromtimestamp(int(self._clock()), tz=timezone.utc)
        )
        return int(self._store.apply_sso_revocation(
            user_id=_positive_user_id(user_id),
            event_id=normalized_event_id,
            reason=normalized_reason,
            occurred_at=normalized_occurred_at,
        ))

    def _verify_ticket(self, ticket: object) -> dict:
        """验票据签名、受众、时效与全部 claim 字段。

        Args:
            ticket: 待验证的票据字符串。

        Returns:
            解析后的 claims 字典。

        Raises:
            PermissionError: 票据格式、签名、payload、claim 集合、
                受众、时效或字段值不合法。
        """
        text = str(ticket or "")
        if len(text) > 2048 or text.count(".") != 1:
            raise PermissionError("SSO ticket is invalid")
        encoded, encoded_signature = text.split(".", 1)
        try:
            signature = _b64decode(encoded_signature)
        except ValueError as exc:
            raise PermissionError("SSO ticket signature is invalid") from exc
        expected = hmac.new(
            self._secret,
            b"sm-gitea-sso-v1\0" + encoded.encode("ascii"),
            hashlib.sha256,
        ).digest()
        if not hmac.compare_digest(expected, signature):
            raise PermissionError("SSO ticket signature is invalid")
        try:
            claims = json.loads(_b64decode(encoded).decode("utf-8"))
        except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise PermissionError("SSO ticket payload is invalid") from exc
        if not isinstance(claims, dict) or set(claims) != {
            "aud", "exp", "iat", "nonce", "user_id", "username", "email", "next",
        }:
            raise PermissionError("SSO ticket claims are invalid")
        now = int(self._clock())
        if claims.get("aud") != AUDIENCE or int(claims.get("exp") or 0) <= now:
            raise PermissionError("SSO ticket audience or expiry is invalid")
        if int(claims.get("iat") or 0) > now + 5 or int(claims["exp"]) - int(claims["iat"]) != TICKET_TTL_SECONDS:
            raise PermissionError("SSO ticket lifetime is invalid")
        _positive_user_id(claims.get("user_id"))
        _username(claims.get("username"))
        _email(claims.get("email"))
        _next_path(claims.get("next"))
        _opaque(claims.get("nonce"), "nonce")
        return claims


def _b64encode(value: bytes) -> str:
    """Base64url 编码（去除尾部 ``=`` 填充）。

    Args:
        value: 待编码的字节串。

    Returns:
        无填充的 base64url 字符串。
    """
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _b64decode(value: str) -> bytes:
    """Base64url 解码（严格校验字符集）。

    Args:
        value: 待解码的 base64url 字符串。

    Returns:
        解码后的字节串。

    Raises:
        ValueError: 输入为空、含非法字符或解码失败。
    """
    text = str(value or "")
    if not text or not re.fullmatch(r"[A-Za-z0-9_-]+", text):
        raise ValueError("base64url is invalid")
    try:
        return base64.b64decode(text + "=" * (-len(text) % 4), altchars=b"-_", validate=True)
    except Exception as exc:
        raise ValueError("base64url is invalid") from exc


def _sha256(value: str) -> str:
    """计算字符串的 SHA-256 十六进制摘要。

    Args:
        value: 待摘要的字符串。

    Returns:
        64 位十六进制摘要字符串。
    """
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _opaque(value: object, field: str) -> str:
    """校验不透明令牌（nonce/assertion）的格式与长度。

    Args:
        value: 待校验的令牌原始值。
        field: 用于错误提示的字段名。

    Returns:
        合法的令牌字符串。

    Raises:
        ValueError: 长度不在 32~256 或含 base64url 之外的字符。
    """
    text = str(value or "")
    if len(text) < 32 or len(text) > 256 or not re.fullmatch(r"[A-Za-z0-9_-]+", text):
        raise ValueError(f"{field} is invalid")
    return text


def _positive_user_id(value: object) -> int:
    """校验并返回正整数用户 ID。

    Args:
        value: 待校验的原始值。

    Returns:
        正整数用户 ID。

    Raises:
        ValueError: 值为布尔、无法转整数或非正数。
    """
    if isinstance(value, bool):
        raise ValueError("user_id is invalid")
    try:
        user_id = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError("user_id is invalid") from exc
    if user_id <= 0:
        raise ValueError("user_id is invalid")
    return user_id


def _canonical_uuid(value: object) -> str:
    """校验并返回规范形式的 UUID 字符串。

    Args:
        value: 待校验的原始值。

    Returns:
        规范形式的 UUID 字符串。

    Raises:
        ValueError: 值不是字符串、无法解析或规范形式与原文不一致。
    """
    if type(value) is not str:
        raise ValueError("event_id is invalid")
    try:
        parsed = uuid.UUID(value)
    except (TypeError, ValueError, AttributeError) as exc:
        raise ValueError("event_id is invalid") from exc
    if str(parsed) != value:
        raise ValueError("event_id is invalid")
    return value


def _utc_datetime(value: object) -> datetime:
    """校验带时区的 datetime 并转换为 UTC。

    Args:
        value: 待校验的时间对象。

    Returns:
        转换到 UTC 的 ``datetime``。

    Raises:
        ValueError: 值不是 datetime 或缺失时区信息。
    """
    if not isinstance(value, datetime) or value.tzinfo is None:
        raise ValueError("occurred_at is invalid")
    return value.astimezone(timezone.utc)


def _username(value: object) -> str:
    """校验稳定的 Gitea 用户名格式。

    Args:
        value: 待校验的用户名原始值。

    Returns:
        符合 ``sm-u-<正整数>`` 格式的用户名。

    Raises:
        ValueError: 用户名不符合稳定格式。
    """
    text = str(value or "")
    if not _USERNAME.fullmatch(text):
        raise ValueError("gitea username is invalid")
    return text


def _email(value: object) -> str:
    """校验邮箱格式。

    Args:
        value: 待校验的邮箱原始值。

    Returns:
        去除首尾空白后的邮箱。

    Raises:
        ValueError: 邮箱超长、含多个 ``@`` 或空白字符。
    """
    text = str(value or "").strip()
    if len(text) > 254 or text.count("@") != 1 or any(char.isspace() for char in text):
        raise ValueError("email is invalid")
    return text


def _next_path(value: object) -> str:
    """校验登录跳转路径，防止开放重定向与 CRLF 注入。

    Args:
        value: 待校验的路径原始值，缺省为 ``/``。

    Returns:
        合法的站内相对路径。

    Raises:
        ValueError: 路径不以单个 ``/`` 开头、含 CR/LF 或超过 500 字符。
    """
    text = str(value or "/")
    if not text.startswith("/") or text.startswith("//") or "\r" in text or "\n" in text or len(text) > 500:
        raise ValueError("next_path is invalid")
    return text


__all__ = [
    "ASSERTION_TTL_SECONDS",
    "AUDIENCE",
    "GiteaSsoService",
    "TICKET_TTL_SECONDS",
]
