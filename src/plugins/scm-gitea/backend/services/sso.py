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


AUDIENCE = "gitea-sso"
TICKET_TTL_SECONDS = 60
ASSERTION_TTL_SECONDS = 7200
_USERNAME = re.compile(r"^sm-u-[1-9][0-9]{0,34}$")


class GiteaSsoService:
    def __init__(
        self,
        *,
        store,
        signing_secret: bytes | str,
        clock: Callable[[], int | float] = time.time,
        nonce_factory: Callable[[], str] | None = None,
        assertion_factory: Callable[[], str] | None = None,
    ):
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
        """以单调水位幂等撤销一个 Panel 用户当前及更早签发的 SSO 会话。"""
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
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _b64decode(value: str) -> bytes:
    text = str(value or "")
    if not text or not re.fullmatch(r"[A-Za-z0-9_-]+", text):
        raise ValueError("base64url is invalid")
    try:
        return base64.b64decode(text + "=" * (-len(text) % 4), altchars=b"-_", validate=True)
    except Exception as exc:
        raise ValueError("base64url is invalid") from exc


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _opaque(value: object, field: str) -> str:
    text = str(value or "")
    if len(text) < 32 or len(text) > 256 or not re.fullmatch(r"[A-Za-z0-9_-]+", text):
        raise ValueError(f"{field} is invalid")
    return text


def _positive_user_id(value: object) -> int:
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
    if not isinstance(value, datetime) or value.tzinfo is None:
        raise ValueError("occurred_at is invalid")
    return value.astimezone(timezone.utc)


def _username(value: object) -> str:
    text = str(value or "")
    if not _USERNAME.fullmatch(text):
        raise ValueError("gitea username is invalid")
    return text


def _email(value: object) -> str:
    text = str(value or "").strip()
    if len(text) > 254 or text.count("@") != 1 or any(char.isspace() for char in text):
        raise ValueError("email is invalid")
    return text


def _next_path(value: object) -> str:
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
