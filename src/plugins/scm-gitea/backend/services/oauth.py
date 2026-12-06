from __future__ import annotations

import base64
import hashlib
import secrets
from collections.abc import Callable, Mapping
from datetime import datetime, timedelta, timezone
from urllib.parse import urlencode, urlsplit

from .external_url import require_public_url_scheme
from src.plugin_sdk.time import parse_datetime_value


APPLICATION_NAME = "Tenon Workspace Git"
AUTHORIZATION_SCOPE = "write:repository"
AUTHORIZATION_TTL = timedelta(minutes=10)
REFRESH_TTL = timedelta(hours=24)


class SharedOAuthApplicationService:
    def __init__(
        self,
        *,
        client,
        get_client_id: Callable[[], str],
        resolve_client_secret: Callable[[], str],
        store_client_secret: Callable[[str], str],
        set_client_id: Callable[[str], object],
        callback_url: str,
    ) -> None:
        self._client = client
        self._get_client_id = get_client_id
        self._resolve_client_secret = resolve_client_secret
        self._store_client_secret = store_client_secret
        self._set_client_id = set_client_id
        self._callback_url = _external_url(callback_url, "OAuth callback URL")

    def ensure(self) -> dict[str, object]:
        applications = self._client.request(
            "GET",
            "/user/applications/oauth2",
            params={"page": 1, "limit": 50},
        )
        if not isinstance(applications, list):
            raise RuntimeError("Gitea OAuth application list is invalid")
        configured_client_id = str(self._get_client_id() or "").strip()
        matches = [
            item for item in applications
            if isinstance(item, Mapping)
            and (
                str(item.get("client_id") or "") == configured_client_id
                if configured_client_id
                else str(item.get("name") or "") == APPLICATION_NAME
            )
        ]
        if len(matches) > 1:
            raise RuntimeError("multiple Gitea OAuth applications match the shared client")

        existing = dict(matches[0]) if matches else None
        if existing and self._application_matches(existing):
            try:
                secret_available = bool(str(self._resolve_client_secret() or ""))
            except (KeyError, LookupError, RuntimeError, ValueError):
                secret_available = False
            if secret_available and str(existing.get("client_id") or "") == configured_client_id:
                return self._result(existing, created=False)

        payload = {
            "name": APPLICATION_NAME,
            "confidential_client": True,
            "skip_secondary_authorization": False,
            "redirect_uris": [self._callback_url],
        }
        if existing:
            application_id = _positive_int(existing.get("id"), "OAuth application id")
            application = self._client.request(
                "PATCH",
                f"/user/applications/oauth2/{application_id}",
                json=payload,
            )
            created = False
        else:
            application = self._client.request(
                "POST",
                "/user/applications/oauth2",
                json=payload,
            )
            created = True
        normalized = self._validate_created_application(application)
        secret_ref = str(self._store_client_secret(normalized["client_secret"]) or "")
        if not secret_ref:
            raise RuntimeError("Gitea OAuth client secret was not persisted")
        self._set_client_id(normalized["client_id"])
        return self._result(normalized, created=created)

    def _application_matches(self, application: Mapping[str, object]) -> bool:
        return (
            str(application.get("name") or "") == APPLICATION_NAME
            and application.get("confidential_client") is True
            and (
                application.get("skip_secondary_authorization") is False
                or application.get("skip_secondary_authorization") is None
            )
            and application.get("redirect_uris") == [self._callback_url]
        )

    def _validate_created_application(self, value: object) -> dict[str, object]:
        if not isinstance(value, Mapping):
            raise RuntimeError("Gitea OAuth application response is invalid")
        application = dict(value)
        client_id = str(application.get("client_id") or "").strip()
        client_secret = str(application.get("client_secret") or "")
        _positive_int(application.get("id"), "OAuth application id")
        if not client_id or len(client_id) > 255 or not client_secret:
            raise RuntimeError("Gitea OAuth application credentials are invalid")
        if not self._application_matches(application):
            raise RuntimeError("Gitea OAuth application configuration differs")
        application["client_id"] = client_id
        application["client_secret"] = client_secret
        return application

    @staticmethod
    def _result(application: Mapping[str, object], *, created: bool) -> dict[str, object]:
        return {
            "configured": True,
            "client_id": str(application.get("client_id") or ""),
            "application_id": _positive_int(application.get("id"), "OAuth application id"),
            "created": bool(created),
        }


class OAuthAuthorizationService:
    def __init__(
        self,
        *,
        store,
        client_id_provider: Callable[[], str],
        callback_url: str,
        public_url: str,
        store_pkce_secret: Callable[[str, str], str],
        resolve_secret: Callable[[str], str],
        store_refresh_secret: Callable[[str, str], str],
        delete_secret: Callable[[str], object],
        exchange_code: Callable[[Mapping[str, object]], Mapping[str, object]],
        now: Callable[[], datetime] | None = None,
        token_urlsafe: Callable[[int], str] | None = None,
    ) -> None:
        self._store = store
        self._client_id_provider = client_id_provider
        self._callback_url = _external_url(callback_url, "OAuth callback URL")
        self._public_url = _external_url(public_url, "Gitea public URL").rstrip("/")
        self._store_pkce_secret = store_pkce_secret
        self._resolve_secret = resolve_secret
        self._store_refresh_secret = store_refresh_secret
        self._delete_secret = delete_secret
        self._exchange_code = exchange_code
        self._now = now or (lambda: datetime.now(timezone.utc))
        self._token_urlsafe = token_urlsafe or secrets.token_urlsafe

    def begin(self, *, user_id: int) -> dict[str, object]:
        if isinstance(user_id, bool) or not isinstance(user_id, int) or user_id < 1:
            raise ValueError("user_id is invalid")
        now = _aware(self._now(), "now")
        existing = self._store.get_oauth_user_grant(user_id)
        if isinstance(existing, Mapping):
            active = self._active_grant(existing, now=now)
            if active is not None:
                return {
                    "authorized": True,
                    "user_id": user_id,
                    "scope": active[0],
                    "version": active[1],
                }
        client_id = self._client_id()
        state = str(self._token_urlsafe(32) or "")
        verifier = str(self._token_urlsafe(64) or "")
        if not 32 <= len(state) <= 256 or not 43 <= len(verifier) <= 128:
            raise RuntimeError("secure OAuth state generation failed")
        state_hash = hashlib.sha256(state.encode("utf-8")).hexdigest()
        verifier_ref = str(
            self._store_pkce_secret(f"state-{state_hash[:16]}", verifier) or ""
        )
        if not verifier_ref:
            raise RuntimeError("PKCE verifier was not persisted")
        try:
            persisted = self._store.create_oauth_authorization_state({
                "state_hash": state_hash,
                "user_id": user_id,
                "scope": AUTHORIZATION_SCOPE,
                "code_verifier_secret_ref": verifier_ref,
                "expires_at": now + AUTHORIZATION_TTL,
                "consumed_at": None,
            })
        except Exception:
            self._delete_secret(verifier_ref)
            raise
        if isinstance(persisted, Mapping):
            for old_ref in persisted.get("superseded_secret_refs") or []:
                old_ref = str(old_ref or "")
                if old_ref and old_ref != verifier_ref:
                    self._delete_secret(old_ref)
        challenge = base64.urlsafe_b64encode(
            hashlib.sha256(verifier.encode("ascii")).digest()
        ).rstrip(b"=").decode("ascii")
        query = urlencode({
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": self._callback_url,
            "state": state,
            "scope": AUTHORIZATION_SCOPE,
            "code_challenge_method": "S256",
            "code_challenge": challenge,
        })
        return {
            "authorized": False,
            "authorization_url": f"{self._public_url}/login/oauth/authorize?{query}",
            "expires_at": now + AUTHORIZATION_TTL,
            "code_challenge": challenge,
        }

    @staticmethod
    def _active_grant(
        grant: Mapping[str, object],
        *,
        now: datetime,
    ) -> tuple[str, int] | None:
        if str(grant.get("state") or "") != "active":
            return None
        scope = str(grant.get("scope") or "")
        if scope != AUTHORIZATION_SCOPE:
            return None
        try:
            expires_at = _aware(grant.get("expires_at"), "OAuth grant expiry")
            version = _positive_int(grant.get("version"), "OAuth grant version")
        except (RuntimeError, ValueError, TypeError):
            return None
        if expires_at <= now:
            return None
        return scope, version

    def complete(
        self,
        *,
        state: object,
        code: object = "",
        error: object = "",
    ) -> dict[str, object]:
        state_text = str(state or "")
        if not 32 <= len(state_text) <= 256:
            raise PermissionError("OAuth authorization state is invalid")
        state_hash = hashlib.sha256(state_text.encode("utf-8")).hexdigest()
        now = _aware(self._now(), "now")
        authorization = self._store.consume_oauth_authorization_state(
            state_hash,
            now=now,
        )
        if not isinstance(authorization, Mapping):
            raise PermissionError("OAuth authorization state is invalid")
        verifier_ref = str(authorization.get("code_verifier_secret_ref") or "")
        try:
            error_text = str(error or "")
            if error_text:
                if error_text not in {
                    "access_denied",
                    "invalid_request",
                    "invalid_scope",
                    "server_error",
                    "temporarily_unavailable",
                    "unauthorized_client",
                    "unsupported_response_type",
                }:
                    error_text = "oauth_error"
                raise PermissionError(f"Gitea OAuth authorization failed: {error_text}")
            code_text = str(code or "")
            if not code_text or len(code_text) > 1024:
                raise PermissionError("OAuth authorization code is invalid")
            verifier = str(self._resolve_secret(verifier_ref) or "")
            if not 43 <= len(verifier) <= 128:
                raise PermissionError("PKCE verifier is unavailable")
            token = _authorization_token_response(self._exchange_code({
                "grant_type": "authorization_code",
                "client_id": self._client_id(),
                "redirect_uri": self._callback_url,
                "code": code_text,
                "code_verifier": verifier,
            }))
            user_id = _positive_int(authorization.get("user_id"), "OAuth user id")
            current = self._store.get_oauth_user_grant(user_id)
            next_version = int((current or {}).get("version") or 0) + 1
            new_ref = str(
                self._store_refresh_secret(
                    f"user-{user_id}-v{next_version}",
                    token["refresh_token"],
                ) or ""
            )
            if not new_ref:
                raise RuntimeError("OAuth refresh token was not persisted")
            try:
                replaced = self._store.replace_oauth_user_grant({
                    "user_id": user_id,
                    "scope": str(authorization.get("scope") or ""),
                    "refresh_secret_ref": new_ref,
                    "state": "active",
                    "expires_at": now + REFRESH_TTL,
                })
            except Exception:
                self._delete_secret(new_ref)
                raise
            old_ref = str(replaced.get("old_refresh_secret_ref") or "")
            if old_ref and old_ref != new_ref:
                self._delete_secret(old_ref)
            grant = replaced.get("grant")
            if not isinstance(grant, Mapping):
                raise RuntimeError("OAuth user grant was not persisted")
            return {
                "authorized": True,
                "user_id": user_id,
                "scope": str(grant.get("scope") or ""),
                "version": _positive_int(grant.get("version"), "OAuth grant version"),
            }
        finally:
            if verifier_ref:
                self._delete_secret(verifier_ref)

    def _client_id(self) -> str:
        client_id = str(self._client_id_provider() or "").strip()
        if not client_id or len(client_id) > 255:
            raise RuntimeError("Gitea OAuth client is not configured")
        return client_id


def _authorization_token_response(value: object) -> dict[str, str]:
    if not isinstance(value, Mapping):
        raise RuntimeError("Gitea OAuth token response is invalid")
    access_token = str(value.get("access_token") or "")
    refresh_token = str(value.get("refresh_token") or "")
    token_type = str(value.get("token_type") or "").lower()
    expires_in = value.get("expires_in")
    if (
        not access_token
        or not refresh_token
        or token_type != "bearer"
        or isinstance(expires_in, bool)
        or not isinstance(expires_in, int)
        or expires_in != 600
    ):
        raise RuntimeError("Gitea OAuth token response violates the platform TTL contract")
    return {"access_token": access_token, "refresh_token": refresh_token}


def _external_url(value: object, field: str) -> str:
    raw = str(value or "")
    parsed = urlsplit(raw)
    if (
        not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.fragment
        or (parsed.path and not parsed.path.startswith("/"))
    ):
        raise ValueError(
            f"{field} must be an absolute public URL "
            f"(type={type(value).__name__}, scheme={parsed.scheme!r}, "
            f"host={parsed.hostname!r}, path={parsed.path!r})"
        )
    require_public_url_scheme(parsed, field=field)
    return raw


def _positive_int(value: object, field: str) -> int:
    if isinstance(value, bool):
        raise RuntimeError(f"{field} is invalid")
    try:
        result = int(value)
    except (TypeError, ValueError) as exc:
        raise RuntimeError(f"{field} is invalid") from exc
    if result < 1:
        raise RuntimeError(f"{field} is invalid")
    return result


def _aware(value: object, field: str) -> datetime:
    parsed = parse_datetime_value(value)
    if parsed is None:
        raise ValueError(f"{field} must be timezone-aware")
    return parsed.astimezone(timezone.utc)


__all__ = [
    "APPLICATION_NAME",
    "AUTHORIZATION_SCOPE",
    "OAuthAuthorizationService",
    "SharedOAuthApplicationService",
]
