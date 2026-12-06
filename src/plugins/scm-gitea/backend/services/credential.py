from __future__ import annotations

from datetime import datetime

from ..client import GiteaApiError


class CredentialService:
    def __init__(self, *, client, store):
        self._client = client
        self._store = store

    def revoke(
        self,
        *,
        grant_id: object,
        grant_kind: str,
        expires_at: datetime,
        now: datetime,
        reason: str,
        oauth_application_id: int | None = None,
    ) -> dict:
        if not isinstance(expires_at, datetime) or not isinstance(now, datetime):
            raise ValueError("expires_at and now must be datetime values")
        if expires_at.tzinfo is None or now.tzinfo is None:
            raise ValueError("expires_at and now must be timezone-aware")
        if not str(reason or "").strip() or len(str(reason)) > 120:
            raise ValueError("revoke reason is invalid")

        if grant_kind == "oauth_shared":
            residual_until = max(expires_at, now)
        elif grant_kind == "oauth_isolated":
            if isinstance(oauth_application_id, bool):
                raise ValueError("oauth_application_id is invalid")
            try:
                application_id = int(oauth_application_id)
            except (TypeError, ValueError) as exc:
                raise ValueError("oauth_application_id is invalid") from exc
            if application_id <= 0:
                raise ValueError("oauth_application_id is invalid")
            try:
                self._client.request("DELETE", f"/user/applications/oauth2/{application_id}")
            except GiteaApiError as exc:
                if exc.status_code != 404:
                    raise
            residual_until = now
        else:
            raise ValueError("grant_kind is invalid")

        return self._store.mark_grant_revoked(
            str(grant_id),
            revoked_at=now,
            residual_until=residual_until,
            revoke_reason=str(reason),
        )


__all__ = ["CredentialService"]
