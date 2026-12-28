"""凭据撤销服务。

处理 OAuth 授权（共享/隔离两种形态）的撤销：隔离授权需删除对应的
OAuth 应用，随后在本地标记授权为已撤销并记录残留有效期。
"""

from __future__ import annotations

from datetime import datetime

from ..client import GiteaApiError


class CredentialService:
    """凭据撤销服务：协调 Gitea API 与本地存储完成授权撤销。"""

    def __init__(self, *, client, store):
        """初始化服务依赖。

        Args:
            client: Gitea API 客户端，用于删除隔离 OAuth 应用。
            store: 凭据存储仓储，提供 ``mark_grant_revoked``。
        """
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
        """撤销一条凭据授权并在本地标记撤销状态。

        Args:
            grant_id: 授权记录标识。
            grant_kind: 授权类型，取 ``oauth_shared`` 或 ``oauth_isolated``。
            expires_at: 授权过期时间（须带时区）。
            now: 当前时间（须带时区）。
            reason: 撤销原因，非空且不超过 120 字符。
            oauth_application_id: 隔离授权对应的 OAuth 应用 ID，
                ``grant_kind`` 为 ``oauth_isolated`` 时必填。

        Returns:
            本地标记撤销后的授权记录字典。

        Raises:
            ValueError: 时间参数缺失时区、原因非法、grant_kind 不支持
                或 oauth_application_id 非法。
        """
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
