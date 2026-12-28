"""凭据撤销 outbox 服务与 worker。

把凭据撤销的外部副作用（Gitea API DELETE）从同步调用改为异步 outbox
重试。``CredentialControlPlane.revoke`` 先在本地标记 grant 已撤销
（``mark_grant_revoked``），再入队 outbox；worker 异步调
``CredentialService.revoke`` 执行 Gitea DELETE，失败时 bounded backoff 重试。
"""

from __future__ import annotations

import uuid
from collections.abc import Callable
from datetime import datetime, timedelta, timezone

from ..client import GiteaApiError


class CredentialRevocationOutboxService:
    """入队凭据撤销任务。"""

    def __init__(self, *, store) -> None:
        """初始化服务。

        Args:
            store: outbox 存储仓储，提供撤销任务的入队接口。
        """
        self._store = store

    def enqueue(
        self,
        *,
        grant_id: str,
        owner_plugin_id: str,
        project_id: str,
        workspace_id: str,
        grant_kind: str,
        oauth_application_id: int | None,
        expires_at: datetime,
        reason: str,
        now: datetime,
    ) -> dict[str, object]:
        """入队一条凭据撤销任务。

        Args:
            grant_id: 凭据 grant UUID。
            owner_plugin_id: 所属插件 ID。
            project_id: 项目 UUID。
            workspace_id: 工作区 UUID。
            grant_kind: grant 类型（oauth_shared/oauth_isolated）。
            oauth_application_id: OAuth Application ID（isolated 时必填）。
            expires_at: grant 过期时间（须带时区）。
            reason: 撤销原因，非空且不超过 120 字符。
            now: 当前时间（须带时区）。

        Returns:
            入队后的 outbox 记录。

        Raises:
            ValueError: 时间参数缺失时区或撤销原因非法。
        """
        if not isinstance(expires_at, datetime) or not isinstance(now, datetime):
            raise ValueError("expires_at and now must be datetime values")
        if expires_at.tzinfo is None or now.tzinfo is None:
            raise ValueError("expires_at and now must be timezone-aware")
        if not str(reason or "").strip() or len(str(reason)) > 120:
            raise ValueError("revoke reason is invalid")
        return self._store.enqueue_credential_revocation({
            "grant_id": str(grant_id),
            "owner_plugin_id": str(owner_plugin_id),
            "project_id": str(project_id),
            "workspace_id": str(workspace_id),
            "grant_kind": str(grant_kind),
            "oauth_application_id": oauth_application_id,
            "expires_at": expires_at,
            "reason": str(reason),
            "idempotency_key": f"credential-revoke:{grant_id}:{reason}",
            "available_at": now,
        })


class CredentialRevocationOutboxWorker:
    """处理凭据撤销 outbox 条目。

    调 ``CredentialService.revoke`` 执行 Gitea DELETE；404 容错（grant
    已不存在）；其他失败 bounded backoff 重试。
    """

    def __init__(
        self,
        *,
        store,
        revoke_grant: Callable[..., dict[str, object]],
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        """初始化 worker 依赖。

        Args:
            store: outbox 存储仓储，提供认领、完成与失败回写接口。
            revoke_grant: 实际执行撤销的回调，对应 ``CredentialService.revoke``。
            clock: 当前时间提供函数，缺省返回 UTC 当前时间。
        """
        self._store = store
        self._revoke_grant = revoke_grant
        self._clock = clock or (lambda: datetime.now(timezone.utc))

    def process_one(self) -> dict[str, object]:
        """处理一条 outbox 条目。

        Returns:
            处理结果字典，``status`` 取 completed/retry/idle；
            非 idle 时附带 ``outbox_id``。
        """
        now = self._clock()
        item = self._store.claim_credential_revocation(now)
        if not item:
            return {"status": "idle"}
        outbox_id = str(item["id"])
        try:
            self._revoke_grant(
                grant_id=item["grant_id"],
                grant_kind=str(item["grant_kind"]),
                expires_at=item["expires_at"],
                now=now,
                reason=str(item["reason"]),
                oauth_application_id=item.get("oauth_application_id"),
            )
        except GiteaApiError as exc:
            if exc.status_code == 404:
                self._store.complete_credential_revocation(outbox_id, now)
                return {"status": "completed", "outbox_id": outbox_id}
            self._fail_with_backoff(outbox_id, now, item)
            return {"status": "retry", "outbox_id": outbox_id}
        except Exception:
            self._fail_with_backoff(outbox_id, now, item)
            return {"status": "retry", "outbox_id": outbox_id}
        self._store.complete_credential_revocation(outbox_id, now)
        return {"status": "completed", "outbox_id": outbox_id}

    def _fail_with_backoff(self, outbox_id: str, now: datetime, item: dict[str, object]) -> None:
        """按 bounded exponential backoff 调度重试。"""
        attempts = max(1, int(item.get("attempts") or 1))
        delay_seconds = min(300, 5 * (2 ** min(attempts - 1, 10)))
        available_at = now + timedelta(seconds=delay_seconds)
        self._store.fail_credential_revocation(outbox_id, "upstream_error", available_at)


__all__ = [
    "CredentialRevocationOutboxService",
    "CredentialRevocationOutboxWorker",
]
