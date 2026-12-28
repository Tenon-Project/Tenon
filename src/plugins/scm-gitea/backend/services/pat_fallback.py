"""PAT fallback 服务与撤销 outbox worker。

PAT fallback：默认关闭，仅在 ``allow_pat_fallback=true``
且 OAuth2 不可用时启用。PAT 绑定 grant、10 分钟 TTL（600 秒）、由
worker 删除。worker 不健康时 fail-closed 不签发。
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from datetime import datetime, timedelta, timezone

from ..client import GiteaApiError
from ..serializers import stable_user_name

_PAT_FALLBACK_DEFAULT_TTL_SECONDS = 600
_PAT_FALLBACK_MAX_TTL_SECONDS = 600


class PatFallbackDisabled(PermissionError):
    """PAT fallback 未启用。"""


class PatFallbackService:
    """创建/撤销短期 Gitea PAT。"""

    def __init__(
        self,
        *,
        client,
        store,
        allow_fallback: bool = False,
        ttl_seconds: int = _PAT_FALLBACK_DEFAULT_TTL_SECONDS,
        now: Callable[[], datetime] | None = None,
    ) -> None:
        """初始化服务并校验 TTL 配置。

        Args:
            client: Gitea API 客户端。
            store: PAT grant 存储仓储。
            allow_fallback: 是否允许 PAT fallback，默认关闭。
            ttl_seconds: PAT 存活秒数，须在 1~600 之间。
            now: 当前时间提供函数，缺省返回 UTC 当前时间。

        Raises:
            ValueError: TTL 不是 1~600 范围内的整数。
        """
        self._client = client
        self._store = store
        self._allow_fallback = bool(allow_fallback)
        if (
            isinstance(ttl_seconds, bool)
            or not isinstance(ttl_seconds, int)
            or not 1 <= ttl_seconds <= _PAT_FALLBACK_MAX_TTL_SECONDS
        ):
            raise ValueError("PAT TTL must be between 1 and 600 seconds")
        self._ttl_seconds = ttl_seconds
        self._now = now or (lambda: datetime.now(timezone.utc))

    def issue(
        self,
        *,
        owner_plugin_id: str,
        workspace_id: str,
        project_id: str,
        user_id: int,
        repository_ids: tuple[str, ...],
        scope: str,
        fencing_epoch: int,
    ) -> dict[str, object]:
        """创建短期 PAT 并绑定 grant。

        Args:
            owner_plugin_id: 所属插件 ID。
            workspace_id: 工作区 UUID。
            project_id: 项目 UUID。
            user_id: 用户 ID。
            repository_ids: 仓库 ID 元组。
            scope: 权限范围（read:repository / write:repository）。
            fencing_epoch: 隔离代次（正整数）。

        Returns:
            grant 信息字典（含 password 即 PAT 明文，仅此一次返回）。

        Raises:
            PatFallbackDisabled: PAT fallback 未启用。
            ValueError: scope 非法、fencing_epoch 非法或当前时间无时区。
            RuntimeError: Gitea PAT 响应非法、未返回 token 或
                未返回可撤销的 token ID。
        """
        if not self._allow_fallback:
            raise PatFallbackDisabled("PAT fallback is not enabled")
        if scope not in {"read:repository", "write:repository"}:
            raise ValueError("PAT scope is invalid")
        if (
            isinstance(fencing_epoch, bool)
            or not isinstance(fencing_epoch, int)
            or fencing_epoch < 1
        ):
            raise ValueError("fencing_epoch is invalid")
        now = self._now()
        if now.tzinfo is None:
            raise ValueError("now must be timezone-aware")
        username = stable_user_name(user_id)
        token_name = f"sm-pat-{workspace_id}-{fencing_epoch}"
        # 调 Gitea API 创建短期 PAT。
        result = self._client.request(
            "POST",
            f"/users/{username}/tokens",
            json={
                "name": token_name,
                "scopes": [scope],
            },
        )
        if not isinstance(result, dict):
            raise RuntimeError("Gitea PAT response is invalid")
        access_token = str(result.get("sha1") or result.get("token") or "")
        if not access_token:
            raise RuntimeError("Gitea PAT response did not return a token")
        gitea_token_id = result.get("id")
        if type(gitea_token_id) is not int or gitea_token_id < 1:
            raise RuntimeError('Gitea PAT response did not return a revocable token ID')
        digest = hashlib.sha256(access_token.encode("utf-8")).hexdigest()
        expires_at = now + timedelta(seconds=self._ttl_seconds)
        grant = self._store.create_pat_grant({
            "owner_plugin_id": str(owner_plugin_id),
            "workspace_id": str(workspace_id),
            "project_id": str(project_id),
            "user_id": int(user_id),
            "repository_ids_json": list(repository_ids),
            "token_hash": digest,
            "token_hash_prefix": digest[:16],
            "gitea_token_id": gitea_token_id,
            "scope": str(scope),
            "fencing_epoch": int(fencing_epoch),
            "expires_at": expires_at,
            "residual_until": None,
            "revoked_at": None,
            "revoke_reason": "",
            "state": "active",
            "idempotency_key": f"pat-grant:{digest}",
        })
        return {
            "grant_id": str(grant["id"]),
            "username": username,
            "password": access_token,
            "grant_kind": "pat_fallback",
            "scope": str(scope),
            "expires_at": expires_at,
            "residual_until": None,
        }

    def revoke(
        self,
        *,
        gitea_username: str,
        gitea_token_id: int | None,
    ) -> None:
        """删除 Gitea PAT。404 容错（token 已不存在）。

        Args:
            gitea_username: Gitea 用户名。
            gitea_token_id: Gitea token ID（正整数）。

        Raises:
            ValueError: gitea_token_id 非法。
            GiteaApiError: 除 404 以外的删除失败。
        """
        if isinstance(gitea_token_id, bool) or not isinstance(gitea_token_id, int) or gitea_token_id <= 0:
            raise ValueError("gitea token id is invalid")
        try:
            self._client.request("DELETE", f"/users/{gitea_username}/tokens/{gitea_token_id}")
        except GiteaApiError as exc:
            if exc.status_code != 404:
                raise


class PatRevocationOutboxWorker:
    """处理 PAT 撤销 outbox 条目。"""

    def __init__(
        self,
        *,
        store,
        pat_service: PatFallbackService,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        """初始化 worker 依赖。

        Args:
            store: PAT 撤销 outbox 存储仓储。
            pat_service: PAT 服务，执行实际 token 删除。
            clock: 当前时间提供函数，缺省返回 UTC 当前时间。
        """
        self._store = store
        self._service = pat_service
        self._clock = clock or (lambda: datetime.now(timezone.utc))

    def process_one(self) -> dict[str, object]:
        """处理一条 outbox 条目。

        Returns:
            处理结果字典，``status`` 取 completed/retry/idle。
        """
        now = self._clock()
        item = self._store.claim_pat_revocation(now)
        if not item:
            return {"status": "idle"}
        outbox_id = str(item["id"])
        try:
            self._service.revoke(
                gitea_username=str(item["gitea_username"]),
                gitea_token_id=item.get("gitea_token_id"),
            )
        except GiteaApiError as exc:
            if exc.status_code == 404:
                self._store.complete_pat_revocation(outbox_id, now)
                return {"status": "completed", "outbox_id": outbox_id}
            self._fail_with_backoff(outbox_id, now, item)
            return {"status": "retry", "outbox_id": outbox_id}
        except Exception:
            self._fail_with_backoff(outbox_id, now, item)
            return {"status": "retry", "outbox_id": outbox_id}
        self._store.complete_pat_revocation(outbox_id, now)
        return {"status": "completed", "outbox_id": outbox_id}

    def _fail_with_backoff(self, outbox_id: str, now: datetime, item: dict[str, object]) -> None:
        """按 bounded exponential backoff 调度重试。"""
        attempts = max(1, int(item.get("attempts") or 1))
        delay_seconds = min(300, 5 * (2 ** min(attempts - 1, 10)))
        available_at = now + timedelta(seconds=delay_seconds)
        self._store.fail_pat_revocation(outbox_id, "upstream_error", available_at)


__all__ = [
    "PatFallbackDisabled",
    "PatFallbackService",
    "PatRevocationOutboxWorker",
]
