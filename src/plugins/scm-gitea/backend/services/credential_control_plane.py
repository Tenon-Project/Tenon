"""凭据控制平面。

面向受信任调用插件的凭据签发与撤销入口：签发时校验仓库绑定归属、
OAuth grant 有效性与 scope，换取 access token 并轮换 refresh token；
撤销支持 outbox 异步与同步两条路径。
"""

from __future__ import annotations

import hashlib
import re
import time
import uuid
from collections.abc import Callable, Mapping
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Iterator

from src.plugin_sdk.cache_namespace import CacheKey
from src.plugin_sdk.time import parse_datetime_value

from ..serializers import stable_user_name


_CALLER_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,99}$")
_ALLOWED_SCOPES = frozenset({"read:repository", "write:repository"})
_REFRESH_LOCK_TTL_SECONDS = 30
_REFRESH_LOCK_WAIT_SECONDS = 5
_REFRESH_LOCK_RETRY_SECONDS = 0.05
# 签发与撤销请求的必填字段集合（未知字段一律拒绝）。
_ISSUE_FIELDS = frozenset({
    "actor",
    "project_id",
    "workspace_id",
    "repository_ids",
    "scope",
    "fencing_epoch",
})
_REVOKE_FIELDS = frozenset({
    "actor",
    "project_id",
    "workspace_id",
    "grant_id",
    "fencing_epoch",
    "reason",
})


class OAuthAuthorizationRequired(PermissionError):
    """用户尚未完成（或已过期的）Gitea OAuth 授权时抛出。"""

    pass


class CredentialControlPlane:
    """凭据控制平面：凭据签发、refresh 轮换与撤销的统一入口。"""

    def __init__(
        self,
        *,
        caller_plugin_id: str,
        store,
        resolve_secret: Callable[[str], str],
        store_secret: Callable[[str, str], str],
        delete_secret: Callable[[str], object],
        exchange_refresh: Callable[[str, str], Mapping[str, object]],
        refresh_lock=None,
        revoke_grant: Callable[..., Mapping[str, object]] | None = None,
        enqueue_revocation: Callable[..., object] | None = None,
        now: Callable[[], datetime] | None = None,
        audit: Callable[[int, str, str], object],
        access_ttl_seconds: int = 600,
    ) -> None:
        """初始化控制平面并校验调用方与 TTL 配置。

        Args:
            caller_plugin_id: 调用插件标识，不得为 ``system`` 或 ``scm-gitea``。
            store: 凭据/grant/仓库绑定存储仓储。
            resolve_secret: 按引用解析 secret 的回调。
            store_secret: 持久化 secret 的回调，返回引用。
            delete_secret: 删除 secret 的回调。
            exchange_refresh: 用 refresh token 换取新 token 的回调。
            refresh_lock: 可选的分布式锁，用于串行化 refresh 轮换。
            revoke_grant: 同步撤销回调（outbox 未启用时使用）。
            enqueue_revocation: 异步撤销入队回调（outbox 模式）。
            now: 当前时间提供函数，缺省返回 UTC 当前时间。
            audit: 审计回调，签名为 (user_id, 动作, 详情)。
            access_ttl_seconds: access token 存活秒数，必须为 600。

        Raises:
            PermissionError: 调用插件标识不可信。
            ValueError: access TTL 不等于 600 秒平台基线。
        """
        caller = str(caller_plugin_id or "").strip()
        if not _CALLER_RE.fullmatch(caller) or caller in {"system", "scm-gitea"}:
            raise PermissionError("trusted caller plugin is required")
        if isinstance(access_ttl_seconds, bool) or int(access_ttl_seconds) != 600:
            raise ValueError("OAuth access TTL must match the 600 second platform baseline")
        self._caller = caller
        self._store = store
        self._resolve_secret = resolve_secret
        self._store_secret = store_secret
        self._delete_secret = delete_secret
        self._exchange_refresh = exchange_refresh
        self._refresh_lock = refresh_lock
        self._revoke_grant = revoke_grant
        self._enqueue_revocation = enqueue_revocation
        self._now = now or (lambda: datetime.now(timezone.utc))
        self._audit = audit
        self._access_ttl_seconds = int(access_ttl_seconds)

    def issue(self, payload: object) -> dict[str, object]:
        """签发一条共享 OAuth 凭据（access token + grant 记录）。

        Args:
            payload: 签发请求，须恰含 actor/project_id/workspace_id/
                repository_ids/scope/fencing_epoch 六个字段。

        Returns:
            凭据信息字典，含 ``grant_id``、``username``、``password``
            （access token 明文，仅此一次返回）、``grant_kind``、
            ``scope``、``expires_at`` 与 ``residual_until``。

        Raises:
            ValueError: 请求字段非法、scope 不受支持、fencing_epoch
                非法或仓库 ID 列表非法。
            LookupError: 任一仓库绑定不可用或非 active。
            PermissionError: 仓库归属其他调用插件/项目，OAuth grant
                scope 不足或非法。
            OAuthAuthorizationRequired: 用户未完成 OAuth 授权、
                授权已过期或 refresh token 不可用。
            RuntimeError: 轮换后的 refresh token 未持久化、
                grant 未持久化或签发过程被并发占用。
        """
        data = _strict_object(payload, _ISSUE_FIELDS)
        user_id = _actor(data.get("actor"), self._caller)
        project_id = _uuid(data.get("project_id"), "project_id")
        workspace_id = _uuid(data.get("workspace_id"), "workspace_id")
        repository_ids = _repository_ids(data.get("repository_ids"))
        scope = str(data.get("scope") or "")
        if scope not in _ALLOWED_SCOPES:
            raise ValueError("scope is invalid")
        fencing_epoch = data.get("fencing_epoch")
        if isinstance(fencing_epoch, bool) or not isinstance(fencing_epoch, int) or fencing_epoch < 1:
            raise ValueError("fencing_epoch is invalid")

        for repository_id in repository_ids:
            binding = self._store.get_repository_binding(repository_id)
            if not binding or str(binding.get("state") or "") != "active":
                raise LookupError("repository binding is unavailable")
            if str(binding.get("owner_plugin_id") or "") != self._caller:
                raise PermissionError("repository belongs to another caller")
            if str(binding.get("project_id") or "") != project_id:
                raise PermissionError("repository belongs to another project")

        with self._hold_refresh_lock(user_id):
            oauth_grant = self._store.get_oauth_user_grant(user_id)
            now = _aware(self._now(), "now")
            if not oauth_grant or str(oauth_grant.get("state") or "") != "active":
                raise OAuthAuthorizationRequired("Gitea OAuth authorization is required")
            oauth_expiry = _aware(oauth_grant.get("expires_at"), "OAuth grant expiry")
            if oauth_expiry <= now:
                raise OAuthAuthorizationRequired("Gitea OAuth authorization has expired")
            granted_scope = str(oauth_grant.get("scope") or "")
            if scope == "write:repository" and granted_scope != "write:repository":
                raise PermissionError("OAuth grant scope is insufficient")
            if granted_scope not in _ALLOWED_SCOPES:
                raise PermissionError("OAuth grant scope is invalid")

            old_ref = str(oauth_grant.get("refresh_secret_ref") or "")
            refresh_token = str(self._resolve_secret(old_ref) or "")
            if not refresh_token:
                raise OAuthAuthorizationRequired("Gitea OAuth refresh token is unavailable")
            token_response = _token_response(
                self._exchange_refresh(refresh_token, scope),
                expected_ttl=self._access_ttl_seconds,
            )

            next_version = int(oauth_grant.get("version") or 0) + 1
            new_ref = str(
                self._store_secret(f"user-{user_id}-v{next_version}", token_response["refresh_token"])
                or ""
            )
            if not new_ref:
                raise RuntimeError("rotated refresh token was not persisted")
            try:
                rotated = self._store.rotate_oauth_user_grant(
                    user_id,
                    expected_version=next_version - 1,
                    changes={
                        "refresh_secret_ref": new_ref,
                        "version": next_version,
                        "expires_at": now + timedelta(hours=24),
                    },
                )
            except Exception:
                self._delete_secret(new_ref)
                raise
            self._delete_secret(old_ref)

            access_token = token_response["access_token"]
            digest = hashlib.sha256(access_token.encode("utf-8")).hexdigest()
            expires_at = now + timedelta(seconds=self._access_ttl_seconds)
            grant = self._store.create_credential_grant({
                "owner_plugin_id": self._caller,
                "workspace_id": workspace_id,
                "project_id": project_id,
                "user_id": user_id,
                "repository_ids_json": repository_ids,
                "grant_kind": "oauth_shared",
                "scope": scope,
                "token_hash": digest,
                "token_hash_prefix": digest[:16],
                "refresh_secret_ref": str(rotated.get("refresh_secret_ref") or new_ref),
                "oauth_application_id": None,
                "fencing_epoch": fencing_epoch,
                "expires_at": expires_at,
                "residual_until": None,
                "revoked_at": None,
                "revoke_reason": "",
            })
            grant_id = str(grant.get("id") or "")
            if not grant_id:
                raise RuntimeError("credential grant was not persisted")
            self._audit(
                user_id,
                "scm.gitea.credential.issue",
                f"workspace_id={workspace_id} grant_id={grant_id} token_hash_prefix={digest[:16]}",
            )
            return {
                "grant_id": grant_id,
                "username": stable_user_name(user_id),
                "password": access_token,
                "grant_kind": "oauth_shared",
                "scope": scope,
                "expires_at": expires_at,
                "residual_until": None,
            }

    @contextmanager
    def _hold_refresh_lock(self, user_id: int) -> Iterator[None]:
        """持有按用户维度的 refresh 轮换锁（未配置锁时直接放行）。

        Args:
            user_id: 用户主键，用于构造锁的 CacheKey。

        Yields:
            锁持有期间执行主体逻辑。

        Raises:
            RuntimeError: 在等待窗口内未能获得锁（签发并发冲突）。
        """
        if self._refresh_lock is None:
            yield
            return
        key = CacheKey({"user_id": user_id})
        deadline = time.monotonic() + _REFRESH_LOCK_WAIT_SECONDS
        acquired = False
        while not acquired:
            acquired = bool(self._refresh_lock.add(
                key=key,
                value="1",
                ttl_seconds=_REFRESH_LOCK_TTL_SECONDS,
            ))
            if acquired:
                break
            if time.monotonic() >= deadline:
                raise RuntimeError("OAuth credential issuance is busy")
            time.sleep(_REFRESH_LOCK_RETRY_SECONDS)
        try:
            yield
        finally:
            self._refresh_lock.delete(key=key)

    def revoke(self, payload: object) -> dict[str, object]:
        """撤销一条凭据 grant，支持 outbox 异步与同步两种路径。

        Args:
            payload: 撤销请求，须恰含 actor/project_id/workspace_id/
                grant_id/fencing_epoch/reason 六个字段。

        Returns:
            撤销结果字典，含 ``grant_id``、``revoked``、``revoked_at``
            与 ``residual_until``；grant 已撤销时幂等返回既有状态。

        Raises:
            ValueError: 请求字段非法、reason 非法、grant_kind 不支持
                或隔离授权缺少 oauth_application_id。
            LookupError: 凭据 grant 不可用。
            PermissionError: grant 归属其他调用插件/项目/工作区，
                或 fencing epoch 不一致。
            RuntimeError: 撤销服务不可用（同步与 outbox 均未配置）。
        """
        data = _strict_object(payload, _REVOKE_FIELDS)
        actor_user_id = _actor(data.get("actor"), self._caller)
        project_id = _uuid(data.get("project_id"), "project_id")
        workspace_id = _uuid(data.get("workspace_id"), "workspace_id")
        grant_id = _uuid(data.get("grant_id"), "grant_id")
        fencing_epoch = data.get("fencing_epoch")
        if isinstance(fencing_epoch, bool) or not isinstance(fencing_epoch, int) or fencing_epoch < 1:
            raise ValueError("fencing_epoch is invalid")
        reason = str(data.get("reason") or "").strip()
        if not reason or len(reason) > 120:
            raise ValueError("reason is invalid")
        grant = self._store.get_credential_grant(grant_id)
        if not grant:
            raise LookupError("credential grant is unavailable")
        if str(grant.get("owner_plugin_id") or "") != self._caller:
            raise PermissionError("credential grant belongs to another caller")
        if str(grant.get("project_id") or "") != project_id:
            raise PermissionError("credential grant belongs to another project")
        if str(grant.get("workspace_id") or "") != workspace_id:
            raise PermissionError("credential grant belongs to another workspace")
        if int(grant.get("fencing_epoch") or 0) != fencing_epoch:
            raise PermissionError("credential grant fencing epoch differs")
        if grant.get("revoked_at") is not None:
            return {
                "grant_id": grant_id,
                "revoked": True,
                "revoked_at": grant.get("revoked_at"),
                "residual_until": grant.get("residual_until"),
            }
        now = _aware(self._now(), "now")
        expires_at = _aware(grant.get("expires_at"), "credential expiry")
        grant_kind = str(grant.get("grant_kind") or "")
        oauth_application_id = grant.get("oauth_application_id")
        if self._enqueue_revocation is not None:
            # Outbox 模式：本地立即标记已撤销并计算 residual，外部 Gitea DELETE
            # 异步入队，Gitea 不可达时 bounded backoff 重试。
            if grant_kind == "oauth_shared":
                residual_until = max(expires_at, now)
            elif grant_kind == "oauth_isolated":
                if oauth_application_id is None:
                    raise ValueError(
                        "oauth_isolated grant requires oauth_application_id"
                    )
                residual_until = now
            else:
                raise ValueError("grant_kind is invalid")
            revoked = self._store.mark_grant_revoked(
                grant_id,
                revoked_at=now,
                residual_until=residual_until,
                revoke_reason=reason,
            )
            self._enqueue_revocation(
                grant_id=grant_id,
                owner_plugin_id=self._caller,
                project_id=project_id,
                workspace_id=workspace_id,
                grant_kind=grant_kind,
                oauth_application_id=oauth_application_id,
                expires_at=expires_at,
                reason=reason,
                now=now,
            )
            self._audit(
                actor_user_id,
                "scm.gitea.credential.revoke",
                f"workspace_id={workspace_id} grant_id={grant_id} reason={reason}",
            )
            return {
                "grant_id": grant_id,
                "revoked": True,
                "revoked_at": revoked.get("revoked_at"),
                "residual_until": revoked.get("residual_until"),
            }
        if self._revoke_grant is None:
            raise RuntimeError("credential revoke service is unavailable")
        revoked = self._revoke_grant(
            grant_id=grant_id,
            grant_kind=grant_kind,
            expires_at=expires_at,
            now=now,
            reason=reason,
            oauth_application_id=oauth_application_id,
        )
        self._audit(
            actor_user_id,
            "scm.gitea.credential.revoke",
            f"workspace_id={workspace_id} grant_id={grant_id} reason={reason}",
        )
        return {
            "grant_id": grant_id,
            "revoked": True,
            "revoked_at": revoked.get("revoked_at"),
            "residual_until": revoked.get("residual_until"),
        }


def _strict_object(value: object, allowed: frozenset[str] | set[str]) -> dict:
    """严格校验请求对象：拒绝未知字段并要求字段齐全。

    Args:
        value: 待校验的请求映射。
        allowed: 允许的字段集合。

    Returns:
        转换为普通字典的请求对象。

    Raises:
        ValueError: 值不是映射、含未知字段或缺少必填字段。
    """
    if not isinstance(value, Mapping):
        raise ValueError("payload must be an object")
    unknown = set(value) - set(allowed)
    if unknown:
        raise ValueError(f"unknown fields: {', '.join(sorted(str(item) for item in unknown))}")
    if set(value) != set(allowed):
        raise ValueError("required fields are missing")
    return dict(value)


def _actor(value: object, trusted_caller: str) -> int:
    """校验并提取操作者身份。

    Args:
        value: actor 映射，字段须为 user_id（可附 caller_plugin_id）。
        trusted_caller: 受信调用插件标识，用于比对声明的调用方。

    Returns:
        操作者用户主键（正整数）。

    Raises:
        ValueError: actor 不是映射、字段集合不符或 user_id 非法。
        PermissionError: 声明的 caller_plugin_id 与受信调用方不一致。
    """
    if not isinstance(value, Mapping):
        raise ValueError("actor must be an object")
    actor = dict(value)
    if set(actor) not in ({"user_id"}, {"user_id", "caller_plugin_id"}):
        raise ValueError("actor fields are invalid")
    claimed = str(actor.get("caller_plugin_id") or "")
    if claimed and claimed != trusted_caller:
        raise PermissionError("actor caller does not match trusted caller")
    user_id = actor.get("user_id")
    if isinstance(user_id, bool) or not isinstance(user_id, int) or user_id < 1:
        raise ValueError("actor.user_id is invalid")
    return user_id


def _uuid(value: object, field: str) -> str:
    """校验并返回规范形式的 UUID 字符串。

    Args:
        value: 待校验的原始值。
        field: 用于错误提示的字段名。

    Returns:
        规范形式的 UUID 字符串。

    Raises:
        ValueError: 值无法解析为 UUID 或未采用规范形式。
    """
    try:
        normalized = str(uuid.UUID(str(value)))
    except (AttributeError, TypeError, ValueError) as exc:
        raise ValueError(f"{field} must be a UUID") from exc
    if normalized != value:
        raise ValueError(f"{field} must be canonical")
    return normalized


def _repository_ids(value: object) -> list[str]:
    """校验仓库 ID 列表：1~16 个规范 UUID 且不重复。

    Args:
        value: 待校验的仓库 ID 列表。

    Returns:
        规范化的仓库 UUID 字符串列表。

    Raises:
        ValueError: 列表长度越界、含非法 UUID 或存在重复项。
    """
    if not isinstance(value, list) or not 1 <= len(value) <= 16:
        raise ValueError("repository_ids is invalid")
    result = [_uuid(item, "repository_ids item") for item in value]
    if len(set(result)) != len(result):
        raise ValueError("repository_ids is invalid")
    return result


def _aware(value: object, field: str) -> datetime:
    """解析时间值并转换为 UTC。

    Args:
        value: 待解析的时间原始值。
        field: 用于错误提示的字段名。

    Returns:
        转换到 UTC 的 ``datetime``。

    Raises:
        ValueError: 值无法解析为时间。
    """
    parsed = parse_datetime_value(value)
    if parsed is None:
        raise ValueError(f"{field} must be a datetime")
    return parsed.astimezone(timezone.utc)


def _token_response(value: object, *, expected_ttl: int) -> dict[str, object]:
    """校验 OAuth token 响应并提取标准字段。

    Args:
        value: token 端点返回的映射。
        expected_ttl: 平台基线要求的 expires_in 秒数。

    Returns:
        含 access_token/refresh_token/token_type/expires_in 的字典。

    Raises:
        ValueError: 响应不是映射、含未知字段、token 缺失、
            token_type 非 bearer 或 expires_in 不等于期望值。
    """
    allowed = {"access_token", "refresh_token", "token_type", "expires_in", "id_token"}
    if not isinstance(value, Mapping) or set(value) - allowed:
        raise ValueError("OAuth token response is invalid")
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
        or expires_in != expected_ttl
    ):
        raise ValueError("OAuth token response is invalid")
    return {
        "access_token": access_token,
        "refresh_token": refresh_token,
        "token_type": token_type,
        "expires_in": expires_in,
    }


__all__ = ["CredentialControlPlane", "OAuthAuthorizationRequired"]
