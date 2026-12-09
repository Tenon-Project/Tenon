"""Dataset Git push 的 Grant、回执、进度与并发锁。

只使用 Django cache（生产为 Redis）。Token 明文只在签发响应中出现一次，缓存
中保存的是 ``sha256(token)``；Grant 绑定插件、最终用户、仓库路径与对象 key。
"""
from __future__ import annotations

import hashlib
import re
import secrets
import time
import uuid
from collections.abc import Mapping
from dataclasses import dataclass

from django.core.cache import cache

from src.apps.plugin.core.git_push_gateway.config import (
    DEFAULT_MAX_BUNDLE_BYTES,
    NAMESPACE_RE,
    REPO_RE,
    RESOURCE_RE,
    TOKEN_RE,
)
from src.util.cache_keys import (
    CACHE_PREFIX_GIT_PUSH_ACTIVE,
    CACHE_PREFIX_GIT_PUSH_GRANT,
    CACHE_PREFIX_GIT_PUSH_LOCK,
    CACHE_PREFIX_GIT_PUSH_PROGRESS,
    CACHE_PREFIX_GIT_PUSH_RECEIPT,
    CACHE_PREFIX_GIT_PUSH_SESSION,
    CACHE_PREFIX_GIT_PUSH_TOKEN,
    CACHE_TTL_GIT_PUSH_GRANT,
    CACHE_TTL_GIT_PUSH_LOCK,
    CACHE_TTL_GIT_PUSH_PROGRESS,
    CACHE_TTL_GIT_PUSH_RECEIPT,
    CACHE_TTL_GIT_PUSH_SESSION,
)

#: 插件 ID 与对象存储命名空间一致。
_PLUGIN_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,79}$")
_MAX_SCOPE_ENTRIES = 16
_MAX_SCOPE_KEY_LENGTH = 64
_MAX_SCOPE_VALUE_LENGTH = 200
_MAX_OBJECT_KEY_LENGTH = 500


@dataclass(frozen=True, slots=True)
class GitPushGrant:
    """一条短期 Git 推送授权。

    Attributes:
        grant_id: 内部授权 ID（非密钥）。
        token_hash: Token 的 SHA-256，用于吊销时删除索引；不可反向还原 Token。
        plugin_id: 签发插件。
        actor_user_id: 触发签发的最终用户。
        namespace: 仓库命名空间（数据集为 ``datasets``）。
        resource_id: 资源 ID（数据集 UUID）。
        repo: 仓库/版本名。
        relative_object_key: 插件命名空间内的对象 key。
        storage_object_key: 完整对象 key（``plugin/<plugin_id>/...``）。
        max_bytes: 本次推送允许的最大 bundle 字节数。
        scope: 业务作用域，仅用于审计与展示。
        expires_at: 过期时间（Unix 秒）。
        created_at: 签发时间（Unix 秒）。
    """

    grant_id: str
    token_hash: str
    plugin_id: str
    actor_user_id: int
    namespace: str
    resource_id: str
    repo: str
    relative_object_key: str
    storage_object_key: str
    max_bytes: int
    scope: tuple[tuple[str, str], ...]
    expires_at: int
    created_at: int

    def to_payload(self) -> dict[str, object]:
        """序列化为可写入 Django cache 的纯 Python 字典。"""
        return {
            "grant_id": self.grant_id,
            "token_hash": self.token_hash,
            "plugin_id": self.plugin_id,
            "actor_user_id": self.actor_user_id,
            "namespace": self.namespace,
            "resource_id": self.resource_id,
            "repo": self.repo,
            "relative_object_key": self.relative_object_key,
            "storage_object_key": self.storage_object_key,
            "max_bytes": self.max_bytes,
            "scope": [[key, value] for key, value in self.scope],
            "expires_at": self.expires_at,
            "created_at": self.created_at,
        }

    @classmethod
    def from_payload(cls, payload: object) -> "GitPushGrant | None":
        """从缓存值还原 Grant；字段类型/边界不符时返回 ``None``。"""
        if type(payload) is not dict:
            return None
        values = (
            payload.get("grant_id"),
            payload.get("token_hash"),
            payload.get("plugin_id"),
            payload.get("namespace"),
            payload.get("resource_id"),
            payload.get("repo"),
            payload.get("relative_object_key"),
            payload.get("storage_object_key"),
        )
        if not all(isinstance(value, str) and value for value in values):
            return None
        actor_user_id = payload.get("actor_user_id")
        max_bytes = payload.get("max_bytes")
        expires_at = payload.get("expires_at")
        created_at = payload.get("created_at")
        if type(actor_user_id) is not int or actor_user_id <= 0:
            return None
        if type(max_bytes) is not int or not 1 <= max_bytes <= DEFAULT_MAX_BUNDLE_BYTES:
            return None
        if type(expires_at) is not int or type(created_at) is not int:
            return None
        scope = payload.get("scope")
        if type(scope) is not list:
            return None
        normalized_scope: list[tuple[str, str]] = []
        for item in scope:
            if type(item) is not list or len(item) != 2:
                return None
            key, value = item
            if type(key) is not str or type(value) is not str:
                return None
            normalized_scope.append((key, value))
        return cls(
            grant_id=values[0],
            token_hash=values[1],
            plugin_id=values[2],
            namespace=values[3],
            resource_id=values[4],
            repo=values[5],
            relative_object_key=values[6],
            storage_object_key=values[7],
            actor_user_id=actor_user_id,
            max_bytes=max_bytes,
            scope=tuple(normalized_scope),
            expires_at=expires_at,
            created_at=created_at,
        )


@dataclass(frozen=True, slots=True)
class GitPushReceipt:
    """一次成功 push 的持久回执（Redis，24h）。

    Attributes:
        grant_id: 产生该回执的 Grant。
        plugin_id: 插件 ID。
        actor_user_id: 实际推送用户。
        namespace: 仓库命名空间。
        resource_id: 资源 ID。
        repo: 仓库/版本名。
        relative_object_key: 插件命名空间内对象 key。
        storage_object_key: 完整对象 key。
        ref: 推送的 Git ref。
        commit: 新 commit SHA。
        size_bytes: bundle 字节数。
        bundle_sha256: bundle SHA-256（作为 DatasetVersion.content_hash）。
        uploaded_at: 上传完成时间（Unix 秒）。
    """

    grant_id: str
    plugin_id: str
    actor_user_id: int
    namespace: str
    resource_id: str
    repo: str
    relative_object_key: str
    storage_object_key: str
    ref: str
    commit: str
    size_bytes: int
    bundle_sha256: str
    uploaded_at: int

    def to_payload(self) -> dict[str, object]:
        """序列化为缓存字典。"""
        return {
            "grant_id": self.grant_id,
            "plugin_id": self.plugin_id,
            "actor_user_id": self.actor_user_id,
            "namespace": self.namespace,
            "resource_id": self.resource_id,
            "repo": self.repo,
            "relative_object_key": self.relative_object_key,
            "storage_object_key": self.storage_object_key,
            "ref": self.ref,
            "commit": self.commit,
            "size_bytes": self.size_bytes,
            "bundle_sha256": self.bundle_sha256,
            "uploaded_at": self.uploaded_at,
        }

    def to_public_dict(self) -> dict[str, object]:
        """返回可下发给控制面的脱敏字段（不含完整对象 key）。"""
        return {
            "relative_object_key": self.relative_object_key,
            "ref": self.ref,
            "commit": self.commit,
            "size_bytes": self.size_bytes,
            "bundle_sha256": self.bundle_sha256,
            "uploaded_at": self.uploaded_at,
        }

    @classmethod
    def from_payload(cls, payload: object) -> "GitPushReceipt | None":
        """从缓存值还原回执；字段不符时返回 ``None``。"""
        if type(payload) is not dict:
            return None
        values = (
            payload.get("grant_id"),
            payload.get("plugin_id"),
            payload.get("namespace"),
            payload.get("resource_id"),
            payload.get("repo"),
            payload.get("relative_object_key"),
            payload.get("storage_object_key"),
            payload.get("ref"),
            payload.get("commit"),
            payload.get("bundle_sha256"),
        )
        if not all(isinstance(value, str) and value for value in values):
            return None
        actor_user_id = payload.get("actor_user_id")
        size_bytes = payload.get("size_bytes")
        uploaded_at = payload.get("uploaded_at")
        if type(actor_user_id) is not int or actor_user_id <= 0:
            return None
        if type(size_bytes) is not int or size_bytes <= 0:
            return None
        if type(uploaded_at) is not int:
            return None
        return cls(
            grant_id=values[0],
            plugin_id=values[1],
            namespace=values[2],
            resource_id=values[3],
            repo=values[4],
            relative_object_key=values[5],
            storage_object_key=values[6],
            ref=values[7],
            commit=values[8],
            bundle_sha256=values[9],
            actor_user_id=actor_user_id,
            size_bytes=size_bytes,
            uploaded_at=uploaded_at,
        )


@dataclass(frozen=True, slots=True)
class IssueGrantRequest:
    """签发 Git 推送 Grant 的宿主内部请求。"""

    plugin_id: str
    actor_user_id: int
    namespace: str
    resource_id: str
    repo: str
    relative_object_key: str
    storage_object_key: str
    max_bytes: int
    scope: Mapping[str, str] | tuple[tuple[str, str], ...]

    def __post_init__(self) -> None:
        """校验路径、对象 key、配额与作用域边界。"""
        if not _PLUGIN_ID_RE.fullmatch(str(self.plugin_id or "")):
            raise ValueError("插件 ID 非法")
        if type(self.actor_user_id) is not int or self.actor_user_id <= 0:
            raise ValueError("Git 推送必须绑定有效最终用户")
        if not NAMESPACE_RE.fullmatch(str(self.namespace or "")):
            raise ValueError("namespace 非法")
        if not RESOURCE_RE.fullmatch(str(self.resource_id or "")):
            raise ValueError("resource_id 非法")
        if not REPO_RE.fullmatch(str(self.repo or "")):
            raise ValueError("repo 非法")
        relative = _normalize_relative_key(self.relative_object_key)
        suffix = f"plugin/{self.plugin_id}/"
        if not self.storage_object_key.startswith(suffix):
            raise ValueError("对象 key 不属于当前插件命名空间")
        storage = _normalize_storage_key(self.storage_object_key, suffix)
        if relative != storage[len(suffix):]:
            raise ValueError("相对对象 key 与完整对象 key 不一致")
        if type(self.max_bytes) is not int or not 1 <= self.max_bytes <= DEFAULT_MAX_BUNDLE_BYTES:
            raise ValueError("max_bytes 必须在 1..1GiB 之间")
        _normalize_scope(self.scope)

    def frozen_scope(self) -> tuple[tuple[str, str], ...]:
        """返回归一化后的不可变作用域。"""
        return _normalize_scope(self.scope)


@dataclass(frozen=True, slots=True)
class IssuedGrant:
    """签发结果：Token 明文只在此处返回一次。"""

    token: str
    grant: GitPushGrant


def _normalize_relative_key(value: object) -> str:
    """校验插件命名空间内的相对对象 key。"""
    raw = str(value or "").strip()
    if not raw or len(raw) > _MAX_OBJECT_KEY_LENGTH:
        raise ValueError("对象 key 长度非法")
    if raw.startswith("/") or raw.startswith("plugin/") or "\\" in raw or "\x00" in raw:
        raise ValueError("对象 key 含非法前缀或字符")
    if any(part in ("", ".", "..") for part in raw.split("/")):
        raise ValueError("对象 key 含非法路径片段")
    return raw


def _normalize_storage_key(value: object, suffix: str) -> str:
    """校验完整对象 key 必须落在插件命名空间内。"""
    raw = str(value or "").strip()
    if not raw.startswith(suffix) or "\\" in raw or "\x00" in raw:
        raise ValueError("完整对象 key 非法")
    if any(part in ("", ".", "..") for part in raw.split("/")):
        raise ValueError("完整对象 key 含非法路径片段")
    return raw


def _normalize_scope(value: object) -> tuple[tuple[str, str], ...]:
    """把作用域收敛为有序的不可变键值对。"""
    entries = value.items() if isinstance(value, Mapping) else value
    if not isinstance(entries, (list, tuple)) and not isinstance(value, Mapping):
        raise ValueError("scope 必须是映射或键值序列")
    normalized: list[tuple[str, str]] = []
    for entry in tuple(entries):
        if type(entry) not in (list, tuple) or len(entry) != 2:
            raise ValueError("scope 元素必须是 (key, value)")
        key = str(entry[0] or "").strip()
        item = str(entry[1] or "").strip()
        if not key or not item or len(key) > _MAX_SCOPE_KEY_LENGTH or len(item) > _MAX_SCOPE_VALUE_LENGTH:
            raise ValueError("scope 字段非法")
        normalized.append((key, item))
    if len(normalized) > _MAX_SCOPE_ENTRIES:
        raise ValueError("scope 字段过多")
    return tuple(sorted(normalized))


def _digest(*parts: object) -> str:
    """计算缓存键的稳定摘要，避免把长/非法字符直接拼进 key。"""
    raw = "\x00".join(str(part) for part in parts).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _token_hash(token: str) -> str:
    """计算 Token 的 SHA-256。"""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def token_cache_key(token_hash: str) -> str:
    """Token 摘要 → Grant ID 的缓存键。"""
    return f"{CACHE_PREFIX_GIT_PUSH_TOKEN}{token_hash}"


def grant_cache_key(grant_id: str) -> str:
    """Grant ID → Grant 记录的缓存键。"""
    return f"{CACHE_PREFIX_GIT_PUSH_GRANT}{grant_id}"


def active_cache_key(
    plugin_id: str,
    actor_user_id: int,
    namespace: str,
    resource_id: str,
    repo: str,
) -> str:
    """同 actor + 同仓库的活跃 Grant 索引键。"""
    return f"{CACHE_PREFIX_GIT_PUSH_ACTIVE}{_digest(plugin_id, actor_user_id, namespace, resource_id, repo)}"


def receipt_cache_key(plugin_id: str, namespace: str, resource_id: str, repo: str) -> str:
    """仓库作用域的推送回执键。"""
    return f"{CACHE_PREFIX_GIT_PUSH_RECEIPT}{_digest(plugin_id, namespace, resource_id, repo)}"


def progress_cache_key(grant_id: str) -> str:
    """Grant 的已接收字节数键。"""
    return f"{CACHE_PREFIX_GIT_PUSH_PROGRESS}{grant_id}"


def lock_cache_key(plugin_id: str, namespace: str, resource_id: str, repo: str) -> str:
    """仓库作用域的并发推送锁键。"""
    return f"{CACHE_PREFIX_GIT_PUSH_LOCK}{_digest(plugin_id, namespace, resource_id, repo)}"


def session_cache_key(grant_id: str) -> str:
    """推送心跳键；进程存活期间定期刷新，崩溃后自动过期。"""
    return f"{CACHE_PREFIX_GIT_PUSH_SESSION}{grant_id}"


def touch_session(grant: GitPushGrant) -> None:
    """刷新当前 Grant 的推送心跳，避免长上传被误判为陈旧锁。"""
    cache.set(session_cache_key(grant.grant_id), grant.grant_id, timeout=CACHE_TTL_GIT_PUSH_SESSION)


def issue_grant(request: IssueGrantRequest, *, ttl_seconds: int | None = None) -> IssuedGrant:
    """签发一条 Grant，并使同一 actor + 同仓库的旧 Grant 立即失效。

    Args:
        request: 已校验的签发请求。
        ttl_seconds: 有效期；缺省 15 分钟，允许范围 60..1800 秒。

    Returns:
        含 Token 明文与 Grant 记录的签发结果。

    Raises:
        ValueError: TTL 非法。
    """
    ttl = CACHE_TTL_GIT_PUSH_GRANT if ttl_seconds is None else int(ttl_seconds)
    if not 60 <= ttl <= CACHE_TTL_GIT_PUSH_GRANT:
        raise ValueError("Git 推送 Token 有效期必须在 60..900 秒之间")
    old_id = cache.get(active_cache_key(
        request.plugin_id,
        request.actor_user_id,
        request.namespace,
        request.resource_id,
        request.repo,
    ))
    if isinstance(old_id, str) and old_id:
        old = get_grant(old_id)
        if old is not None:
            revoke_grant(old)

    token = secrets.token_urlsafe(32)
    token_hash = _token_hash(token)
    now = int(time.time())
    grant = GitPushGrant(
        grant_id=uuid.uuid4().hex,
        token_hash=token_hash,
        plugin_id=request.plugin_id,
        actor_user_id=request.actor_user_id,
        namespace=request.namespace,
        resource_id=request.resource_id,
        repo=request.repo,
        relative_object_key=request.relative_object_key,
        storage_object_key=request.storage_object_key,
        max_bytes=request.max_bytes,
        scope=request.frozen_scope(),
        expires_at=now + ttl,
        created_at=now,
    )
    cache.set(token_cache_key(token_hash), grant.grant_id, timeout=ttl)
    cache.set(grant_cache_key(grant.grant_id), grant.to_payload(), timeout=ttl)
    cache.set(
        active_cache_key(
            request.plugin_id,
            request.actor_user_id,
            request.namespace,
            request.resource_id,
            request.repo,
        ),
        grant.grant_id,
        timeout=ttl,
    )
    return IssuedGrant(token=token, grant=grant)


def get_grant(grant_id: str) -> GitPushGrant | None:
    """按 Grant ID 读取记录；不存在或字段非法返回 ``None``。"""
    if not grant_id:
        return None
    return GitPushGrant.from_payload(cache.get(grant_cache_key(grant_id)))


def resolve_token(token: str) -> GitPushGrant | None:
    """按 Token 明文解析 Grant；未命中、过期或非法均返回 ``None``。

    调用方统一按 401 处理，不区分「Token 不存在」与「Token 过期」。
    """
    if type(token) is not str or not TOKEN_RE.fullmatch(token):
        return None
    token_hash = _token_hash(token)
    grant_id = cache.get(token_cache_key(token_hash))
    if not isinstance(grant_id, str) or not grant_id:
        return None
    grant = get_grant(grant_id)
    if grant is None:
        cache.delete(token_cache_key(token_hash))
        return None
    if grant.expires_at <= int(time.time()):
        revoke_grant(grant)
        return None
    return grant


def revoke_grant(grant: GitPushGrant) -> None:
    """吊销 Grant 及其 Token 索引、进度与活跃索引；保留已成功回执。"""
    cache.delete(grant_cache_key(grant.grant_id))
    cache.delete(token_cache_key(grant.token_hash))
    cache.delete(progress_cache_key(grant.grant_id))
    active_key = active_cache_key(
        grant.plugin_id,
        grant.actor_user_id,
        grant.namespace,
        grant.resource_id,
        grant.repo,
    )
    if cache.get(active_key) == grant.grant_id:
        cache.delete(active_key)


def record_progress(grant: GitPushGrant, received_bytes: int) -> None:
    """更新当前 Grant 的已接收字节数与推送心跳。"""
    cache.set(
        progress_cache_key(grant.grant_id),
        max(0, int(received_bytes)),
        timeout=CACHE_TTL_GIT_PUSH_PROGRESS,
    )
    touch_session(grant)


def get_progress(grant_id: str) -> int:
    """读取 Grant 的已接收字节数；缺失返回 0。"""
    value = cache.get(progress_cache_key(grant_id))
    return int(value) if type(value) is int and value >= 0 else 0


def clear_progress(grant: GitPushGrant) -> None:
    """删除 Grant 的进度键（推送失败/中止时调用）。"""
    cache.delete(progress_cache_key(grant.grant_id))


def clear_receipt(plugin_id: str, namespace: str, resource_id: str, repo: str) -> None:
    """清除仓库作用域回执；新的推送开始后旧回执不再代表当前对象内容。"""
    cache.delete(receipt_cache_key(plugin_id, namespace, resource_id, repo))


def record_receipt(
    grant: GitPushGrant,
    *,
    ref: str,
    commit: str,
    size_bytes: int,
    bundle_sha256: str,
) -> GitPushReceipt:
    """写入一次成功 push 的回执，作为控制面确认落库的唯一权威来源。"""
    if not ref.startswith("refs/heads/"):
        raise ValueError("回执 ref 非法")
    if not re.fullmatch(r"[0-9a-f]{40}", commit or ""):
        raise ValueError("回执 commit 非法")
    if type(size_bytes) is not int or size_bytes <= 0:
        raise ValueError("回执 size 非法")
    if not re.fullmatch(r"[0-9a-f]{64}", bundle_sha256 or ""):
        raise ValueError("回执 sha256 非法")
    receipt = GitPushReceipt(
        grant_id=grant.grant_id,
        plugin_id=grant.plugin_id,
        actor_user_id=grant.actor_user_id,
        namespace=grant.namespace,
        resource_id=grant.resource_id,
        repo=grant.repo,
        relative_object_key=grant.relative_object_key,
        storage_object_key=grant.storage_object_key,
        ref=ref,
        commit=commit,
        size_bytes=size_bytes,
        bundle_sha256=bundle_sha256,
        uploaded_at=int(time.time()),
    )
    cache.set(
        receipt_cache_key(grant.plugin_id, grant.namespace, grant.resource_id, grant.repo),
        receipt.to_payload(),
        timeout=CACHE_TTL_GIT_PUSH_RECEIPT,
    )
    cache.delete(progress_cache_key(grant.grant_id))
    return receipt


def get_receipt(
    plugin_id: str,
    namespace: str,
    resource_id: str,
    repo: str,
) -> GitPushReceipt | None:
    """读取仓库作用域的推送回执。"""
    payload = cache.get(receipt_cache_key(plugin_id, namespace, resource_id, repo))
    return GitPushReceipt.from_payload(payload)


def get_status(
    plugin_id: str,
    actor_user_id: int,
    namespace: str,
    resource_id: str,
    repo: str,
) -> dict[str, object]:
    """汇总某 actor 视角的推送状态与仓库共享回执。"""
    active_key = active_cache_key(plugin_id, actor_user_id, namespace, resource_id, repo)
    grant_id = cache.get(active_key)
    grant = get_grant(grant_id) if isinstance(grant_id, str) else None
    expires_at = grant.expires_at if grant is not None else 0
    progress = get_progress(grant.grant_id) if grant is not None else 0
    session_active = (
        grant is not None
        and cache.get(session_cache_key(grant.grant_id)) is not None
    )
    expired = (
        grant is not None
        and grant.expires_at <= int(time.time())
        and not session_active
    )
    if expired and grant is not None:
        revoke_grant(grant)
        grant = None
    receipt = get_receipt(plugin_id, namespace, resource_id, repo)
    if receipt is not None:
        state = "uploaded"
    elif expired:
        state = "expired"
    elif grant is not None:
        state = "uploading" if progress > 0 or session_active else "pending"
    else:
        state = "none"
    return {
        "state": state,
        "expires_at": expires_at,
        "received_bytes": progress if grant is not None else 0,
        "receipt": receipt.to_public_dict() if receipt is not None else None,
    }


def acquire_lock(grant: GitPushGrant) -> str | None:
    """获取仓库作用域推送锁；进程崩溃后心跳过期即可接管陈旧锁。"""
    key = lock_cache_key(grant.plugin_id, grant.namespace, grant.resource_id, grant.repo)
    value = grant.grant_id
    if cache.add(key, value, timeout=CACHE_TTL_GIT_PUSH_LOCK):
        touch_session(grant)
        return value
    owner = cache.get(key)
    if isinstance(owner, str) and owner:
        if cache.get(session_cache_key(owner)) is None:
            if cache.get(key) == owner:
                cache.delete(key)
            if cache.add(key, value, timeout=CACHE_TTL_GIT_PUSH_LOCK):
                touch_session(grant)
                return value
    return None


def release_lock(grant: GitPushGrant, lock_value: str) -> None:
    """释放本 Grant 持有的锁；锁值不匹配时不动（已被新持有者接管）。"""
    key = lock_cache_key(grant.plugin_id, grant.namespace, grant.resource_id, grant.repo)
    if cache.get(key) == lock_value:
        cache.delete(key)
        cache.delete(session_cache_key(lock_value))


__all__ = [
    "GitPushGrant",
    "GitPushReceipt",
    "IssueGrantRequest",
    "IssuedGrant",
    "acquire_lock",
    "clear_receipt",
    "get_grant",
    "get_progress",
    "get_receipt",
    "get_status",
    "issue_grant",
    "record_progress",
    "record_receipt",
    "release_lock",
    "resolve_token",
    "revoke_grant",
    "session_cache_key",
    "touch_session",
]
