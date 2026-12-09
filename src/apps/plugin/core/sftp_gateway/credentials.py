"""短期 SFTP 上传凭据的签发、校验与吊销。

凭据只存 Redis：临时用户名 → 密码 HMAC、插件/最终用户/作用域、版本前缀与配额。
明文密码只在签发响应中出现一次；S3 凭据不进入本模块。所有缓存丢失场景均可通过
重新签发恢复，因此登记为 ``acceptable``。
"""
from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import time
from dataclasses import dataclass
from typing import Mapping

from django.conf import settings
from django.core.cache import cache

from src.util.cache_keys import (
    CACHE_PREFIX_SFTP_CREDENTIAL,
    CACHE_PREFIX_SFTP_PREFIX_INDEX,
)
from src.util.logger import Log

#: 插件 ID 与对象存储命名空间一致的字符集。
_PLUGIN_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,79}$")
#: 凭据 TTL 允许范围（秒）。
_MIN_TTL_SECONDS = 60
_MAX_TTL_SECONDS = 86400
#: 作用域键值上限，防止调用方把任意大对象塞进缓存。
_MAX_SCOPE_ENTRIES = 16
_MAX_SCOPE_KEY_LENGTH = 64
_MAX_SCOPE_VALUE_LENGTH = 200
#: 插件命名空间内的相对前缀长度上限（与 DatasetVersion.manifest_object_key 对齐）。
_MAX_PREFIX_LENGTH = 500


@dataclass(frozen=True, slots=True)
class SftpCredentialRecord:
    """Redis 中保存的一条临时 SFTP 凭据。

    Attributes:
        username: 临时用户名（``up_`` + 16 位十六进制）。
        password_hash: 用户名与密码的 HMAC-SHA256，不保存明文密码。
        plugin_id: 签发凭据的插件。
        actor_user_id: 触发签发的最终用户。
        scope: 业务作用域键值（如 project_id/dataset_id/version），用于审计。
        relative_prefix: 插件命名空间内的相对对象前缀。
        storage_prefix: 完整 bucket 前缀（``plugin/<plugin_id>/<relative>``）。
        expires_at: 过期时间（Unix 秒）。
        quota_size: SFTPGo 用户字节配额；0 表示不限。
        quota_files: SFTPGo 用户文件数配额；0 表示不限。
    """

    username: str
    password_hash: str
    plugin_id: str
    actor_user_id: int
    scope: tuple[tuple[str, str], ...]
    relative_prefix: str
    storage_prefix: str
    expires_at: int
    quota_size: int
    quota_files: int

    def to_payload(self) -> dict[str, object]:
        """序列化为可放入 Django cache 的纯 Python 字典。"""
        return {
            "username": self.username,
            "password_hash": self.password_hash,
            "plugin_id": self.plugin_id,
            "actor_user_id": self.actor_user_id,
            "scope": [[key, value] for key, value in self.scope],
            "relative_prefix": self.relative_prefix,
            "storage_prefix": self.storage_prefix,
            "expires_at": self.expires_at,
            "quota_size": self.quota_size,
            "quota_files": self.quota_files,
        }

    @classmethod
    def from_payload(cls, payload: object) -> "SftpCredentialRecord | None":
        """从缓存值还原记录；字段类型不符时返回 ``None``（失败关闭）。"""
        if type(payload) is not dict:
            return None
        username = payload.get("username")
        password_hash = payload.get("password_hash")
        plugin_id = payload.get("plugin_id")
        actor_user_id = payload.get("actor_user_id")
        scope = payload.get("scope")
        relative_prefix = payload.get("relative_prefix")
        storage_prefix = payload.get("storage_prefix")
        expires_at = payload.get("expires_at")
        quota_size = payload.get("quota_size")
        quota_files = payload.get("quota_files")
        if not all(isinstance(value, str) and value for value in (
            username, password_hash, plugin_id, relative_prefix, storage_prefix,
        )):
            return None
        if type(actor_user_id) is not int or type(expires_at) is not int:
            return None
        if type(quota_size) is not int or type(quota_files) is not int:
            return None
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
            username=username,
            password_hash=password_hash,
            plugin_id=plugin_id,
            actor_user_id=actor_user_id,
            scope=tuple(normalized_scope),
            relative_prefix=relative_prefix,
            storage_prefix=storage_prefix,
            expires_at=expires_at,
            quota_size=quota_size,
            quota_files=quota_files,
        )


@dataclass(frozen=True, slots=True)
class IssuedSftpCredential:
    """签发结果：记录 + 仅本次可得的明文密码。"""

    record: SftpCredentialRecord
    password: str


def credential_cache_key(username: str) -> str:
    """返回临时用户名对应的缓存键。"""
    return f"{CACHE_PREFIX_SFTP_CREDENTIAL}{username}"


def prefix_index_cache_key(storage_prefix: str) -> str:
    """返回版本前缀反查索引键（对完整前缀取 sha256）。"""
    digest = hashlib.sha256(storage_prefix.encode("utf-8")).hexdigest()
    return f"{CACHE_PREFIX_SFTP_PREFIX_INDEX}{digest}"


def normalize_plugin_prefix(plugin_id: str, prefix: str) -> tuple[str, str]:
    """校验并规范化插件对象前缀。

    Args:
        plugin_id: 调用插件 ID。
        prefix: 插件命名空间内的相对前缀，必须以 ``/`` 结尾。

    Returns:
        ``(relative_prefix, storage_prefix)``；storage_prefix 形如
        ``plugin/<plugin_id>/<relative_prefix>``。

    Raises:
        ValueError: 插件 ID 或前缀非法。
    """
    clean_plugin = str(plugin_id or "").strip()
    if not _PLUGIN_ID_RE.fullmatch(clean_plugin):
        raise ValueError("插件 ID 非法，无法签发 SFTP 凭据")
    raw = str(prefix or "").strip()
    if not raw:
        raise ValueError("SFTP 上传前缀不能为空")
    if raw.startswith("/"):
        raise ValueError("SFTP 上传前缀不允许绝对路径")
    if "\\" in raw or "\x00" in raw:
        raise ValueError("SFTP 上传前缀含非法字符")
    relative = raw if raw.endswith("/") else f"{raw}/"
    if "//" in relative:
        raise ValueError("SFTP 上传前缀不能包含连续斜杠")
    if len(relative) > _MAX_PREFIX_LENGTH:
        raise ValueError("SFTP 上传前缀过长")
    parts = relative.rstrip("/").split("/")
    if not parts or any(part in ("", ".", "..") for part in parts):
        raise ValueError("SFTP 上传前缀包含非法路径片段")
    if parts[0] == "plugin":
        raise ValueError("SFTP 上传前缀不能包含对象存储命名空间")
    return relative, f"plugin/{clean_plugin}/{relative}"


def normalize_scope(scope: Mapping[str, object]) -> tuple[tuple[str, str], ...]:
    """校验并冻结业务作用域，拒绝非字符串或超长键值。"""
    if not isinstance(scope, Mapping):
        raise ValueError("SFTP 凭据作用域必须是对象")
    if len(scope) > _MAX_SCOPE_ENTRIES:
        raise ValueError("SFTP 凭据作用域字段过多")
    entries: list[tuple[str, str]] = []
    for key, value in scope.items():
        if type(key) is not str or type(value) is not str:
            raise ValueError("SFTP 凭据作用域键和值都必须是字符串")
        clean_key = key.strip()
        clean_value = value.strip()
        if not clean_key or not clean_value:
            raise ValueError("SFTP 凭据作用域键和值不能为空")
        if len(clean_key) > _MAX_SCOPE_KEY_LENGTH:
            raise ValueError("SFTP 凭据作用域键过长")
        if len(clean_value) > _MAX_SCOPE_VALUE_LENGTH:
            raise ValueError("SFTP 凭据作用域值过长")
        entries.append((clean_key, clean_value))
    return tuple(sorted(entries))


def _password_digest(username: str, password: str) -> str:
    """计算密码摘要：HMAC-SHA256(SECRET_KEY, username\\0password)。"""
    secret = str(settings.SECRET_KEY or "").encode("utf-8")
    if not secret:
        raise RuntimeError("SECRET_KEY 未配置，无法签发 SFTP 凭据")
    message = f"{username}\x00{password}".encode("utf-8")
    return hmac.new(secret, message, hashlib.sha256).hexdigest()


def _coerce_non_negative(value: object, field_name: str) -> int:
    """把配额参数收敛为非负整数。"""
    try:
        normalized = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{field_name} 必须是非负整数") from exc
    if normalized < 0:
        raise ValueError(f"{field_name} 必须是非负整数")
    return normalized


def _combined_quota(*limits: int) -> int:
    """返回多个配额上限中的最小值；全为 0 表示不限。"""
    positive = [value for value in limits if value > 0]
    return min(positive) if positive else 0


def issue_credential(
    *,
    plugin_id: str,
    actor_user_id: int,
    prefix: str,
    scope: Mapping[str, object],
    ttl_seconds: int | None = None,
    max_total_bytes: int = 0,
    max_files: int = 0,
    bucket_remaining_bytes: int = 0,
) -> IssuedSftpCredential:
    """签发一条短期 SFTP 凭据，并使同一前缀的旧凭据立即失效。

    Args:
        plugin_id: 调用插件 ID。
        actor_user_id: 最终用户 ID。
        prefix: 插件命名空间内的相对前缀。
        scope: 业务作用域，仅用于审计与状态展示。
        ttl_seconds: 有效期；缺省取 ``SFTPGO.CREDENTIAL_TTL_SECONDS``。
        max_total_bytes: 插件侧剩余逻辑配额；0 表示不限。
        max_files: 文件数上限；0 表示不限。
        bucket_remaining_bytes: 宿主侧插件桶剩余字节；0 表示不限。

    Returns:
        签发结果（含明文密码）。

    Raises:
        ValueError: 参数非法。
        PermissionError: 宿主存储配额已耗尽。
    """
    if type(actor_user_id) is not int or actor_user_id <= 0:
        raise ValueError("SFTP 凭据必须绑定有效最终用户")
    configured_ttl = int(settings.SFTPGO.get("CREDENTIAL_TTL_SECONDS") or 1800)
    ttl = configured_ttl if ttl_seconds is None else int(ttl_seconds)
    if not _MIN_TTL_SECONDS <= ttl <= _MAX_TTL_SECONDS:
        raise ValueError(f"SFTP 凭据有效期必须在 {_MIN_TTL_SECONDS}..{_MAX_TTL_SECONDS} 秒")
    relative_prefix, storage_prefix = normalize_plugin_prefix(plugin_id, prefix)
    frozen_scope = normalize_scope(scope)
    quota_size = _combined_quota(
        _coerce_non_negative(max_total_bytes, "max_total_bytes"),
        _coerce_non_negative(bucket_remaining_bytes, "bucket_remaining_bytes"),
    )
    quota_files = _coerce_non_negative(max_files, "max_files")

    # 同一前缀只保留一个活跃凭据：刷新凭证时旧密码立即失效。
    revoke_by_prefix(storage_prefix)

    password = secrets.token_urlsafe(24)
    expires_at = int(time.time()) + ttl
    username = ""
    for _attempt in range(5):
        candidate = f"up_{secrets.token_hex(8)}"
        if cache.get(credential_cache_key(candidate)) is None:
            username = candidate
            break
    if not username:
        raise RuntimeError("生成 SFTP 临时用户名失败")

    record = SftpCredentialRecord(
        username=username,
        password_hash=_password_digest(username, password),
        plugin_id=plugin_id,
        actor_user_id=actor_user_id,
        scope=frozen_scope,
        relative_prefix=relative_prefix,
        storage_prefix=storage_prefix,
        expires_at=expires_at,
        quota_size=quota_size,
        quota_files=quota_files,
    )
    cache.set(credential_cache_key(username), record.to_payload(), timeout=ttl)
    cache.set(prefix_index_cache_key(storage_prefix), username, timeout=ttl)
    Log.info(
        f"[sftpgo] 已签发临时 SFTP 凭据 plugin={plugin_id} actor={actor_user_id} "
        f"username={username} prefix={storage_prefix} expires_at={expires_at}"
    )
    return IssuedSftpCredential(record=record, password=password)


def get_credential(username: str) -> SftpCredentialRecord | None:
    """读取并校验凭据结构；缺失/损坏返回 ``None``。"""
    value = cache.get(credential_cache_key(str(username or "").strip()))
    if value is None:
        return None
    record = SftpCredentialRecord.from_payload(value)
    if record is None:
        Log.warning("[sftpgo] 缓存中的 SFTP 凭据结构非法，按无效处理")
        return None
    return record


def validate_credential(username: str, password: str) -> SftpCredentialRecord | None:
    """校验用户名/密码，成功返回凭据记录。

    用户名格式、密码摘要与过期时间任一不通过都返回 ``None``，调用方统一按
    401 处理，避免向客户端区分「用户名不存在」与「密码错误」。
    """
    clean_username = str(username or "").strip()
    if not re.fullmatch(r"up_[0-9a-f]{16}", clean_username):
        return None
    if type(password) is not str or not password:
        return None
    record = get_credential(clean_username)
    if record is None:
        return None
    if record.expires_at <= int(time.time()):
        revoke_by_prefix(record.storage_prefix)
        return None
    expected = _password_digest(record.username, password)
    if not hmac.compare_digest(expected, record.password_hash):
        return None
    # 同一前缀只允许最新凭据生效：并发签发时即使旧记录尚未被显式删除，
    # 只要前缀索引已指向新用户名，旧用户名也立即失效。
    if active_username_for_prefix(record.storage_prefix) != record.username:
        cache.delete(credential_cache_key(record.username))
        Log.warning(
            f"[sftpgo] SFTP 凭据已被同前缀新凭据取代 username={record.username} "
            f"prefix={record.storage_prefix}"
        )
        return None
    return record


def active_username_for_prefix(storage_prefix: str) -> str:
    """返回某前缀当前活跃凭据的用户名；无则空串。"""
    value = cache.get(prefix_index_cache_key(storage_prefix))
    return str(value or "").strip()


def revoke_credential(username: str) -> str:
    """按用户名吊销凭据，返回实际删除的用户名。"""
    clean_username = str(username or "").strip()
    if not clean_username:
        return ""
    record = get_credential(clean_username)
    cache.delete(credential_cache_key(clean_username))
    if record is not None:
        index_key = prefix_index_cache_key(record.storage_prefix)
        if str(cache.get(index_key) or "") == clean_username:
            cache.delete(index_key)
    return clean_username


def revoke_by_prefix(storage_prefix: str) -> str:
    """按完整对象前缀吊销当前活跃凭据，返回被吊销的用户名。"""
    prefix = str(storage_prefix or "").strip()
    if not prefix:
        return ""
    index_key = prefix_index_cache_key(prefix)
    username = str(cache.get(index_key) or "").strip()
    cache.delete(index_key)
    if not username:
        return ""
    cache.delete(credential_cache_key(username))
    Log.info(f"[sftpgo] 已吊销临时 SFTP 凭据 username={username} prefix={prefix}")
    return username


__all__ = [
    "IssuedSftpCredential",
    "SftpCredentialRecord",
    "active_username_for_prefix",
    "credential_cache_key",
    "get_credential",
    "issue_credential",
    "normalize_plugin_prefix",
    "normalize_scope",
    "prefix_index_cache_key",
    "revoke_by_prefix",
    "revoke_credential",
    "validate_credential",
]
