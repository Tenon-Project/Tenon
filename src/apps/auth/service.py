"""权限服务 — PermissionService（LuckPerms 架构）。

集中管理用户 LP 权限快照编译、权限目录缓存、全局有效权限码缓存、动态 TTL 与鉴权。
HTTP / WebSocket / Plugin 共用，缓存命中路径仅查询主库权威权限版本。
"""
from __future__ import annotations

import itertools
import math
import threading
import time
from collections.abc import Mapping, Sequence
from typing import TYPE_CHECKING, Any, Literal

from django.core.cache import cache
from django.db import IntegrityError, connection, transaction
from django.db.models import F
from django.utils import timezone

from src.apps.core.contracts.auth import AuthPrincipal, PermissionContextInput
from src.apps.permission_manager.engine.resolver import resolve_effective_codes
from src.apps.permission_manager.engine.types import UserPermissionSnapshot
from src.util.cache_keys import (
    CACHE_KEY_PERM_CATALOG,
    CACHE_KEY_PERM_CATALOG_ITEMS,
    CACHE_KEY_USER_PERMISSIONS,
    CACHE_KEY_USER_PERMISSIONS_VERSION,
    CACHE_KEY_USER_PERM_USER_VERSION,
    CACHE_KEY_USER_PERM_CODES,
    CACHE_TTL_PERM_CACHE,
)
from src.util.logger import Log

if TYPE_CHECKING:
    from src.util.jwtUtils import TokenPayload

CACHE_PREFIX = CACHE_KEY_USER_PERMISSIONS
CACHE_TTL = CACHE_TTL_PERM_CACHE  # 最大缓存 5 分钟；有临近过期节点时按最早过期时间动态缩短 TTL。
CACHE_VERSION_KEY = CACHE_KEY_USER_PERMISSIONS_VERSION
USER_VERSION_PREFIX = CACHE_KEY_USER_PERM_USER_VERSION
CACHE_STATE_KEY = "permission_snapshot"

#: 版本标识序号：与纳秒时间戳组合，保证同进程内严格唯一。
_VERSION_SEQ = itertools.count(1)
#: 版本在编译期间变化时的最大重试次数（每次重试均先重读缓存，避免重复编译）。
_MAX_VERSION_ATTEMPTS = 2
#: 每进程探测主库持久化脏标记的最小间隔（秒），保证健康热路径 0 SQL。
_DIRTY_PROBE_INTERVAL = 5.0
#: 缓存恢复探测的最小间隔（秒）。
_RECOVERY_RETRY_INTERVAL = 2.0
#: 持久化待失效用户 ID 列表上限。
_PENDING_USER_LIMIT = 500

_state: dict[str, Any] = {
    "degraded": False,
    "dirty": False,
    "loaded_at": 0.0,
    "recovery_at": 0.0,
    "persisted_at": 0.0,
}
_pending_users: set[int] = set()
_state_lock = threading.Lock()


def _new_version_id() -> str:
    """基于纳秒时间戳与进程内序号生成唯一版本标识。

    Returns:
        同进程内唯一的不透明版本标识字符串。
    """
    return f"{time.time_ns():020d}.{next(_VERSION_SEQ):06d}"


def _in_atomic_block() -> bool:
    """判断当前是否位于数据库原子事务块内。

    事务内禁止写共享缓存，避免发布未提交的快照。

    Returns:
        位于事务块内或无法读取连接状态时返回 ``True``，否则返回 ``False``。
    """
    try:
        return bool(connection.in_atomic_block)
    except Exception:  # pragma: no cover - 数据库连接不可用的极端情形
        return True


def reset_permission_cache_state() -> None:
    """清空进程内缓存降级状态（供故障恢复与测试使用）。"""
    with _state_lock:
        _state["degraded"] = False
        _state["dirty"] = False
        _state["loaded_at"] = 0.0
        _state["recovery_at"] = 0.0
        _state["persisted_at"] = 0.0
        _pending_users.clear()


def _note_cache_failure(reason: str, error: object, *, user_id: int | None = None) -> None:
    """登记一次缓存故障，置降级标记并在需要时持久化脏状态。

    Args:
        reason: 失败操作名（如 ``"get"``、``"set"``、``"add"``、``"delete"``）。
        error: 捕获到的异常或错误描述。
        user_id: 可选的受影响用户 ID，用于登记待失效列表。
    """
    now = time.monotonic()
    with _state_lock:
        was_degraded = bool(_state["degraded"])
        _state["degraded"] = True
        if user_id:
            if len(_pending_users) < _PENDING_USER_LIMIT:
                _pending_users.add(int(user_id))
        is_write_failure = reason in {"set", "add", "delete"}
        should_persist = (
            is_write_failure
            or (not was_degraded)
            or (now - float(_state["persisted_at"]) >= _DIRTY_PROBE_INTERVAL)
        )
        if should_persist:
            _state["persisted_at"] = now
        pending = sorted(_pending_users)
    if not should_persist:
        return
    Log.warning(f"[权限缓存] 缓存操作失败（{reason}），进入降级回源: {error}")
    _persist_dirty_state(pending)


def _persist_dirty_state(pending: Sequence[int]) -> None:
    """尽力将脏标记、递增的持久代次与待失效用户列表写入主库。

    主库不可用时仅保留进程内状态。

    Args:
        pending: 等待失效的用户 ID 序列。
    """
    try:
        from src.apps.permission_manager.models import PermissionCacheState

        with transaction.atomic():
            row, _ = PermissionCacheState.objects.get_or_create(
                key=CACHE_STATE_KEY,
                defaults={"dirty": False, "pending_user_ids": [], "generation": "", "version": 1},
            )
            locked = PermissionCacheState.objects.select_for_update().get(id=row.id)
            existing = set()
            for raw_uid in locked.pending_user_ids or ():
                try:
                    existing.add(int(raw_uid))
                except (TypeError, ValueError):
                    continue
            merged = sorted(existing | {int(u) for u in pending})[:_PENDING_USER_LIMIT]
            locked.version = int(locked.version or 0) + 1
            locked.dirty = True
            locked.pending_user_ids = merged
            locked.generation = ""
            locked.save(update_fields=["version", "dirty", "pending_user_ids", "generation", "updated_at"])
    except Exception as exc:
        Log.warning(f"[权限缓存] 脏标记持久化失败，仅保留进程内状态: {exc}")


def _read_persistent_dirty() -> bool:
    """读取主库持久化脏标记（读取异常时 fail-closed 返回 ``True``）。

    Returns:
        脏标记为真或读取失败（降级回源）时返回 ``True``，否则返回 ``False``。
    """
    try:
        from src.apps.permission_manager.models import PermissionCacheState

        row = (
            PermissionCacheState.objects.filter(key=CACHE_STATE_KEY)
            .values_list("dirty", "pending_user_ids")
            .first()
        )
    except Exception as exc:
        Log.warning(f"[权限缓存] 读取持久化脏标记失败，按脏状态降级回源: {exc}")
        return True
    if row is None:
        return False
    dirty, pending = row
    if pending:
        with _state_lock:
            for raw_user_id in list(pending)[:_PENDING_USER_LIMIT]:
                try:
                    _pending_users.add(int(raw_user_id))
                except (TypeError, ValueError):
                    continue
    return bool(dirty)


def _clear_persistent_dirty(expected_version: int | None = None) -> bool:
    """按匹配 ``expected_version`` 的条件清除主库持久化脏标记。

    防止覆盖并发产生的新脏记录。

    Args:
        expected_version: 执行失效刷新前读取到的持久版本号。

    Returns:
        脏标记已清除或本不存在时返回 ``True``，否则返回 ``False``。
    """
    try:
        from src.apps.permission_manager.models import PermissionCacheState

        with transaction.atomic():
            if expected_version is None:
                return not PermissionCacheState.objects.filter(key=CACHE_STATE_KEY, dirty=True).exists()
            qs = PermissionCacheState.objects.filter(key=CACHE_STATE_KEY, dirty=True)
            updated = qs.filter(version=int(expected_version)).update(dirty=False, pending_user_ids=[])
            if updated > 0:
                return True
            return not PermissionCacheState.objects.filter(key=CACHE_STATE_KEY, dirty=True).exists()
    except Exception as exc:
        Log.warning(f"[权限缓存] 清除持久化脏标记失败: {exc}")
        return False


def _cache_get(key: str, *, user_id: int | None = None) -> Any:
    """降级安全的缓存读取；异常仅标记降级而不上抛。

    Args:
        key: 待读取的缓存键。
        user_id: 可选的用户 ID，用于故障时登记待失效。

    Returns:
        缓存值；未命中或后端失败时返回 ``None``。
    """
    try:
        return cache.get(key)
    except Exception as exc:
        _note_cache_failure("get", exc, user_id=user_id)
        return None


def _cache_set(
    key: str,
    value: Any,
    *,
    timeout: int | None = None,
    user_id: int | None = None,
    allow_in_atomic: bool = False,
) -> bool:
    """降级安全的缓存写入；事务内默认跳过。

    Args:
        key: 待写入的缓存键。
        value: 待存储的值。
        timeout: 过期时间（秒），``None`` 表示永不过期。
        user_id: 可选的关联用户 ID，用于故障时登记待失效。
        allow_in_atomic: 是否允许在原子事务块内写入。仅适用于代次/版本计数器等单调值，
            绝不用于发布可能回滚的快照数据。

    Returns:
        写入成功返回 ``True``，否则返回 ``False``。
    """
    if not allow_in_atomic and _in_atomic_block():
        return False
    try:
        cache.set(key, value, timeout=timeout)
        return True
    except Exception as exc:
        _note_cache_failure("set", exc, user_id=user_id)
        return False


def _cache_add(key: str, value: Any, *, timeout: int | None = None) -> bool:
    """降级安全的 ``cache.add`` 包装。

    Args:
        key: 待初始化的缓存键。
        value: 键不存在时写入的值。
        timeout: 可选的过期时间（秒）。

    Returns:
        成功新增返回 ``True``，否则返回 ``False``。
    """
    try:
        return bool(cache.add(key, value, timeout=timeout))
    except Exception as exc:
        _note_cache_failure("add", exc)
        return False


def _cache_delete(key: str, *, user_id: int | None = None) -> None:
    """降级安全的缓存删除包装。

    Args:
        key: 待删除的缓存键。
        user_id: 可选的关联用户 ID，用于故障时登记待失效。
    """
    try:
        cache.delete(key)
    except Exception as exc:
        _note_cache_failure("delete", exc, user_id=user_id)


def safe_cache_get(key: str) -> Any:
    """供权限引擎复用的降级安全缓存读取辅助函数。

    Args:
        key: 待读取的缓存键。

    Returns:
        缓存值；未命中或故障时返回 ``None``。
    """
    return _cache_get(key)


def safe_cache_set(key: str, value: Any, *, timeout: int | None = None) -> bool:
    """供权限引擎复用的降级安全缓存写入辅助函数（事务内自动跳过）。

    Args:
        key: 待写入的缓存键。
        value: 待存储的值。
        timeout: 可选的过期时间（秒）。

    Returns:
        写入成功返回 ``True``，否则返回 ``False``。
    """
    return _cache_set(key, value, timeout=timeout)


def _read_version(key: str, *, user_id: int | None = None) -> str | None:
    """在缓存可用时读取版本字符串。

    Args:
        key: 存放版本值的缓存键。
        user_id: 可选的用户 ID，用于故障时登记待失效。

    Returns:
        字符串化的版本值；不可用时返回 ``None``。
    """
    raw = _cache_get(key, user_id=user_id)
    if raw is None:
        return None
    return str(raw)


def bump_global_permission_version_in_tx() -> int | None:
    """在当前业务事务内原子递增全局权限代次。

    仅执行单行索引更新，不额外获取图锁或父表锁；若状态行不存在则在 savepoint 中创建。

    Returns:
        更新后的整数代次版本号，失败时返回 ``None``。
    """
    try:
        from src.apps.permission_manager.models import PermissionCacheState

        now = timezone.now()
        updated = PermissionCacheState.objects.filter(key=CACHE_STATE_KEY).update(
            version=F("version") + 1,
            updated_at=now,
        )
        if updated == 0:
            try:
                with transaction.atomic():
                    PermissionCacheState.objects.create(
                        key=CACHE_STATE_KEY,
                        version=2,
                        dirty=False,
                        pending_user_ids=[],
                        generation="",
                    )
                return 2
            except IntegrityError:
                PermissionCacheState.objects.filter(key=CACHE_STATE_KEY).update(
                    version=F("version") + 1,
                    updated_at=now,
                )
        return (
            PermissionCacheState.objects.filter(key=CACHE_STATE_KEY)
            .values_list("version", flat=True)
            .first()
        )
    except Exception as exc:
        Log.warning(f"[权限缓存] 事务内推进全局代次失败: {exc}")
        return None


def bump_user_permission_revision_in_tx(user_id: int) -> None:
    """在当前业务事务内原子递增单用户权威修订号。

    用户已不存在时跳过；级联删除由信号入口排除。

    Args:
        user_id: 目标用户 ID。
    """
    if not user_id:
        return
    uid = int(user_id)
    try:
        from src.apps.permission_manager.models import UserPermissionRevision
        from src.apps.user_manager.models import User

        now = timezone.now()
        updated = UserPermissionRevision.objects.filter(user_id=uid).update(
            revision=F("revision") + 1,
            updated_at=now,
        )
        if updated == 0:
            if not User.objects.filter(id=uid).exists():
                return
            try:
                with transaction.atomic():
                    UserPermissionRevision.objects.create(user_id=uid, revision=2)
            except IntegrityError:
                UserPermissionRevision.objects.filter(user_id=uid).update(
                    revision=F("revision") + 1,
                    updated_at=now,
                )
        def _notify_user_perm_revoked() -> None:
            try:
                from src.apps.plugin.services.runtime_events import publish_plugin_revoked

                publish_plugin_revoked(reason="permission_revoked", user_id=uid)
            except Exception:
                pass

        transaction.on_commit(_notify_user_perm_revoked)
    except Exception as exc:
        Log.warning(f"[权限缓存] 事务内推进用户修订号失败: user_id={uid}, error={exc}")


def current_permission_generation() -> str:
    """读取主库提交后的权威全局权限代次。

    读取异常时返回进程内唯一版本号（fail-closed 回源）。

    Returns:
        形如 ``"db1"`` 的代次字符串，或唯一的回退版本标识。
    """
    try:
        from src.apps.permission_manager.models import PermissionCacheState

        ver = (
            PermissionCacheState.objects.filter(key=CACHE_STATE_KEY)
            .values_list("version", flat=True)
            .first()
        )
        return f"db{int(ver)}" if ver is not None else "db1"
    except Exception as exc:
        Log.warning(f"[权限缓存] 读取权威全局代次失败，按唯一代次强制回源: {exc}")
        return _new_version_id()


def _permission_cache_generation() -> str:
    """兼容旧调用点：返回当前全局权限缓存代次。

    Returns:
        当前全局权限代次字符串。
    """
    return current_permission_generation()


def current_user_permission_version(user_id: int) -> str:
    """读取主库提交后的权威单用户权限修订版本。

    读取异常时返回进程内唯一版本号（fail-closed 回源）。

    Args:
        user_id: 目标用户 ID。

    Returns:
        形如 ``"u1"`` 的修订版本字符串，或唯一的回退版本标识。
    """
    uid = int(user_id)
    try:
        from src.apps.permission_manager.models import UserPermissionRevision

        rev = (
            UserPermissionRevision.objects.filter(user_id=uid)
            .values_list("revision", flat=True)
            .first()
        )
        return f"u{int(rev)}" if rev is not None else "u1"
    except Exception as exc:
        Log.warning(f"[权限缓存] 读取权威用户修订号失败，强制回源: user_id={uid}, error={exc}")
        return _new_version_id()


def _read_authoritative_versions(user_id: int) -> tuple[str, str]:
    """通过单次轻量 SQL 读取主库权威 ``(global_generation, user_revision)``。

    读取异常时返回进程内唯一版本号（fail-closed 回源）。

    Args:
        user_id: 目标用户 ID。

    Returns:
        ``(global_generation, user_revision)`` 二元组。
    """
    uid = int(user_id)
    try:
        from src.apps.permission_manager.models import PermissionCacheState, UserPermissionRevision

        q_pcs = connection.ops.quote_name(PermissionCacheState._meta.db_table)
        q_upr = connection.ops.quote_name(UserPermissionRevision._meta.db_table)
        q_key = connection.ops.quote_name("key")
        with connection.cursor() as cursor:
            cursor.execute(
                f"SELECT "
                f"(SELECT version FROM {q_pcs} WHERE {q_key} = %s LIMIT 1), "
                f"(SELECT revision FROM {q_upr} WHERE user_id = %s LIMIT 1)",
                [CACHE_STATE_KEY, uid],
            )
            row = cursor.fetchone()
        raw_ver, raw_rev = (row if row is not None else (None, None))
        gen = f"db{int(raw_ver)}" if raw_ver is not None else "db1"
        uver = f"u{int(raw_rev)}" if raw_rev is not None else "u1"
        return (gen, uver)
    except Exception as exc:
        Log.warning(f"[权限缓存] 读取权威版本号失败，按唯一代次强制回源: user_id={uid}, error={exc}")
        return (_new_version_id(), _new_version_id())


def _pinned_versions(user_id: int) -> tuple[str, str]:
    """在读取开始时以单次数据库查询固定 ``(global_generation, user_revision)``。

    Args:
        user_id: 目标用户 ID。

    Returns:
        ``(global_generation, user_revision)`` 二元组。
    """
    return _read_authoritative_versions(user_id)


def permission_cache_key(
    user_id: int,
    *,
    generation: str | None = None,
    user_version: str | None = None,
) -> str:
    """构造用户编译后权限快照的缓存键。

    Args:
        user_id: 目标用户 ID。
        generation: 可选的预先固定的全局权限代次。
        user_version: 可选的预先固定的单用户修订版本。

    Returns:
        带版本前缀的用户快照缓存键字符串。
    """
    if generation is None or user_version is None:
        pinned_generation, pinned_user_version = _pinned_versions(user_id)
        generation = generation if generation is not None else pinned_generation
        user_version = user_version if user_version is not None else pinned_user_version
    return f"{CACHE_PREFIX}:v{generation}:u{user_version}:{int(user_id)}"


def permission_codes_cache_key(
    user_id: int,
    *,
    generation: str | None = None,
    user_version: str | None = None,
) -> str:
    """构造用户有效权限码集合的缓存键。

    Args:
        user_id: 目标用户 ID。
        generation: 可选的预先固定的全局权限代次。
        user_version: 可选的预先固定的单用户修订版本。

    Returns:
        带版本前缀的用户有效权限码缓存键字符串。
    """
    if generation is None or user_version is None:
        pinned_generation, pinned_user_version = _pinned_versions(user_id)
        generation = generation if generation is not None else pinned_generation
        user_version = user_version if user_version is not None else pinned_user_version
    return f"{CACHE_KEY_USER_PERM_CODES}:v{generation}:u{user_version}:{int(user_id)}"


def _catalog_cache_key(generation: str | None = None) -> str:
    """构造活跃权限码目录的带版本缓存键。

    Args:
        generation: 可选的预先固定的全局代次。

    Returns:
        权限目录缓存键字符串。
    """
    gen = generation if generation is not None else current_permission_generation()
    return f"{CACHE_KEY_PERM_CATALOG}:v{gen}"


def _catalog_items_cache_key(generation: str | None = None) -> str:
    """构造权限目录展示项的带版本缓存键。

    Args:
        generation: 可选的预先固定的全局代次。

    Returns:
        权限目录展示项缓存键字符串。
    """
    gen = generation if generation is not None else current_permission_generation()
    return f"{CACHE_KEY_PERM_CATALOG_ITEMS}:v{gen}"


def invalidate_all() -> None:
    """O(1) 失效所有用户快照、组拓扑图与权限目录缓存。

    先推进主库权威持久代次，再尽力同步更新缓存代次键；旧代次缓存随 TTL 自然过期。
    """
    db_ver = bump_global_permission_version_in_tx()
    gen_val = f"db{int(db_ver)}" if db_ver is not None else _new_version_id()
    if not _cache_set(CACHE_VERSION_KEY, gen_val, timeout=None, allow_in_atomic=True):
        Log.warning("[权限缓存] 全局代次推进失败，已登记降级脏标记")


def permission_cache_is_degraded() -> bool:
    """报告当前进程是否处于权限缓存降级状态，并在恢复后刷新待失效队列。

    健康状态下每进程最多每隔 ``_DIRTY_PROBE_INTERVAL`` 秒（5 秒）探测一次主库持久化脏标记，
    热路径保持 0 次数据库查询。

    Returns:
        仍处于降级状态或待失效未能成功刷新时返回 ``True``，否则返回 ``False``。
    """
    now = time.monotonic()
    with _state_lock:
        degraded = bool(_state["degraded"])
        dirty = bool(_state["dirty"])
        loaded_at = float(_state["loaded_at"])
    if not dirty and now - loaded_at >= _DIRTY_PROBE_INTERVAL:
        dirty = _read_persistent_dirty() or dirty
        with _state_lock:
            _state["loaded_at"] = now
            _state["dirty"] = dirty
    if not degraded and not dirty:
        return False
    return not _flush_pending_invalidations()


def _flush_pending_invalidations() -> bool:
    """在缓存恢复可用时推进代次并按持久版本条件清空脏标记。

    使用持久行版本号作为更新条件，避免覆盖并发产生的新失效标记。

    Returns:
        恢复成功且脏标记已清除时返回 ``True``，否则返回 ``False``。
    """
    now = time.monotonic()
    with _state_lock:
        if now - float(_state["recovery_at"]) < _RECOVERY_RETRY_INTERVAL:
            return False
        _state["recovery_at"] = now
        pending = set(_pending_users)

    row_ver: int | None = None
    try:
        from src.apps.permission_manager.models import PermissionCacheState

        row = (
            PermissionCacheState.objects.filter(key=CACHE_STATE_KEY)
            .values("version", "dirty", "pending_user_ids")
            .first()
        )
        if row is not None and row["dirty"]:
            row_ver = int(row["version"] or 0)
            for raw_uid in row["pending_user_ids"] or ():
                try:
                    pending.add(int(raw_uid))
                except (TypeError, ValueError):
                    continue
    except Exception as exc:
        Log.warning(f"[权限缓存] 读取持久恢复状态失败: {exc}")
        return False

    sorted_pending = sorted(pending)
    try:
        cache.set(CACHE_VERSION_KEY, _new_version_id(), timeout=None)
        for uid in sorted_pending:
            cache.set(f"{USER_VERSION_PREFIX}:{uid}", _new_version_id(), timeout=None)
    except Exception as exc:
        Log.warning(f"[权限缓存] 恢复 flush 失败，稍后重试: {exc}")
        return False

    cleared = _clear_persistent_dirty(expected_version=row_ver)
    if not cleared:
        with _state_lock:
            _state["dirty"] = True
        return False

    with _state_lock:
        was_degraded = bool(_state["degraded"])
        _state["degraded"] = False
        _state["dirty"] = False
        _state["loaded_at"] = time.monotonic()
        _pending_users.clear()
    if was_degraded:
        Log.info(f"[权限缓存] 已从降级恢复，补失效用户数={len(sorted_pending)}")
    return True


def _compute_snapshot_ttl(snapshot: UserPermissionSnapshot) -> int:
    """根据快照中最早过期的节点动态计算缓存 TTL。

    Args:
        snapshot: 编译后的用户权限快照。

    Returns:
        介于 ``1`` 与 ``CACHE_TTL`` 之间的缓存 TTL 秒数。
    """
    if snapshot.earliest_expiry_ts is None:
        return CACHE_TTL
    remaining = snapshot.earliest_expiry_ts - time.time()
    if remaining <= 0:
        return 1
    return max(1, min(CACHE_TTL, int(math.ceil(remaining))))


def get_active_permission_codes(*, generation: str | None = None) -> tuple[str, ...]:
    """获取所有活跃权限码的排序元组（按代次缓存）。

    Args:
        generation: 读取开始时固定的全局代次；缺省使用当前代次。

    Returns:
        排序后的活跃权限码字符串元组。
    """
    from src.apps.permission_manager.models import PermissionCode

    if _in_atomic_block():
        return tuple(
            PermissionCode.objects.filter(active=True).values_list("code", flat=True).order_by("code")
        )

    degraded = permission_cache_is_degraded()
    gen = generation if generation is not None else current_permission_generation()
    key = _catalog_cache_key(gen)
    if not degraded:
        cached = _cache_get(key)
        if isinstance(cached, (list, tuple)):
            return tuple(str(c) for c in cached)

    codes = tuple(
        PermissionCode.objects.filter(active=True).values_list("code", flat=True).order_by("code")
    )
    if not permission_cache_is_degraded() and gen == current_permission_generation():
        _cache_set(key, list(codes), timeout=CACHE_TTL)
    return codes


def get_permission_catalog_items(*, generation: str | None = None) -> list[dict[str, Any]]:
    """获取前端展示用权限目录列表（按代次缓存）。

    位于原子事务块内时绕过共享缓存与代次探测。

    Args:
        generation: 可选的读取开始时固定的全局代次。

    Returns:
        权限目录元数据字典列表。
    """
    from src.apps.permission_manager.models import PermissionCode

    if _in_atomic_block():
        rows = PermissionCode.objects.filter(active=True).order_by("module_id", "code")
        return [
            {
                "code": row.code,
                "moduleId": row.module_id,
                "categoryId": row.category_id,
                "labelKey": row.label_key,
                "descriptionKey": row.description_key,
                "labelI18n": row.label_i18n or {},
                "descriptionI18n": row.description_i18n or {},
                "riskLevel": row.risk_level,
                "source": "plugin" if row.code.startswith("plugin.") else "core",
            }
            for row in rows
        ]

    degraded = permission_cache_is_degraded()
    gen = generation if generation is not None else current_permission_generation()
    key = _catalog_items_cache_key(gen)
    if not degraded:
        cached = _cache_get(key)
        if isinstance(cached, list):
            return cached

    rows = PermissionCode.objects.filter(active=True).order_by("module_id", "code")
    items = [
        {
            "code": row.code,
            "moduleId": row.module_id,
            "categoryId": row.category_id,
            "labelKey": row.label_key,
            "descriptionKey": row.description_key,
            "labelI18n": row.label_i18n or {},
            "descriptionI18n": row.description_i18n or {},
            "riskLevel": row.risk_level,
            "source": "plugin" if row.code.startswith("plugin.") else "core",
        }
        for row in rows
    ]
    if not permission_cache_is_degraded() and gen == current_permission_generation():
        _cache_set(key, items, timeout=CACHE_TTL)
    return items


def get_permission_snapshot(
    user_id: int,
    *,
    versions: tuple[str, str] | None = None,
) -> UserPermissionSnapshot:
    """获取用户的 LP 编译权限快照（权威版本固定 + 动态 TTL 缓存）。

    - 事务内读取强制实时编译，避免读到未提交前的旧快照；
    - 先检测降级与补失效再固定读取主库权威版本，回写缓存前复核降级状态与版本一致性。

    Args:
        user_id: 目标用户 ID。
        versions: 调用方预先固定的 ``(global_gen, user_version)`` 二元组。

    Returns:
        编译后的 ``UserPermissionSnapshot`` 实例。
    """
    if not user_id:
        return UserPermissionSnapshot(user_id=0)
    uid = int(user_id)
    if _in_atomic_block():
        return _compile_user_snapshot_or_deny(uid)

    for attempt in range(_MAX_VERSION_ATTEMPTS):
        if permission_cache_is_degraded():
            return _compile_user_snapshot_or_deny(uid)
        pinned = versions if (attempt == 0 and versions is not None) else _pinned_versions(uid)
        cached = _read_cached_snapshot(uid, versions=pinned, probe_degraded=False)
        if cached is not None:
            return cached
        snapshot = _compile_user_snapshot_or_deny(uid)
        if permission_cache_is_degraded() or _pinned_versions(uid) != pinned:
            continue
        _cache_set(
            permission_cache_key(uid, generation=pinned[0], user_version=pinned[1]),
            snapshot.to_dict(),
            timeout=_compute_snapshot_ttl(snapshot),
            user_id=uid,
        )
        return snapshot

    return _compile_user_snapshot_or_deny(uid)


def _permission_versions(user_id: int) -> tuple[str, str]:
    """读取用户相关权威版本；缓存降级时返回唯一版本强制回源编译。

    Args:
        user_id: 目标用户 ID。

    Returns:
        ``(global_generation, user_revision)`` 二元组（降级时为唯一标识）。
    """
    if permission_cache_is_degraded():
        unique = _new_version_id()
        return (unique, unique)
    return _pinned_versions(user_id)


def _read_cached_snapshot(
    user_id: int,
    *,
    versions: tuple[str, str] | None = None,
    probe_degraded: bool = True,
) -> UserPermissionSnapshot | None:
    """按指定或当前版本读取缓存中的用户权限快照。

    Args:
        user_id: 目标用户 ID。
        versions: 可选的 ``(global_gen, user_version)`` 二元组。
        probe_degraded: 读取前是否先探测降级状态。

    Returns:
        反序列化后的 ``UserPermissionSnapshot``；未命中、过期或失败时返回 ``None``。
    """
    if probe_degraded and permission_cache_is_degraded():
        return None
    gen, uver = versions if versions is not None else _pinned_versions(user_id)
    cached = _cache_get(
        permission_cache_key(user_id, generation=gen, user_version=uver), user_id=user_id
    )
    if not isinstance(cached, dict):
        return None
    try:
        snapshot = UserPermissionSnapshot.from_dict(cached)
    except Exception as exc:
        Log.warning(f"[权限缓存] 反序列化用户快照失败，回源重编译: user_id={user_id}, error={exc}")
        return None
    if snapshot.earliest_expiry_ts is not None and snapshot.earliest_expiry_ts <= time.time():
        return None
    return snapshot


def _compile_user_snapshot_or_deny(user_id: int) -> UserPermissionSnapshot:
    """编译用户权限快照；异常时按零权限降级（fail-closed）。

    Args:
        user_id: 目标用户 ID。

    Returns:
        编译后的快照；编译失败时返回空权限快照。
    """
    try:
        from src.apps.permission_manager.engine.compiler import compile_user_snapshot

        return compile_user_snapshot(int(user_id))
    except Exception as exc:
        Log.error(f"编译用户 LP 权限快照失败，已按零权限降级: user_id={user_id}, error={exc}")
        return UserPermissionSnapshot(user_id=int(user_id))


def get_permissions(
    user_id: int,
    *,
    context: Mapping[str, str] | None = None,
    versions: tuple[str, str] | None = None,
) -> tuple[str, ...]:
    """获取用户在指定上下文（默认全局）下的有效权限码元组。

    超管额外以 ``"*"`` 开头。全局查询使用带权威版本的共享缓存；
    事务内调用强制实时编译且不写回缓存。

    Args:
        user_id: 目标用户 ID。
        context: 可选权限上下文映射；``None`` 或空映射表示全局上下文。
        versions: 调用方预先固定的 ``(global_gen, user_version)`` 二元组。

    Returns:
        有效权限码元组。
    """
    return _permission_codes(user_id, context=context, versions=versions, snapshot=None)


def get_permission_bundle(user_id: int) -> tuple[UserPermissionSnapshot, tuple[str, ...]]:
    versions = _pinned_versions(user_id) if user_id and not _in_atomic_block() else None
    snapshot = get_permission_snapshot(user_id, versions=versions)
    return snapshot, _permission_codes(user_id, context=None, versions=versions, snapshot=snapshot)


def _permission_codes(
    user_id: int, *, context: Mapping[str, str] | None,
    versions: tuple[str, str] | None, snapshot: UserPermissionSnapshot | None,
) -> tuple[str, ...]:
    if not user_id:
        return ()
    uid = int(user_id)
    in_atomic = _in_atomic_block()
    is_global = (not context) and (not in_atomic)
    pinned: tuple[str, str] | None = versions
    if is_global:
        degraded = permission_cache_is_degraded()
        if not degraded:
            if pinned is None:
                pinned = _pinned_versions(uid)
            cached_codes = _cache_get(
                permission_codes_cache_key(uid, generation=pinned[0], user_version=pinned[1]),
                user_id=uid,
            )
            if isinstance(cached_codes, dict):
                exp = cached_codes.get("earliest_expiry_ts")
                if exp is None or float(exp) > time.time():
                    return tuple(str(c) for c in (cached_codes.get("codes") or ()))
        else:
            pinned = None

    if snapshot is None:
        snapshot = get_permission_snapshot(uid, versions=pinned)
    try:
        catalog_codes = get_active_permission_codes(generation=pinned[0] if pinned is not None else (versions[0] if versions is not None else None))
    except Exception as exc:
        Log.error(f"读取权限目录失败: user_id={user_id}, error={exc}")
        return ("*",) if snapshot.is_superuser else ()

    if snapshot.is_superuser:
        rest = tuple(code for code in catalog_codes if code != "*")
        result = ("*",) + rest
    else:
        decisions = resolve_effective_codes(snapshot, catalog_codes, context=context)
        result = tuple(code for code in catalog_codes if decisions[code].allowed)

    if is_global and pinned is not None and not permission_cache_is_degraded() and _pinned_versions(uid) == pinned:
        _cache_set(
            permission_codes_cache_key(uid, generation=pinned[0], user_version=pinned[1]),
            {
                "codes": list(result),
                "earliest_expiry_ts": snapshot.earliest_expiry_ts,
            },
            timeout=_compute_snapshot_ttl(snapshot),
            user_id=uid,
        )
    return result


def get_user_role_ids(user_id: int) -> tuple[int, ...]:
    """获取用户当前生效的权限组 ID 元组。

    Args:
        user_id: 目标用户 ID。

    Returns:
        生效权限组 ID 元组。
    """
    return get_permission_snapshot(user_id).group_ids


def get_primary_role(user_id: int):
    """获取用户权重最高的生效权限组（用于列表摘要展示）。

    Args:
        user_id: 目标用户 ID。

    Returns:
        活跃的 ``PermissionGroup`` 实例；未绑定或已禁用时返回 ``None``。
    """
    snapshot = get_permission_snapshot(user_id)
    if not snapshot.memberships:
        return None
    primary_id = snapshot.memberships[0].group_id
    try:
        from src.apps.permission_manager.models import PermissionGroup

        return PermissionGroup.objects.filter(id=primary_id, disable=False).first()
    except Exception:
        return None


def is_super_admin_user(user_id: int) -> bool:
    """检查用户是否拥有全局生效的内置 ``super_admin`` 权限组。

    Args:
        user_id: 目标用户 ID。

    Returns:
        超级管理员返回 ``True``，否则返回 ``False``。
    """
    return get_permission_snapshot(user_id).is_superuser


def invalidate(user_id: int) -> None:
    """失效指定用户的权限快照与有效权限码缓存。

    不影响其他用户与组拓扑缓存。

    Args:
        user_id: 待失效的目标用户 ID。
    """
    uid = int(user_id)
    bump_user_permission_revision_in_tx(uid)
    if not _cache_set(
        f"{USER_VERSION_PREFIX}:{uid}",
        current_user_permission_version(uid),
        timeout=None,
        user_id=uid,
        allow_in_atomic=True,
    ):
        Log.warning(f"[权限缓存] 单用户版本推进失败，已登记降级脏标记: user_id={uid}")
    _cache_delete(f"{CACHE_PREFIX}:{uid}", user_id=uid)
    _cache_delete(f"{CACHE_KEY_USER_PERM_CODES}:{uid}", user_id=uid)


def build_principal_from_payload(payload: TokenPayload) -> AuthPrincipal:
    """从已校验的 JWT ``TokenPayload`` 构建 ``AuthPrincipal``。

    Args:
        payload: 已校验的 JWT 令牌载荷。

    Returns:
        对应节点或用户身份的 ``AuthPrincipal`` 对象。
    """
    if payload.is_node:
        return AuthPrincipal.from_node(node_uuid=payload.node_uuid or "")

    snapshot, perms = get_permission_bundle(payload.user_id)

    return AuthPrincipal.from_user(
        user_id=payload.user_id,
        username=payload.username or "",
        permissions=perms,
        is_superuser=snapshot.is_superuser,
        role_ids=snapshot.group_ids,
        max_weight=snapshot.max_weight,
        permission_snapshot=snapshot,
    )


def build_principal_from_ticket(user_id: int, username: str) -> AuthPrincipal:
    """从下载票据构建仅含身份标识、不带权限的 ``AuthPrincipal``。

    Args:
        user_id: 票据携带的用户 ID。
        username: 票据携带的用户名字符串。

    Returns:
        无权限的 ``AuthPrincipal`` 实例。
    """
    return AuthPrincipal.from_download_ticket(
        user_id=user_id,
        username=username or "",
    )


def check_permission(
    principal: AuthPrincipal,
    capability: str | Sequence[str],
    *,
    mode: Literal["any", "all"] = "any",
    context: PermissionContextInput = None,
) -> bool:
    """检查主体是否拥有指定权限（支持可选 LP 上下文）。

    Args:
        principal: 待评估的已认证主体。
        capability: 单个权限码或权限码序列。
        mode: 多个权限码时的判定模式（``"any"`` 或 ``"all"``）。
        context: 可选的 LuckPerms 权限上下文。

    Returns:
        鉴权通过返回 ``True``，否则返回 ``False``。
    """
    if principal.is_disabled:
        return False
    if principal.is_superuser:
        return True
    if isinstance(capability, str):
        return principal.has_permission(capability, context=context)
    codes = [str(c) for c in capability if c]
    if not codes:
        return True
    if mode == "all":
        return principal.has_all(*codes, context=context)
    return principal.has_any(*codes, context=context)
