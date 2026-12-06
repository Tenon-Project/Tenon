"""
权限服务 — PermissionService（LuckPerms 架构）

集中管理用户 LP 权限快照编译、权限目录缓存、全局有效权限码缓存、动态 TTL 与鉴权。
HTTP / WebSocket / Plugin 共用，缓存命中路径仅查询主库权限版本。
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
CACHE_TTL = CACHE_TTL_PERM_CACHE  # 最大缓存 5 分钟；有临近过期节点时按最早过期时间动态缩短 TTL
CACHE_VERSION_KEY = CACHE_KEY_USER_PERMISSIONS_VERSION
USER_VERSION_PREFIX = CACHE_KEY_USER_PERM_USER_VERSION
CACHE_STATE_KEY = "permission_snapshot"

#: 版本标识序号：与纳秒时间戳组合，保证同进程内严格唯一。
_VERSION_SEQ = itertools.count(1)
#: 版本在编译期间变化时的最大重试次数（每次重试都重新读取缓存，不会重复编译）。
_MAX_VERSION_ATTEMPTS = 2
#: 每进程探测主库持久化脏标记的最小间隔（秒），保证健康热路径 0 SQL。
_DIRTY_PROBE_INTERVAL = 5.0
#: 缓存恢复探测的最小间隔（秒）。
_RECOVERY_RETRY_INTERVAL = 2.0
#: 持久化待失效用户列表上限。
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
    """生成全局唯一的版本标识（纳秒时间戳 + 进程内序号，无需比较大小）。"""
    return f"{time.time_ns():020d}.{next(_VERSION_SEQ):06d}"


def _in_atomic_block() -> bool:
    """判断当前是否位于数据库事务中（事务内禁止写共享缓存，避免发布未提交快照）。"""
    try:
        return bool(connection.in_atomic_block)
    except Exception:  # pragma: no cover - 连接不可用的极端情形
        return True


def reset_permission_cache_state() -> None:
    """清空进程内缓存降级状态（供缓存故障恢复与测试使用）。"""
    with _state_lock:
        _state["degraded"] = False
        _state["dirty"] = False
        _state["loaded_at"] = 0.0
        _state["recovery_at"] = 0.0
        _state["persisted_at"] = 0.0
        _pending_users.clear()


def _note_cache_failure(reason: str, error: object, *, user_id: int | None = None) -> None:
    """登记一次缓存故障：置进程内降级标记，写入/失效失败或达探测间隔时立即持久化脏标记。"""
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
    """尽力把脏标记、递增持久代次与待失效用户写入主库；主库不可用时仅保留进程内状态。"""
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
    """读取主库持久化脏标记（读取异常时 fail-closed 返回 True，降为回源）。"""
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
    """按版本条件清除主库持久化脏标记（禁止无版本条件覆盖新产生的脏记录；失败返回 False）。"""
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
    """降级安全的缓存读取：任何缓存异常都只标记降级，不影响调用方。"""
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
    """降级安全的缓存写入：事务内默认跳过，失败只标记降级并返回 ``False``。

    :param key: 缓存键
    :param value: 缓存值
    :param timeout: 过期秒数（``None`` 表示永不过期）
    :param user_id: 关联用户 ID（用于降级期间的待失效登记）
    :param allow_in_atomic: 事务内是否仍允许写入；仅适用于代次/版本计数器这类单调值，
        绝不用于发布可能被回滚的快照数据
    :return: 是否写入成功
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
    """降级安全的 ``cache.add``；失败返回 ``False``（调用方随后回读当前值）。"""
    try:
        return bool(cache.add(key, value, timeout=timeout))
    except Exception as exc:
        _note_cache_failure("add", exc)
        return False


def _cache_delete(key: str, *, user_id: int | None = None) -> None:
    """降级安全的缓存删除。"""
    try:
        cache.delete(key)
    except Exception as exc:
        _note_cache_failure("delete", exc, user_id=user_id)


def safe_cache_get(key: str) -> Any:
    """供权限引擎复用的降级安全缓存读取（异常时返回 ``None`` 触发回源）。"""
    return _cache_get(key)


def safe_cache_set(key: str, value: Any, *, timeout: int | None = None) -> bool:
    """供权限引擎复用的降级安全缓存写入（事务内自动跳过，返回是否写入成功）。"""
    return _cache_set(key, value, timeout=timeout)


def _read_version(key: str, *, user_id: int | None = None) -> str | None:
    """读取版本值；缓存不可用时返回 ``None``。"""
    raw = _cache_get(key, user_id=user_id)
    if raw is None:
        return None
    return str(raw)


def bump_global_permission_version_in_tx() -> int | None:
    """在当前业务事务内原子递增全局权限代次（跨进程权威版本，不依赖异步缓存写入）。

    仅执行单行索引更新，不额外获取图锁或父表锁；若状态行尚未建立，则用 savepoint 安全创建。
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
    """在当前业务事务内原子递增单用户权威修订号（跨进程即刻生效）。

    用户已不存在时跳过；级联删除由信号入口排除。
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
    except Exception as exc:
        Log.warning(f"[权限缓存] 事务内推进用户修订号失败: user_id={uid}, error={exc}")


def current_permission_generation() -> str:
    """读取主库提交后的权威全局权限代次；读取异常时返回进程内唯一代次（fail-closed 回源）。"""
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
    """兼容旧调用点：读取全局权限缓存代次。"""
    return current_permission_generation()


def current_user_permission_version(user_id: int) -> str:
    """读取主库提交后的权威单用户修订版本；读取异常时返回唯一版本（fail-closed 回源）。"""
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
    """通过单次轻量 SQL 同步读取主库权威 `(global_generation, user_revision)`。

    读取异常时返回进程内唯一版本号（fail-closed 回源）。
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
    """在读取开始时以单次数据库查询捕获 (全局权威代次, 单用户权威修订号)。"""
    return _read_authoritative_versions(user_id)


def permission_cache_key(
    user_id: int,
    *,
    generation: str | None = None,
    user_version: str | None = None,
) -> str:
    """构造用户快照缓存 key（由全局代次与单用户版本共同决定）。"""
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
    """构造用户有效权限码缓存 key（与快照同代同版本）。"""
    if generation is None or user_version is None:
        pinned_generation, pinned_user_version = _pinned_versions(user_id)
        generation = generation if generation is not None else pinned_generation
        user_version = user_version if user_version is not None else pinned_user_version
    return f"{CACHE_KEY_USER_PERM_CODES}:v{generation}:u{user_version}:{int(user_id)}"


def _catalog_cache_key(generation: str | None = None) -> str:
    """构造权限目录缓存 key。"""
    gen = generation if generation is not None else current_permission_generation()
    return f"{CACHE_KEY_PERM_CATALOG}:v{gen}"


def _catalog_items_cache_key(generation: str | None = None) -> str:
    """构造权限目录展示项缓存 key。"""
    gen = generation if generation is not None else current_permission_generation()
    return f"{CACHE_KEY_PERM_CATALOG_ITEMS}:v{gen}"


def invalidate_all() -> None:
    """O(1) 失效所有用户权限、组拓扑图与目录缓存；旧代次的 key 等待 TTL 自然过期。

    先推进主库权威持久代次，再尽力同步写入缓存代次键；缓存不可用时登记降级脏标记。
    """
    db_ver = bump_global_permission_version_in_tx()
    gen_val = f"db{int(db_ver)}" if db_ver is not None else _new_version_id()
    if not _cache_set(CACHE_VERSION_KEY, gen_val, timeout=None, allow_in_atomic=True):
        Log.warning("[权限缓存] 全局代次推进失败，已登记降级脏标记")


def permission_cache_is_degraded() -> bool:
    """返回当前进程是否处于权限缓存降级状态，并在恢复后 flush 降级期间丢失的失效。

    健康状态下每进程最多每 30 秒读取一次主库持久化脏标记，热路径保持 0 次数据库查询。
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
    """缓存恢复可用时推进代次并按持久版本条件清空脏标记，防止覆盖并发新失效。"""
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
    if snapshot.earliest_expiry_ts is None:
        return CACHE_TTL
    remaining = snapshot.earliest_expiry_ts - time.time()
    if remaining <= 0:
        return 1
    return max(1, min(CACHE_TTL, int(math.ceil(remaining))))


def get_active_permission_codes(*, generation: str | None = None) -> tuple[str, ...]:
    """获取所有活跃权限码元组（按代次缓存，避免高频查 ``PermissionCode`` 表）。

    :param generation: 读取开始时固定的全局代次；缺省读取当前代次
    :return: 按权限码排序的元组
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
    """获取前端展示用权限目录列表（按代次缓存，事务内完全绕过共享缓存与代次探测）。"""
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

    - 事务内读取强制绕过共享缓存直接实时编译，避免敏感写入前/后读到未提交前旧快照；
    - 先检测降级与补失效再固定读取主库权威版本，写入前复核降级状态与版本号一致性。

    :param user_id: 用户 ID
    :param versions: 调用方在同一请求开始时已固定的 ``(global_gen, user_version)``
    :return: 用户权限快照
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
    """读取用户相关版本；缓存降级时返回进程内唯一版本，从而强制回源编译。"""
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
    """按指定版本（缺省为当前版本）读取用户快照缓存；降级或反序列化失败时返回 ``None``。"""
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
    """编译用户快照；编译异常时按零权限降级（fail-closed）。"""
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

    超管额外以 ``"*"`` 开头。全局上下文查询命中按权威版本分代的共享缓存（0 次重权限表查询）；
    事务内调用强制实时编译且不发布缓存。

    :param user_id: 用户 ID
    :param context: 权限上下文；``None`` 或空映射表示全局上下文
    :param versions: 调用方在同一请求内已固定的 ``(global_gen, user_version)``
    :return: 有效权限码元组
    """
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
            pinned = None

    snapshot = get_permission_snapshot(uid, versions=versions)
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
    """获取用户当前生效的权限组 ID 元组。"""
    return get_permission_snapshot(user_id).group_ids


def get_primary_role(user_id: int):
    """获取用户权重最高的生效权限组（用于列表摘要展示）。"""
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
    """检查用户是否拥有全局生效的内置 super_admin 权限组。"""
    return get_permission_snapshot(user_id).is_superuser


def invalidate(user_id: int) -> None:
    """失效指定用户的权限快照与有效权限码缓存（不影响其他用户与组拓扑缓存）。"""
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
    """从 JWT TokenPayload 构建 AuthPrincipal（权威版本固定 + LP 权限快照缓存）。"""
    if payload.is_node:
        return AuthPrincipal.from_node(node_uuid=payload.node_uuid or "")

    pinned = _pinned_versions(payload.user_id)
    snapshot = get_permission_snapshot(payload.user_id, versions=pinned)
    perms = get_permissions(payload.user_id, versions=pinned)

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
    """从下载票据构建 AuthPrincipal（无权限，仅身份标识）。"""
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
    """检查 principal 是否拥有指定权限（支持单码、列表 any/all 及 LP 上下文）。"""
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
