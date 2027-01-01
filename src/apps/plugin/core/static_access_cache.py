"""插件静态资源与前端清单的高性能受控缓存层。

设计目标：
- 消除单次静态资源请求重复查库（Plugin / User / UserLoginDevice / 全量权限树）和全目录 stat。
- 严格保留权限撤销、用户禁用、会话吊销与插件禁用的即时生效：
  - 插件启停/重载/升级/卸载时立即递增跨进程修订号并清空本进程缓存；
  - 用户禁用、会话撤销或权限变更时立即删除对应用户静态状态键；
  - 任何缓存未命中或修订号变化立即回源主库校验，绝不用过期缓存替代权限检查。
"""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from typing import Any

from django.core.cache import cache

from src.apps.plugin.core.frontend_builder import (
    invalidate_frontend_manifest_cache,
    read_verified_frontend_manifest,
)
from src.util.cache_keys import (
    CACHE_KEY_PLUGIN_RUNTIME_REV,
    CACHE_PREFIX_PLUGIN_STATIC_USER,
)


@dataclass(frozen=True)
class PluginStaticMeta:
    plugin_id: str
    enabled: bool
    plugin_dir: str
    version: str
    build_hash: str
    api_compat_version: str
    frontend_manifest: dict[str, Any] | None
    required_permissions_any: tuple[str, ...]
    allows_any_authenticated: bool
    fetched_at: float


_META_LOCK = threading.Lock()
_META_CACHE: dict[str, tuple[int, PluginStaticMeta]] = {}
_LOCAL_REV = 0
_META_TTL_SECONDS = 30.0
_REV_CHECK_TTL_SECONDS = 1.0
_LAST_REV_CHECK_AT = 0.0
_LAST_REMOTE_REV = 0


def get_plugin_runtime_revision(*, force: bool = False) -> int:
    """读取跨进程插件运行时修订号（1 秒本地节流读 Redis，写操作立即递增）。"""
    global _LAST_REV_CHECK_AT, _LAST_REMOTE_REV
    now = time.monotonic()
    if not force and (now - _LAST_REV_CHECK_AT) < _REV_CHECK_TTL_SECONDS:
        return max(_LOCAL_REV, _LAST_REMOTE_REV)
    try:
        raw = cache.get(CACHE_KEY_PLUGIN_RUNTIME_REV)
        remote = int(raw or 0)
    except Exception:
        remote = _LAST_REMOTE_REV
    _LAST_REV_CHECK_AT = now
    _LAST_REMOTE_REV = remote
    return max(_LOCAL_REV, remote)


def bump_plugin_runtime_revision(plugin_id: str | None = None) -> int:
    """插件启停/重载/升级/卸载时立即递增修订号并清空相关进程缓存。"""
    global _LOCAL_REV, _LAST_REMOTE_REV, _LAST_REV_CHECK_AT
    new_rev = max(_LOCAL_REV, _LAST_REMOTE_REV) + 1
    try:
        if not cache.add(CACHE_KEY_PLUGIN_RUNTIME_REV, new_rev, timeout=None):
            new_rev = int(cache.incr(CACHE_KEY_PLUGIN_RUNTIME_REV))
    except Exception:
        try:
            cache.set(CACHE_KEY_PLUGIN_RUNTIME_REV, new_rev, timeout=None)
        except Exception:
            pass
    _LOCAL_REV = new_rev
    _LAST_REMOTE_REV = new_rev
    _LAST_REV_CHECK_AT = time.monotonic()
    with _META_LOCK:
        if plugin_id:
            entry = _META_CACHE.pop(plugin_id, None)
            if entry and entry[1].plugin_dir:
                invalidate_frontend_manifest_cache(entry[1].plugin_dir)
        else:
            _META_CACHE.clear()
            invalidate_frontend_manifest_cache(None)
    return new_rev


def _collect_plugin_frontend_access_policy(plugin_id: str) -> tuple[tuple[str, ...], bool]:
    """汇总某插件所有已注册前端入口所需的权限集合与是否允许任意已登录用户访问。"""
    from src.apps.plugin.core.registry import PluginRegistry

    registry = PluginRegistry()
    perms: set[str] = set()
    allows_any = False

    all_components = registry.get_all_frontend_components()
    comp_items = all_components.get(plugin_id, []) if isinstance(all_components, dict) else all_components
    for comp in comp_items or ():
        if not isinstance(comp, dict):
            continue
        if comp.get("plugin_id") and comp.get("plugin_id") != plugin_id:
            continue
        req = str(comp.get("required_permission") or "").strip()
        if not req or req == "authenticated":
            allows_any = True
        else:
            perms.add(req)

    all_dashboards = registry.get_dashboard_modules()
    dash_items = all_dashboards.get(plugin_id, []) if isinstance(all_dashboards, dict) else all_dashboards
    for mod in dash_items or ():
        if not isinstance(mod, dict):
            continue
        if mod.get("plugin_id") and mod.get("plugin_id") != plugin_id:
            continue
        req = str(mod.get("required_permission") or "").strip()
        if not req or req == "authenticated":
            allows_any = True
        else:
            perms.add(req)

    cfg_entry = registry.get_config_entry(plugin_id)
    if isinstance(cfg_entry, dict):
        req = str(cfg_entry.get("required_permission") or "setting.manage").strip()
        if req:
            perms.add(req)

    # 若插件仅在 host_slots 或内置认证配置页存在且尚未注册组件，至少允许具备 plugin.manage / setting.manage 访问。
    if not perms and not allows_any:
        perms.update({"plugin.manage", "setting.manage"})
    return tuple(sorted(perms)), allows_any


def get_plugin_static_meta(plugin_id: str, *, force_refresh: bool = False) -> PluginStaticMeta:
    """获取插件静态分发与预编译清单元数据（带修订号校验，禁用立即生效）。"""
    rev = get_plugin_runtime_revision(force=force_refresh)
    now = time.monotonic()
    if not force_refresh:
        with _META_LOCK:
            cached = _META_CACHE.get(plugin_id)
            if cached and cached[0] == rev and (now - cached[1].fetched_at) < _META_TTL_SECONDS:
                cached_meta = cached[1]
            else:
                cached_meta = None
        if cached_meta is not None:
            from src.apps.plugin.models import Plugin

            if cached_meta.enabled and Plugin.objects.filter(name=plugin_id, status="enabled").exists():
                return cached_meta

    from src.apps.plugin.core.manager import plugin_manager
    from src.apps.plugin.models import Plugin as PluginModel

    db_plugin = PluginModel.objects.filter(name=plugin_id).only(
        "name", "status", "version", "manifest"
    ).first()
    enabled = bool(db_plugin and db_plugin.status == "enabled")
    plugin_dir = ""
    manifest_data = None
    build_hash = ""
    version = str(db_plugin.version) if db_plugin else ""
    api_compat_version = ""
    if db_plugin and isinstance(db_plugin.manifest, dict):
        api_compat_version = str(
            db_plugin.manifest.get("api_compat_version")
            or db_plugin.manifest.get("api_version")
            or "1"
        )

    if enabled:
        resolved = plugin_manager.resolve_plugin_dir(plugin_id)
        resolved_dir = resolved[0] if isinstance(resolved, tuple) else resolved
        if resolved_dir:
            plugin_dir = str(resolved_dir)
            manifest_data = read_verified_frontend_manifest(plugin_dir, plugin_id=plugin_id)
            if manifest_data:
                build_hash = str(manifest_data.get("build_hash") or "")

    required_perms, allows_any = _collect_plugin_frontend_access_policy(plugin_id) if enabled else ((), False)
    meta = PluginStaticMeta(
        plugin_id=plugin_id,
        enabled=enabled,
        plugin_dir=plugin_dir,
        version=version,
        build_hash=build_hash,
        api_compat_version=api_compat_version or "1",
        frontend_manifest=manifest_data,
        required_permissions_any=required_perms,
        allows_any_authenticated=allows_any,
        fetched_at=now,
    )
    with _META_LOCK:
        if db_plugin is not None:
            _META_CACHE[plugin_id] = (rev, meta)
    return meta


def check_user_plugin_static_permission(user_id: int | None, meta: PluginStaticMeta) -> bool:
    """校验已认证用户是否具备访问该插件前端资源的权限（不信任客户端缓存，撤权即时生效）。"""
    if not meta.enabled or not user_id:
        return False
    if meta.allows_any_authenticated:
        return True
    if not meta.required_permissions_any:
        return True
    try:
        from src.apps.auth.service import get_permission_bundle

        snapshot, effective = get_permission_bundle(int(user_id))
        if snapshot.is_superuser:
            return True
        if "*" in effective or "plugin.manage" in effective:
            return True
        return any(code in effective for code in meta.required_permissions_any)
    except Exception:
        return False


def _static_user_cache_key(user_id: int, session_id: str | None) -> str:
    return f"{CACHE_PREFIX_PLUGIN_STATIC_USER}{int(user_id)}:{session_id or '-'}"


def invalidate_static_user_state(user_id: int | None, session_id: str | None = None) -> None:
    """用户禁用、权限撤销或登录设备吊销时主动清理静态鉴权缓存。"""
    if not user_id:
        return
    try:
        cache.delete(_static_user_cache_key(int(user_id), session_id))
        if session_id:
            cache.delete(_static_user_cache_key(int(user_id), None))
    except Exception:
        pass


def verify_static_user_and_session(user_id: int, session_id: str | None) -> tuple[bool, str]:
    """直接核对账号与会话，撤销后不复用旧的授权结果。"""
    from src.apps.user_manager.models import User

    disabled = User.objects.filter(id=user_id).values_list("disable", flat=True).first()
    if disabled is None:
        return False, "NOT_AUTHENTICATED"
    if disabled:
        return False, "ACCOUNT_DISABLED"

    if session_id:
        from src.apps.auth.models import UserLoginDevice

        active = UserLoginDevice.objects.filter(
            session_id=session_id,
            user_id=user_id,
            revoked_at__isnull=True,
        ).exists()
        if not active:
            return False, "TOKEN_REVOKED"

    return True, ""
