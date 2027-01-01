"""插件版本更新与权限撤销的跨进程实时事件流与轻量状态复核服务。

严格分离两类通知：
1. ``plugin_updated``：插件启用、升级或重载导致构建指纹/版本变更（前端按编辑态保护自动或提示切换）。
2. ``plugin_revoked``：插件禁用/卸载或用户权限被撤销（前端立即断订阅、清缓存并退出受限页面）。
"""
from __future__ import annotations

import time
from typing import Any

from src.apps.plugin.core.static_access_cache import (
    bump_plugin_runtime_revision,
    get_plugin_runtime_revision,
    get_plugin_static_meta,
    invalidate_static_user_state,
)
from src.util.sse_stream import attach_sse_event_id, publish_compatible_sse_event

PLUGIN_RUNTIME_STREAM_PATH = "/api/plugins/runtime-events/stream"
PLUGIN_RUNTIME_STREAM_PURPOSE = "plugin_runtime_events"
PLUGIN_RUNTIME_BROADCAST_CHANNEL = "plugin_runtime_events:all"


def plugin_runtime_user_channel(user_id: int) -> str:
    return f"plugin_runtime_events:user:{int(user_id)}"


def publish_plugin_updated(
    plugin_id: str,
    *,
    version: str = "",
    build_hash: str = "",
    api_compat_version: str = "1",
    reason: str = "updated",
) -> None:
    """广播插件版本/构建产物更新事件（覆盖所有在线标签页）。"""
    rev = bump_plugin_runtime_revision(plugin_id)
    meta = get_plugin_static_meta(plugin_id, force_refresh=True)
    payload = attach_sse_event_id(
        {
            "kind": "plugin_updated",
            "plugin_id": plugin_id,
            "version": version or meta.version,
            "build_hash": build_hash or meta.build_hash,
            "api_compat_version": api_compat_version or meta.api_compat_version,
            "reason": reason,
            "runtime_revision": rev,
            "ts": round(time.time(), 3),
        }
    )
    try:
        publish_compatible_sse_event(
            PLUGIN_RUNTIME_BROADCAST_CHANNEL,
            "plugin_updated",
            payload,
            log_prefix="PluginRuntimeSSE",
        )
    except Exception:
        pass


def publish_plugin_revoked(
    *,
    reason: str,
    plugin_id: str = "",
    user_id: int | None = None,
) -> None:
    """广播插件禁用/卸载或用户权限撤销事件（触发前端立即断订阅、清敏感数据与退出）。"""
    rev = bump_plugin_runtime_revision(plugin_id or None) if plugin_id else get_plugin_runtime_revision()
    if user_id:
        invalidate_static_user_state(user_id)
    payload = attach_sse_event_id(
        {
            "kind": "plugin_revoked",
            "reason": reason,
            "plugin_id": plugin_id,
            "user_id": int(user_id) if user_id else None,
            "runtime_revision": rev,
            "ts": round(time.time(), 3),
        }
    )
    channels = [PLUGIN_RUNTIME_BROADCAST_CHANNEL]
    if user_id:
        channels = [plugin_runtime_user_channel(int(user_id))]
    for ch in channels:
        try:
            publish_compatible_sse_event(
                ch,
                "plugin_revoked",
                payload,
                log_prefix="PluginRuntimeSSE",
            )
        except Exception:
            pass


def build_runtime_state_snapshot(user_id: int | None) -> dict[str, Any]:
    """返回当前所有已启用插件的构建指纹与当前用户的权限修订号，供前端重连/切回可见/导航复核。"""
    from src.apps.plugin.models import Plugin as PluginModel

    enabled_names = list(
        PluginModel.objects.filter(status="enabled").values_list("name", flat=True)
    )
    from src.apps.plugin.core.static_access_cache import check_user_plugin_static_permission

    plugins: dict[str, dict[str, Any]] = {}
    for plugin_id in enabled_names:
        meta = get_plugin_static_meta(plugin_id)
        if not check_user_plugin_static_permission(user_id, meta):
            continue
        plugins[plugin_id] = {
            "version": meta.version,
            "build_hash": meta.build_hash,
            "api_compat_version": meta.api_compat_version,
            "frontend_ready": bool(meta.frontend_manifest is not None),
        }

    authz_revision = ""
    if user_id:
        from src.apps.auth.service import current_permission_generation, current_user_permission_version

        authz_revision = f"{current_permission_generation()}:{current_user_permission_version(int(user_id))}"

    return {
        "runtime_revision": get_plugin_runtime_revision(),
        "authz_revision": authz_revision,
        "plugins": plugins,
        "ts": round(time.time(), 3),
    }
