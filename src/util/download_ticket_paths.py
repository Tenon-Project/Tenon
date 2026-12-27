"""一次性下载票据（download_ticket）的可用路径注册表。

下载票据用于浏览器无法设置 ``Authorization`` 头的直链下载/静态资源场景
（头像、帮助文档附件、插件前端资源、节点文件下载、审计导出等）。票据本身
不绑定权限，因此认证层必须把它的适用范围限制在只读资源端点上，禁止用它
认证其他业务接口（尤其是状态变更接口与 SSE 频道订阅）。

新增允许路径时必须同时补充安全测试，避免票据作用域被悄然放大。
"""
from __future__ import annotations

import re

#: 精确匹配的只读下载/资源端点。
DOWNLOAD_TICKET_EXACT_PATHS: frozenset[str] = frozenset({
    "/api/users/me/avatar",
    "/api/nodes/import/template",
    "/api/nodes/terminal-records/download",
    "/api/audit/terminal-records/download",
    "/api/audit/export",
})

#: 前缀匹配的只读资源目录（帮助文档附件与插件前端静态资源）。
DOWNLOAD_TICKET_PREFIX_PATHS: tuple[str, ...] = (
    "/api/help/assets/",
)


def _is_node_file_download_path(path: str) -> bool:
    """判断路径是否匹配节点文件管理器下载路由。

    匹配格式：``/api/nodes/<node_uuid>/files/download/<file_hash>``。

    Args:
        path: 规范化后的请求路径字符串。

    Returns:
        匹配成功返回 ``True``，否则返回 ``False``。
    """
    prefix = "/api/nodes/"
    marker = "/files/download/"
    if not path.startswith(prefix) or marker not in path:
        return False
    node_uuid, _, file_hash = path[len(prefix):].partition(marker)
    return bool(node_uuid) and bool(file_hash) and "/" not in node_uuid and "/" not in file_hash


def _is_plugin_static_path(path: str) -> bool:
    """判断路径是否匹配插件前端静态资源路由。

    匹配格式：``/api/plugins/<plugin_id>/static/<path>``。

    Args:
        path: 规范化后的请求路径字符串。

    Returns:
        匹配成功返回 ``True``，否则返回 ``False``。
    """
    prefix = "/api/plugins/"
    marker = "/static/"
    if not path.startswith(prefix) or marker not in path:
        return False
    plugin_id, _, asset_path = path[len(prefix):].partition(marker)
    return bool(plugin_id) and bool(asset_path) and "/" not in plugin_id


def registered_download_stream_route(path: str):
    """仅匹配已显式授权且处于启用状态的插件 GET 下载流路由。

    Args:
        path: 待校验的 HTTP 请求路径。

    Returns:
        唯一命中时返回 ``(owner, route_dict)``，否则返回 ``None``。
    """
    value=str(path or "")
    prefix="/api/plugins/"
    if not value.startswith(prefix) or value.endswith("/") or any(x in value for x in ("//","?","#","\\")):
        return None
    owner,sep,relative=value[len(prefix):].partition("/")
    if not sep or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}",owner) or not relative:
        return None
    try:
        from src.apps.plugin.core.registry import PluginRegistry
        from src.apps.plugin.api.plugin_api import _match_plugin_route
        reg=PluginRegistry();ctx=reg.get_context(owner)
        if ctx is None or "api.route.download_stream" not in set(ctx.permissions or ()):
            return None
        candidates=[route for route in reg.get_all_api_routes().get(owner,[])
            if route.get("download_stream") is True and route.get("authentication")=="user"
            and route.get("methods")==["GET"] and route.get("required_permission")
            and _match_plugin_route(route['path'],relative) is not None]
        return (owner,candidates[0]) if len(candidates)==1 else None
    except Exception:
        return None


def is_registered_download_stream_path(path: str) -> bool:
    """判断路径是否命中已授权的插件下载流路由。

    Args:
        path: 待校验的 HTTP 请求路径。

    Returns:
        命中时返回 ``True``，否则返回 ``False``。
    """
    return registered_download_stream_route(path) is not None

def is_download_ticket_path_allowed(path: str) -> bool:
    """判断路径是否允许使用一次性下载票据认证。

    Args:
        path: 请求路径（``request.path_info``）。

    Returns:
        命中只读下载或静态资源注册表时返回 ``True``，否则返回 ``False``。
    """
    normalized = str(path or "")
    if not normalized:
        return False
    if normalized in DOWNLOAD_TICKET_EXACT_PATHS:
        return True
    if any(normalized.startswith(prefix) for prefix in DOWNLOAD_TICKET_PREFIX_PATHS):
        return True
    return (
        _is_node_file_download_path(normalized)
        or _is_plugin_static_path(normalized)
        or is_registered_download_stream_path(normalized)
    )
