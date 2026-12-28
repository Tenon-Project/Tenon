"""有界慢响应路由执行通道的宿主精确授权分配。"""
from __future__ import annotations

from src.plugin_sdk.optional_member import read_optional_member

import inspect
import re
from dataclasses import dataclass

from src.apps.plugin.core.sandbox import host_runtime_context, trusted_internal_imports


# 本通道只接受字面量路由片段与单个规范 UUID。
# 不得将其误认为通用的可配置超时覆盖机制。
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_COMPONENT = re.compile(r"[a-zA-Z0-9_-]+")
_PARAMETER = re.compile(r"<uuid:([a-zA-Z_][a-zA-Z0-9_]*)>")


@dataclass(frozen=True)
class RouteExecutionGrant:
    """单条路由执行授权：所有者插件、路由路径与所需权限码。"""

    owner_plugin_id: str
    route_path: str
    permission: str


def _matches_route(plugin_id, path, request_path, route_kwargs) -> bool:
    """校验请求路径与授权路由模式及路径参数完全一致。"""
    if type(path) is not str or type(request_path) is not str:
        return False
    pattern = []
    parameters = set()
    for part in path.split("/"):
        match = _PARAMETER.fullmatch(part)
        if match:
            name = match.group(1)
            if parameters:
                return False
            parameters.add(name)
            pattern.append(f"(?P<{name}>{_UUID})")
        elif _COMPONENT.fullmatch(part):
            pattern.append(re.escape(part))
        else:
            return False
    if not parameters or set(route_kwargs) != parameters:
        return False
    prefix = re.escape(f"/api/plugins/{plugin_id}/")
    matched = re.fullmatch(prefix + "/".join(pattern), request_path)
    return bool(matched and all(matched.group(key) == str(route_kwargs[key]) for key in parameters))


def _live(grant: RouteExecutionGrant) -> bool:
    """核对授权记录当前仍存在于宿主授权表；异常时视为失效。"""
    try:
        with trusted_internal_imports(), host_runtime_context():
            from src.apps.plugin.models import PluginRouteExecutionGrant
            return PluginRouteExecutionGrant.objects.filter(
                owner_plugin_id=grant.owner_plugin_id,
                route_path=grant.route_path,
                permission=grant.permission,
            ).exists()
    except Exception:
        return False


def registered_route_execution_grant(*, plugin_id, path, permission, handler, methods, authentication, resource_scope):
    """注册时冻结候选授权，使普通 GET 请求免于数据库查询。

    Args:
        plugin_id: 路由所属插件标识。
        path: 路由路径模式。
        permission: 所需权限码。
        handler: 路由 handler。
        methods: 允许的 HTTP 方法列表。
        authentication: 认证要求。
        resource_scope: 资源作用域声明。

    Returns:
        满足条件且授权在表时返回 RouteExecutionGrant；否则返回 None。
    """
    if (methods != ["GET"] or authentication != "user" or resource_scope
            or inspect.iscoroutinefunction(handler) or not isinstance(permission, str)
            or not permission or type(path) is not str):
        return None
    parts = path.split("/")
    if (sum(bool(_PARAMETER.fullmatch(part)) for part in parts) != 1
            or any(not (_COMPONENT.fullmatch(part) or _PARAMETER.fullmatch(part)) for part in parts)):
        return None
    grant = RouteExecutionGrant(plugin_id, path, permission)
    return grant if _live(grant) else None


def select_route_execution_grant(*, plugin_id, handler, context, actor_user_id, request, route_kwargs, routes):
    """仅选择真实注册、已认证且宿主授权当前有效的路径。

    Args:
        plugin_id: 路由所属插件标识。
        handler: 当前路由 handler。
        context: 插件调用上下文。
        actor_user_id: 最终用户主键。
        request: 当前 HTTP 请求。
        route_kwargs: 路由路径参数。
        routes: 候选路由列表。

    Returns:
        命中的 RouteExecutionGrant；无合规候选返回 None。
    """
    if (context.sandbox_disabled or actor_user_id is None
            or inspect.iscoroutinefunction(handler) or read_optional_member(request, lambda member: member.method, None) != "GET"):
        return None
    for route in routes:
        grant = route.get("_execution_grant")
        if type(grant) is not RouteExecutionGrant:
            continue
        permission = route.get("required_permission")
        path = route.get("path")
        if (grant != RouteExecutionGrant(plugin_id, path, permission)
                or route.get("handler") is not handler or route.get("methods") != ["GET"]
                or route.get("authentication") != "user" or route.get("resource_scope")
                or type(permission) is not str or not permission
                or not _matches_route(plugin_id, path, read_optional_member(request, lambda member: member.path_info, ''), route_kwargs)):
            continue
        if _live(grant):
            return grant
    return None


def require_current_route_execution_grant(plugin_id: str, grant) -> None:
    """执行前强制核对授权仍有效；无效或已撤销时拒绝。

    Args:
        plugin_id: 期望的授权所有者插件标识。
        grant: 待核对的路由执行授权。

    Raises:
        ValueError: 授权类型不符、所有者不匹配或已被撤销。
    """
    if type(grant) is not RouteExecutionGrant or grant.owner_plugin_id != plugin_id or not _live(grant):
        raise ValueError("Invalid or revoked host route execution grant")
