"""
动态 WebSocket 路由器

支持插件在运行时注册 WebSocket 路由，无需修改 routing.py。
路由格式：/api/plugins/{plugin_id}/ws/{path}

使用方式：
1. 插件在 plugin.yaml 中声明 ws.route 权限
2. 插件在 on_load() 中调用 register_ws_route()
3. DynamicWSRouter 自动将匹配的请求路由到对应的 Consumer
"""

import re
import time
from typing import Dict, Optional, Type

from channels.consumer import AsyncConsumer
from channels.routing import URLRouter
from django.urls import re_path

from src.plugin_sdk.logger import Log


# 路径验证正则：允许字面量段和 Django path converter 段
LITERAL_SEGMENT_PATTERN = re.compile(r'^[a-zA-Z0-9_-]+$')
PATH_CONVERTER_PATTERN = re.compile(
    r'^<(?:(?P<converter>str|int|slug|uuid|path):)?(?P<name>[a-zA-Z_][a-zA-Z0-9_]*)>$'
)
PATH_CONVERTER_REGEX = {
    'str': r'[^/]+',
    'int': r'[0-9]+',
    'slug': r'[-a-zA-Z0-9_]+',
    'uuid': r'[0-9a-fA-F-]{36}',
    'path': r'.+',
}


def _route_path_to_regex(route_path: str) -> str:
    """把路由路径编译为 Django re_path 正则。

    Args:
        route_path: 以斜杠分隔的路由路径，允许字面量段与 Django path converter 段。

    Returns:
        可用于 ``re_path`` 的正则表达式字符串。

    Raises:
        ValueError: 路径为空、含穿越段、converter 非法/重名/不在末段或字面量段不合法。
    """
    if not route_path:
        raise ValueError("Route path cannot be empty")

    segments = [segment for segment in route_path.strip('/').split('/') if segment]
    if not segments:
        raise ValueError("Route path cannot be empty")

    regex_segments: list[str] = []
    converter_names: set[str] = set()
    for index, segment in enumerate(segments):
        if segment in {'.', '..'}:
            raise ValueError(f"Path traversal detected: {route_path}")

        converter_match = PATH_CONVERTER_PATTERN.match(segment)
        if converter_match:
            converter = converter_match.group('converter') or 'str'
            converter_regex = PATH_CONVERTER_REGEX.get(converter)
            if not converter_regex:
                raise ValueError(f"Unsupported path converter: {converter}")
            name = converter_match.group('name')
            if name in converter_names:
                raise ValueError(f"Duplicate path converter name: {name}")
            converter_names.add(name)
            if converter == 'path' and index != len(segments) - 1:
                raise ValueError("Path converter must be the final route segment")
            regex_segments.append(f"(?P<{name}>{converter_regex})")
            continue

        if not LITERAL_SEGMENT_PATTERN.match(segment):
            raise ValueError(
                f"Invalid path segment: {segment}. "
                "Only alphanumeric, hyphen, underscore and Django path converters are allowed."
            )
        regex_segments.append(re.escape(segment))

    return '/'.join(regex_segments)


# 静态路由路径前缀（不能被插件覆盖）
STATIC_ROUTE_PREFIXES = ['node/', 'message']

#: 已建立的插件 WS 连接重查宿主鉴权的最小间隔（秒）；0 表示逐帧重查。
#: 撤销/过期为宿主单方面事实，不能只在 connect 时判定一次。
AUTHZ_RECHECK_INTERVAL_SECONDS = 5.0


class DynamicWSRouter:
    """动态 WebSocket 路由器

    支持静态路由 + 动态插件路由。
    插件路由格式：/api/plugins/{plugin_id}/ws/{path}
    """

    def __init__(self, static_routes):
        """初始化路由器

        Args:
            static_routes: 静态 WebSocket 路由列表（来自 routing.py）
        """
        self._static_routes = static_routes
        self._plugin_routes: Dict[str, Dict[str, dict]] = {}  # 结构：plugin_id -> {path -> route_info}
        self._url_router: Optional[URLRouter] = None
        self._needs_rebuild = True
        #: 连接存续期内重查宿主鉴权的节流间隔（秒）
        self.authz_recheck_interval_seconds = AUTHZ_RECHECK_INTERVAL_SECONDS

    def register_route(
        self,
        plugin_id: str,
        route_path: str,
        consumer_class: Type[AsyncConsumer],
        required_permission: str = None,
        *,
        resource_scope: str = '',
        resource_param: str = '',
    ):
        """注册插件 WebSocket 路由

        Args:
            plugin_id: 插件ID
            route_path: 路由路径（相对于 /api/plugins/{plugin_id}/ws/）
            consumer_class: WebSocket Consumer 类
            required_permission: 所需权限
            resource_scope: 可选宿主前置资源作用域（"" | "node" | "node_group"）
            resource_param: 可选资源参数名

        Raises:
            ValueError: 路径无效或冲突
        """
        if '..' in route_path or route_path.startswith('/'):
            raise ValueError(f"Path traversal detected: {route_path}")

        if len(route_path) > 100:
            raise ValueError(f"Path too long: {route_path}")

        clean_scope = str(resource_scope or '').strip()
        if clean_scope and clean_scope not in {'node', 'node_group'}:
            raise ValueError(f"Unsupported WS resource_scope: {clean_scope}")

        for prefix in STATIC_ROUTE_PREFIXES:
            if route_path.startswith(prefix) or route_path == prefix.rstrip('/'):
                raise ValueError(f"Cannot override static route: {prefix}")

        for other_plugin_id, routes in self._plugin_routes.items():
            if other_plugin_id != plugin_id:
                for existing_path, route_info in routes.items():
                    if existing_path == route_path:
                        Log.warning(
                            f"[PluginWSRouter] Route conflict: {plugin_id}/{route_path} "
                            f"conflicts with {other_plugin_id}/{existing_path}"
                        )

        if plugin_id not in self._plugin_routes:
            self._plugin_routes[plugin_id] = {}

        self._plugin_routes[plugin_id][route_path] = {
            'consumer_class': consumer_class,
            'required_permission': required_permission,
            'resource_scope': clean_scope,
            'resource_param': str(resource_param or '').strip(),
        }

        self._needs_rebuild = True
        Log.debug(f"[PluginWSRouter] 注册插件 WS 路由: {plugin_id}/{route_path}")

    def unregister_route(self, plugin_id: str, route_path: str = None):
        """注销插件 WebSocket 路由

        Args:
            plugin_id: 插件ID
            route_path: 路由路径（为None时注销该插件所有路由）
        """
        if plugin_id not in self._plugin_routes:
            return

        if route_path:
            self._plugin_routes[plugin_id].pop(route_path, None)
            if not self._plugin_routes[plugin_id]:
                del self._plugin_routes[plugin_id]
        else:
            del self._plugin_routes[plugin_id]

        self._needs_rebuild = True
        Log.info(f"[PluginWSRouter] 注销插件 {plugin_id} 的 WS 路由")

    def _build_url_router(self) -> URLRouter:
        """构建 URL 路由器（包含静态 + 动态路由）"""
        routes = list(self._static_routes)

        for plugin_id, plugin_routes in self._plugin_routes.items():
            for route_path, route_info in plugin_routes.items():
                consumer_class = route_info['consumer_class']

                full_path = f"api/plugins/{plugin_id}/ws/{route_path}"
                full_regex = _route_path_to_regex(full_path)

                # 使用 re_path 以支持路径参数
                if route_info.get('required_permission') == 'allowAny':
                    consumer_application = consumer_class.as_asgi()
                else:
                    consumer_application = self._bound_plugin_consumer_asgi(
                        plugin_id,
                        consumer_class,
                        route_info=route_info,
                    )
                routes.append(
                    re_path(
                        rf"^{full_regex}/?$",
                        consumer_application,
                    )
                )

        self._needs_rebuild = False
        return URLRouter(routes)

    @staticmethod
    def _scope_user_id(scope: dict) -> int | None:
        """读取 JWT 中间件已验证的最终用户身份，拒绝匿名与节点连接。"""
        if not isinstance(scope, dict) or scope.get("is_node"):
            return None
        raw_user_id = scope.get("user_id")
        if isinstance(raw_user_id, bool):
            return None
        try:
            user_id = int(raw_user_id)
        except (TypeError, ValueError):
            return None
        return user_id if user_id > 0 else None

    @staticmethod
    def _sdk_context_for_plugin(plugin):
        """集中解析宿主绑定的 SDK context，避免 Consumer 触达插件内部状态。"""
        resolver = plugin._bound_sdk_context
        if callable(resolver):
            context = resolver()
            if context is not None:
                return context
        context = plugin._sdk_context
        if context is not None:
            return context
        return plugin.context

    def _ws_authz_checker(
        self,
        scope: dict,
        actor_user_id: int,
        *,
        req_perm: str,
        resource_scope: str,
        resource_param: str,
    ):
        """构造宿主侧鉴权闭包（connect 时与连接存续期重查共用）。

        Args:
            scope: ASGI WebSocket scope。
            actor_user_id: 已验证的最终用户 ID。
            req_perm: 路由声明的所需权限。
            resource_scope: 宿主前置资源作用域（"" | "node" | "node_group"）。
            resource_param: 可选的资源参数名。

        Returns:
            异步鉴权检查闭包；路由未声明权限/资源作用域时返回 ``None``
            （该路由由 Consumer 自负认证）。
        """
        if resource_scope not in ("node", "node_group") and not req_perm:
            return None

        async def _check() -> bool:
            """同步执行数据库鉴权查询并返回布尔结论。"""
            from urllib.parse import parse_qs
            from asgiref.sync import sync_to_async
            from src.apps.core.authz.service import default_authorization_service
            from src.apps.core.authz.resource import default_resource_authz_service
            from src.apps.user_manager.models import User

            def _check_ws_authz() -> bool:
                """在数据库侧校验用户权限或节点/分组资源访问权。"""
                user = User.objects.filter(id=actor_user_id, disable=False).first()
                if user is None:
                    return False
                if resource_scope in ("node", "node_group"):
                    param_name = resource_param or (
                        "node_uuid" if resource_scope == "node" else "group_id"
                    )
                    url_kwargs = (scope.get("url_route") or {}).get("kwargs") or {}
                    res_val = url_kwargs.get(param_name)
                    if not res_val:
                        raw_qs = scope.get("query_string") or b""
                        parsed_qs = parse_qs(raw_qs.decode("utf-8", errors="ignore"))
                        vals = parsed_qs.get(param_name)
                        res_val = vals[0] if vals else None
                    if not res_val:
                        return False
                    perm = req_perm or (
                        "node.view" if resource_scope == "node" else "cluster.group.read"
                    )
                    if resource_scope == "node":
                        return default_resource_authz_service.can_node(user, str(res_val), perm)
                    return default_resource_authz_service.can_group(user, str(res_val), perm)
                return default_authorization_service.check_user_permission(user, req_perm)

            return await sync_to_async(_check_ws_authz)()

        return _check

    def _bound_plugin_consumer_asgi(
        self,
        plugin_id: str,
        consumer_class: Type[AsyncConsumer],
        *,
        route_info: dict | None = None,
    ):
        """将动态插件 Consumer 固定在受信 SDK 与调用身份上下文内，并前置执行资源/权限校验。"""
        consumer_application = consumer_class.as_asgi()
        consumer_name = str(consumer_class.__name__ or "consumer")
        info = route_info or {}
        req_perm = str(info.get("required_permission") or "").strip()
        resource_scope = str(info.get("resource_scope") or "").strip()
        resource_param = str(info.get("resource_param") or "").strip()

        async def application(scope, receive, send):
            """插件 WS 连接入口：身份校验、鉴权前置并托管插件上下文运行 Consumer。"""
            actor_user_id = self._scope_user_id(scope)
            if actor_user_id is None:
                await send({"type": "websocket.close", "code": 4001})
                return

            # 宿主前置权限 / 资源作用域鉴权（支持 resource_scope="node"|"node_group"）
            checker = self._ws_authz_checker(
                scope,
                actor_user_id,
                req_perm=req_perm,
                resource_scope=resource_scope,
                resource_param=resource_param,
            )
            if checker is not None and not await checker():
                await send({"type": "websocket.close", "code": 4003})
                return

            from src.apps.plugin.core.invocation import (
                InvocationContextManager,
                create_invocation_context,
            )
            from src.apps.plugin.core.registry import PluginRegistry
            from src.plugin_sdk.runtime import bind_context, bind_plugin

            plugin = PluginRegistry().get_plugin(plugin_id)
            if plugin is None or str(plugin.plugin_id or "") != plugin_id:
                await send({"type": "websocket.close", "code": 4003})
                return
            sdk_context = self._sdk_context_for_plugin(plugin)
            if sdk_context is None:
                await send({"type": "websocket.close", "code": 4003})
                return

            invocation = create_invocation_context(
                caller_plugin_id=plugin_id,
                target_plugin_id=plugin_id,
                capability="plugin.websocket",
                callable_name=consumer_name,
                actor_user_id=actor_user_id,
            )

            # 连接存续期重查：权限被撤销 / 授权时间窗到期 / 账号被禁用都是
            # connect 之后才发生的事实，入站帧与出站推送都要按节流重查，
            # 一旦失效立即以 4003 收口（向客户端推送的最后一条不回传数据）。
            interval = float(self.authz_recheck_interval_seconds)
            state = {
                "accepted": False,
                "closed": False,
                "revoked": False,
                "checked_at": time.monotonic(),
            }

            async def _still_authorized() -> bool:
                """节流重查；返回 True 表示宿主鉴权仍成立。"""
                if checker is None:
                    return True
                if state["revoked"]:
                    return False
                now = time.monotonic()
                if now - float(state["checked_at"]) < interval:
                    return True
                state["checked_at"] = now
                if await checker():
                    return True
                state["revoked"] = True
                return False

            async def _revoke() -> None:
                """宿主单方面关闭连接（只发一次 close，不泄露后续推送）。"""
                if state["closed"]:
                    return
                state["closed"] = True
                await send({"type": "websocket.close", "code": 4003})

            async def guarded_send(message):
                """出站拦截：已建连后的业务数据先重查鉴权，失效则丢弃并关闭。"""
                message_type = str(message.get("type") or "")
                if message_type == "websocket.accept":
                    state["accepted"] = True
                elif message_type == "websocket.close":
                    # Consumer 自己关的连接不用再发第二个 close
                    state["closed"] = True
                elif state["accepted"] and message_type == "websocket.send":
                    if not await _still_authorized():
                        await _revoke()
                        return
                await send(message)

            async def guarded_receive():
                """入站拦截：已建连后的每帧先重查鉴权，失效则回 disconnect 退出。"""
                if state["accepted"] and not await _still_authorized():
                    await _revoke()
                    return {"type": "websocket.disconnect", "code": 4003}
                return await receive()

            with InvocationContextManager(invocation), bind_plugin(plugin), bind_context(sdk_context):
                try:
                    await consumer_application(scope, guarded_receive, guarded_send)
                except Exception as exc:
                    from src.apps.plugin.core.crash_dump import PluginDumpContext, capture_plugin_error_dump

                    capture_plugin_error_dump(
                        plugin_id,
                        exc,
                        context=PluginDumpContext(
                            phase="plugin.websocket",
                            callable_name=consumer_name,
                            caller_plugin_id=plugin_id,
                            request_id=invocation.request_id,
                            actor_user_id=actor_user_id,
                            route=str(scope.get("path") or ""),
                        ),
                    )
                    raise

        return application

    def get_url_router(self) -> URLRouter:
        """获取 URL 路由器（带缓存）"""
        if self._needs_rebuild or self._url_router is None:
            self._url_router = self._build_url_router()
        return self._url_router

    async def __call__(self, scope, receive, send):
        """把每条连接委托给当前路由表。

        插件 WS 路由可能在 ASGI 应用构造之后才注册，应用不得持有过期的
        URLRouter 引用。
        """
        return await self.get_url_router()(scope, receive, send)

    def get_all_routes(self) -> Dict[str, Dict[str, dict]]:
        """获取所有插件路由"""
        return dict(self._plugin_routes)

    def allows_consumer_authentication(self, request_path: str) -> bool:
        """判断路径是否声明由 Consumer 自行完成票据认证。"""
        normalized_path = str(request_path or '').strip('/')
        prefix = 'api/plugins/'
        if not normalized_path.startswith(prefix):
            return False
        remainder = normalized_path[len(prefix):]
        plugin_id, separator, route_path = remainder.partition('/ws/')
        if not separator or not plugin_id or not route_path:
            return False
        for declared_path, route_info in self._plugin_routes.get(plugin_id, {}).items():
            if route_info.get('required_permission') != 'allowAny':
                continue
            route_regex = _route_path_to_regex(str(declared_path))
            if re.fullmatch(route_regex, route_path):
                return True
        return False

    def get_route_count(self) -> int:
        """获取路由总数"""
        count = len(self._static_routes)
        for plugin_routes in self._plugin_routes.values():
            count += len(plugin_routes)
        return count


_dynamic_ws_router: Optional[DynamicWSRouter] = None


def get_dynamic_ws_router() -> DynamicWSRouter:
    """获取全局动态 WebSocket 路由器"""
    global _dynamic_ws_router
    if _dynamic_ws_router is None:
        from Tenon import routing
        _dynamic_ws_router = DynamicWSRouter(routing.websocket_urlpatterns)
    return _dynamic_ws_router


def reset_dynamic_ws_router():
    """重置全局动态 WebSocket 路由器（用于测试）"""
    global _dynamic_ws_router
    _dynamic_ws_router = None
