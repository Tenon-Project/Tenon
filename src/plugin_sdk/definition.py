"""不依赖宿主反射即可收集的显式插件声明。"""

from __future__ import annotations

import re
from types import MappingProxyType
from typing import Any, Callable, Dict, List, Optional

from src.plugin_sdk.hooks import _append_hook


# 事件名使用点分隔命名空间（如 ``plugin_domain.resource.created``）。
# 也接受 ``:`` 分隔符作为别名并归一化为 ``.``，插件在 manifest 中可按
# 更易读的书写风格任选其一。
_EVENT_NAME_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.:-]*$")


def normalize_event_name(event_name: str) -> str:
    """把事件名归一化为规范的点分隔形式。

    去除首尾空白、把 ``:`` 映射为 ``.`` 并校验形状。事件名为空或
    非法时抛出 ``ValueError``，让调用方快速失败，而不是静默订阅
    到错误主题。

    Args:
        event_name: 原始事件名。

    Returns:
        归一化后的点分隔事件名。

    Raises:
        ValueError: 事件名为空或形状非法时抛出。
    """
    name = str(event_name or "").strip().replace(":", ".")
    if not name:
        raise ValueError("event name is required")
    if not _EVENT_NAME_RE.match(name):
        raise ValueError(f"invalid event name: {event_name!r}")
    return name


class Plugin:
    """SDK 插件以 ``plugin`` 导出的模块局部注册表。"""

    def __init__(self, plugin_id: str):
        """初始化插件注册表并校验插件 ID。"""
        plugin_id = str(plugin_id or "").strip()
        if not plugin_id:
            raise ValueError("plugin_id is required")
        self.plugin_id = plugin_id
        self._handlers = {}
        self._gateway_authorizers = {}
        self._event_handlers = {}
        self._lifecycle = {}
        self._hook_routes: List[dict] = []
        self._hook_ws_routes: List[dict] = []
        self._hook_audit_actions: List[dict] = []
        self._hook_models: List[dict] = []
        self._hook_node_actions: List[dict] = []
        self._hook_events: List[dict] = []
        self._hook_scheduler_jobs: List[dict] = []
        self._hook_plugin_apis: List[dict] = []
        self._hook_plugin_hooks: List[dict] = []
        self._hook_frontend_components: List[dict] = []
        self._frozen = False

    def handler(self, name: Optional[str] = None):
        """注册处理器；可直接装饰函数，或传入名称作参数化装饰器。"""
        if callable(name):
            func = name
            return self._register_handler(func.__name__, func)

        def decorator(func: Callable):
            """参数化装饰器闭包：以显式名称登记处理器。"""
            return self._register_handler(name or func.__name__, func)

        return decorator

    def lifecycle(self, phase: str):
        """注册生命周期处理器；``phase`` 仅限 load/unload/enable/disable。"""
        phase = str(phase or "").strip()
        if phase not in {"load", "unload", "enable", "disable"}:
            raise ValueError(f"unsupported lifecycle phase: {phase}")

        def decorator(func: Callable):
            """参数化装饰器闭包：登记指定阶段的生命周期处理器。"""
            self._assert_mutable()
            if phase in self._lifecycle:
                raise ValueError(f"duplicate lifecycle handler: {phase}")
            self._lifecycle[phase] = func
            return func

        return decorator

    def event(self, name: Optional[str] = None, **kwargs: Any):
        """注册事件处理器，并同步登记到模块级 Hook 声明。"""
        if callable(name):
            func = name
            return self._register_event_handler(func.__name__, func, **kwargs)

        def decorator(func: Callable):
            """参数化装饰器闭包：以显式名称登记事件处理器。"""
            return self._register_event_handler(name or func.__name__, func, **kwargs)

        return decorator

    def freeze(self):
        """冻结注册表，之后的注册操作将被拒绝。"""
        self._frozen = True
        return self

    @property
    def handlers(self):
        """已注册处理器的只读映射。"""
        return MappingProxyType(self._handlers)

    @property
    def gateway_authorizers(self):
        """已注册网关资源授权处理器的只读映射。"""
        return MappingProxyType(self._gateway_authorizers)

    def gateway_authorizer(self, name: Optional[str] = None):
        """显式注册网关资源级访问授权处理器（供 ``access: resource`` 服务绑定）。"""
        if callable(name):
            func = name
            return self._register_gateway_authorizer(func.__name__, func)

        def decorator(func: Callable):
            """参数化装饰器闭包：按显式名称登记网关资源授权处理器。"""
            return self._register_gateway_authorizer(name or func.__name__, func)

        return decorator

    def get_gateway_authorizer(self, name: str):
        """按名称获取网关资源授权处理器，未注册时返回 ``None``。"""
        return self._gateway_authorizers.get(str(name or "").strip())

    def _register_gateway_authorizer(self, name: str, func: Callable):
        """登记网关资源授权处理器；名称为空或重复时抛出 ``ValueError``。"""
        self._assert_mutable()
        clean_name = str(name or "").strip()
        if not clean_name:
            raise ValueError("gateway authorizer name is required")
        if clean_name in self._gateway_authorizers:
            raise ValueError(f"duplicate gateway authorizer: {clean_name}")
        self._gateway_authorizers[clean_name] = func
        return func

    @property
    def events(self):
        """已注册事件处理器的只读映射。"""
        return MappingProxyType(self._event_handlers)

    def get_handler(self, name: str):
        """按名称获取处理器，未注册时返回 ``None``。"""
        return self._handlers.get(str(name or "").strip())

    def get_event_handler(self, name: str):
        """按名称获取事件处理器，未注册时返回 ``None``。"""
        return self._event_handlers.get(str(name or "").strip())

    def get_lifecycle_handler(self, phase: str):
        """按阶段获取生命周期处理器，未注册时返回 ``None``。"""
        return self._lifecycle.get(str(phase or "").strip())

    def _register_handler(self, name: str, func: Callable):
        """登记处理器；名称为空或重复时抛出 ``ValueError``。"""
        self._assert_mutable()
        name = str(name or "").strip()
        if not name:
            raise ValueError("handler name is required")
        if name in self._handlers:
            raise ValueError(f"duplicate handler: {name}")
        self._handlers[name] = func
        return func

    def _register_event_handler(self, name: str, func: Callable, **kwargs: Any):
        """登记事件处理器并写入 Hook 声明；名称为空或重复时抛错。"""
        self._assert_mutable()
        name = str(name or "").strip()
        if not name:
            raise ValueError("event name is required")
        if name in self._event_handlers:
            raise ValueError(f"duplicate event handler: {name}")
        self._event_handlers[name] = func
        entry: dict[str, Any] = {
            "type": "event",
            "name": name,
        }
        entry.update(kwargs)
        internal = dict(entry)
        internal["handler"] = func
        self._hook_events.append(internal)
        _append_hook(func, entry)
        return func


    def route(
        self,
        path: str,
        methods: list[str] | None = None,
        required_permission: str | None = None,
        *,
        resource_scope: str = "",
        resource_param: str = "",
        **kwargs: Any,
    ):
        """API 路由声明（同时注册到 Plugin 内部和 _plugin_hook）。

        声明 ``resource_scope``（``"node"`` 或 ``"node_group"``）后，宿主路由器在进入
        插件函数前自动提取 ``resource_param``（缺省自动取 ``node_uuid`` / ``group_id``）
        并完成节点/集群可用性与权限校验，插件开发者无需手写鉴权逻辑。

        Args:
            path: 路由路径。
            methods: 允许的 HTTP 方法列表，默认 ``["GET"]``。
            required_permission: 所需权限码（可选）。
            resource_scope: 资源范围（``"node"`` / ``"node_group"``，可选）。
            resource_param: 资源参数名（可选，缺省按 scope 自动推导）。

        Returns:
            装饰器函数。

        Raises:
            ValueError: 路径为空或 ``resource_scope`` 不受支持时抛出。
        """
        methods = list(methods) if methods else ["GET"]
        path = str(path or "").strip()
        if not path:
            raise ValueError("route path is required")
        clean_scope = str(resource_scope or "").strip()
        if clean_scope and clean_scope not in {"node", "node_group"}:
            raise ValueError(f"unsupported resource_scope: {clean_scope}")

        def decorator(func_or_cls: Any) -> Any:
            """参数化装饰器闭包：把 API 路由声明写入 Hook 注册表。"""
            self._assert_mutable()
            entry: dict[str, Any] = {
                "type": "route",
                "path": path,
                "methods": methods,
            }
            entry.update(kwargs)
            if required_permission:
                entry["permission"] = str(required_permission)
            if clean_scope:
                entry["resource_scope"] = clean_scope
                entry["resource_param"] = str(resource_param or "").strip() or (
                    "node_uuid" if clean_scope == "node" else "group_id"
                )
            internal = dict(entry)
            internal["handler"] = func_or_cls
            self._hook_routes.append(internal)
            return _append_hook(func_or_cls, entry)

        return decorator

    def ws_route(
        self,
        path: str,
        required_permission: str | None = None,
        *,
        resource_scope: str = "",
        resource_param: str = "",
        **kwargs: Any,
    ):
        """WebSocket 路由声明（支持宿主前置 resource_scope 鉴权）。

        Args:
            path: WebSocket 路由路径。
            required_permission: 所需权限码（可选）。
            resource_scope: 资源范围（``"node"`` / ``"node_group"``，可选）。
            resource_param: 资源参数名（可选，缺省按 scope 自动推导）。

        Returns:
            装饰器函数。

        Raises:
            ValueError: 路径为空或 ``resource_scope`` 不受支持时抛出。
        """
        path = str(path or "").strip()
        if not path:
            raise ValueError("ws_route path is required")
        clean_scope = str(resource_scope or "").strip()
        if clean_scope and clean_scope not in {"node", "node_group"}:
            raise ValueError(f"unsupported resource_scope: {clean_scope}")

        def decorator(func_or_cls: Any) -> Any:
            """参数化装饰器闭包：把 WebSocket 路由声明写入 Hook 注册表。"""
            self._assert_mutable()
            entry: dict[str, Any] = {
                "type": "ws_route",
                "path": path,
            }
            entry.update(kwargs)
            if required_permission:
                entry["permission"] = str(required_permission)
            if clean_scope:
                entry["resource_scope"] = clean_scope
                entry["resource_param"] = str(resource_param or "").strip() or (
                    "node_uuid" if clean_scope == "node" else "group_id"
                )
            internal = dict(entry)
            internal["handler"] = func_or_cls
            self._hook_ws_routes.append(internal)
            return _append_hook(func_or_cls, entry)

        return decorator

    def audit_action(self, action: str, module: str | None = None, **kwargs: Any):
        """审计动作声明。

        Args:
            action: 审计动作标识（如 ``"create_item"``）。
            module: 所属模块名（可选）。

        Returns:
            装饰器函数。

        Raises:
            ValueError: 动作标识为空时抛出。
        """
        action = str(action or "").strip()
        if not action:
            raise ValueError("audit action is required")

        def decorator(func_or_cls: Any) -> Any:
            """参数化装饰器闭包：登记审计动作声明。"""
            self._assert_mutable()
            entry: dict[str, Any] = {
                "type": "audit_action",
                "action": action,
            }
            entry.update(kwargs)
            if module:
                entry["module"] = str(module)
            internal = dict(entry)
            internal["handler"] = func_or_cls
            self._hook_audit_actions.append(internal)
            return _append_hook(func_or_cls, entry)

        return decorator

    def model(self, name: str | None = None, fields: dict | None = None, **kwargs: Any):
        """数据模型声明。

        Args:
            name: 模型名（可选，默认使用被装饰类名）。
            fields: 字段定义字典（可选）。

        Returns:
            装饰器函数。
        """
        def decorator(func_or_cls: Any) -> Any:
            """参数化装饰器闭包：登记数据模型声明。"""
            self._assert_mutable()
            resolved_name = str(name) if name else func_or_cls.__name__
            entry: dict[str, Any] = {
                "type": "model",
                "name": resolved_name,
            }
            entry.update(kwargs)
            if fields is not None:
                entry["fields"] = dict(fields)
            internal = dict(entry)
            internal["handler"] = func_or_cls
            self._hook_models.append(internal)
            return _append_hook(func_or_cls, entry)

        return decorator

    def node_action(self, name: str, needs_signature: bool = False, **kwargs: Any):
        """节点动作声明。

        Args:
            name: 节点动作名称（如 ``"restart_service"``）。
            needs_signature: 是否需要 HMAC 签名，默认 ``False``。

        Returns:
            装饰器函数。

        Raises:
            ValueError: 动作名为空时抛出。
        """
        name = str(name or "").strip()
        if not name:
            raise ValueError("node_action name is required")

        def decorator(func_or_cls: Any) -> Any:
            """参数化装饰器闭包：登记节点动作声明。"""
            self._assert_mutable()
            entry: dict[str, Any] = {
                "type": "node_action",
                "name": name,
                "needs_signature": bool(needs_signature),
            }
            entry.update(kwargs)
            internal = dict(entry)
            internal["handler"] = func_or_cls
            self._hook_node_actions.append(internal)
            return _append_hook(func_or_cls, entry)

        return decorator

    def scheduler_job(self, schedule: Any = None, **kwargs: Any):
        """定时任务声明。

        Args:
            schedule: cron 表达式（如 ``"*/5 * * * *"``）或间隔秒数。

        Returns:
            装饰器函数。

        Raises:
            ValueError: 调度表达式为空时抛出。
        """
        if schedule is None:
            schedule = kwargs.pop("schedule", None)
        if not schedule:
            raise ValueError("scheduler_job schedule is required")

        def decorator(func_or_cls: Any) -> Any:
            """参数化装饰器闭包：登记定时任务声明。"""
            self._assert_mutable()
            entry: dict[str, Any] = {
                "type": "scheduler_job",
                "schedule": schedule,
            }
            entry.update(kwargs)
            internal = dict(entry)
            internal["handler"] = func_or_cls
            self._hook_scheduler_jobs.append(internal)
            return _append_hook(func_or_cls, entry)

        return decorator

    def plugin_api(self, name: str, **kwargs: Any):
        """插件间 API 声明。

        Args:
            name: API 名称（如 ``"get_config"``）。

        Returns:
            装饰器函数。

        Raises:
            ValueError: API 名为空时抛出。
        """
        name = str(name or "").strip()
        if not name:
            raise ValueError("plugin_api name is required")

        def decorator(func_or_cls: Any) -> Any:
            """参数化装饰器闭包：登记插件间 API 声明。"""
            self._assert_mutable()
            entry: dict[str, Any] = {
                "type": "plugin_api",
                "name": name,
            }
            entry.update(kwargs)
            internal = dict(entry)
            internal["handler"] = func_or_cls
            self._hook_plugin_apis.append(internal)
            return _append_hook(func_or_cls, entry)

        return decorator

    def plugin_hook(self, name: str, **kwargs: Any):
        """插件间 Hook 声明。

        Args:
            name: Hook 名称（如 ``"on_config_changed"``）。

        Returns:
            装饰器函数。

        Raises:
            ValueError: Hook 名为空时抛出。
        """
        name = str(name or "").strip()
        if not name:
            raise ValueError("plugin_hook name is required")

        def decorator(func_or_cls: Any) -> Any:
            """参数化装饰器闭包：登记插件间 Hook 声明。"""
            self._assert_mutable()
            entry: dict[str, Any] = {
                "type": "plugin_hook",
                "name": name,
            }
            entry.update(kwargs)
            internal = dict(entry)
            internal["handler"] = func_or_cls
            self._hook_plugin_hooks.append(internal)
            return _append_hook(func_or_cls, entry)

        return decorator

    def frontend_component(self, component_type: str, **kwargs: Any):
        """前端组件声明。

        Args:
            component_type: 组件类型 — ``page`` / ``widget`` / ``dashboard`` /
                ``menu_item`` / ``global`` / ``audit_tab`` / ``agent_tool_card``。
            **kwargs: 组件额外配置（如 ``title``、``icon``、``order`` 等）。

        Returns:
            装饰器函数。

        Raises:
            ValueError: 组件类型为空、不受支持或声明了 scripts 时抛出。
        """
        component_type = str(component_type or "").strip()
        if not component_type:
            raise ValueError("frontend_component type is required")
        allowed_types = {
            "agent_tool_card",
            "audit_tab",
            "dashboard",
            "global",
            "menu_item",
            "page",
            "widget",
        }
        if component_type not in allowed_types:
            raise ValueError(
                f"unsupported frontend component type: {component_type!r}, "
                f"allowed: {', '.join(sorted(allowed_types))}"
            )
        if kwargs.get("scripts"):
            # 宿主运行时拒绝加载插件额外脚本资源（安全策略），在声明期即失败，
            # 避免插件页面直到浏览器加载时才报错。页面逻辑必须写在 .vue 入口内。
            raise ValueError("frontend_component 不允许声明 scripts 额外脚本资源")

        def decorator(func_or_cls: Any) -> Any:
            """参数化装饰器闭包：登记前端组件声明。"""
            self._assert_mutable()
            entry: dict[str, Any] = {
                "type": "frontend_component",
                "component_type": component_type,
            }
            entry.update(kwargs)
            internal = dict(entry)
            internal["handler"] = func_or_cls
            self._hook_frontend_components.append(internal)
            return _append_hook(func_or_cls, entry)

        return decorator

    def get_hook_definitions(self) -> Dict[str, List[dict]]:
        """返回所有 Hook 声明（供 loader 消费）。

        Returns:
            按类别组织、含 handler 引用的 Hook 声明字典。
        """
        return {
            "routes": list(self._hook_routes),
            "ws_routes": list(self._hook_ws_routes),
            "audit_actions": list(self._hook_audit_actions),
            "models": list(self._hook_models),
            "node_actions": list(self._hook_node_actions),
            "events": list(self._hook_events),
            "scheduler_jobs": list(self._hook_scheduler_jobs),
            "plugin_apis": list(self._hook_plugin_apis),
            "plugin_hooks": list(self._hook_plugin_hooks),
            "frontend_components": list(self._hook_frontend_components),
        }

    def _assert_mutable(self):
        """注册表已冻结时抛出 ``RuntimeError``。"""
        if self._frozen:
            raise RuntimeError("plugin declaration is frozen")
