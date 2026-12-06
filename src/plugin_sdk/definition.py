"""Explicit plugin declarations collected without host reflection."""

from __future__ import annotations

import re
from types import MappingProxyType
from typing import Any, Callable, Dict, List, Optional

from src.plugin_sdk.hooks import _append_hook


# Event names use a dotted namespace (e.g. ``plugin_domain.resource.created``).
# ``:`` separators are accepted as an alias and normalised to ``.`` so plugins
# can write whichever style reads better in their manifest.
_EVENT_NAME_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.:-]*$")


def normalize_event_name(event_name: str) -> str:
    """Normalise an event name to its canonical dotted form.

    Strips whitespace, maps ``:`` to ``.``, and validates the shape. Raises
    ``ValueError`` for empty or malformed names so callers fail fast rather
    than silently subscribing to the wrong topic.
    """
    name = str(event_name or "").strip().replace(":", ".")
    if not name:
        raise ValueError("event name is required")
    if not _EVENT_NAME_RE.match(name):
        raise ValueError(f"invalid event name: {event_name!r}")
    return name


class Plugin:
    """Module-local registry exported as ``plugin`` by an SDK plugin."""

    def __init__(self, plugin_id: str):
        plugin_id = str(plugin_id or "").strip()
        if not plugin_id:
            raise ValueError("plugin_id is required")
        self.plugin_id = plugin_id
        self._handlers = {}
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
        if callable(name):
            func = name
            return self._register_handler(func.__name__, func)

        def decorator(func: Callable):
            return self._register_handler(name or func.__name__, func)

        return decorator

    def lifecycle(self, phase: str):
        phase = str(phase or "").strip()
        if phase not in {"load", "unload", "enable", "disable"}:
            raise ValueError(f"unsupported lifecycle phase: {phase}")

        def decorator(func: Callable):
            self._assert_mutable()
            if phase in self._lifecycle:
                raise ValueError(f"duplicate lifecycle handler: {phase}")
            self._lifecycle[phase] = func
            return func

        return decorator

    def event(self, name: Optional[str] = None, **kwargs: Any):
        if callable(name):
            func = name
            return self._register_event_handler(func.__name__, func, **kwargs)

        def decorator(func: Callable):
            return self._register_event_handler(name or func.__name__, func, **kwargs)

        return decorator

    def freeze(self):
        self._frozen = True
        return self

    @property
    def handlers(self):
        return MappingProxyType(self._handlers)

    @property
    def events(self):
        return MappingProxyType(self._event_handlers)

    def get_handler(self, name: str):
        return self._handlers.get(str(name or "").strip())

    def get_event_handler(self, name: str):
        return self._event_handlers.get(str(name or "").strip())

    def get_lifecycle_handler(self, phase: str):
        return self._lifecycle.get(str(phase or "").strip())

    def _register_handler(self, name: str, func: Callable):
        self._assert_mutable()
        name = str(name or "").strip()
        if not name:
            raise ValueError("handler name is required")
        if name in self._handlers:
            raise ValueError(f"duplicate handler: {name}")
        self._handlers[name] = func
        return func

    def _register_event_handler(self, name: str, func: Callable, **kwargs: Any):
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
        """
        methods = list(methods) if methods else ["GET"]
        path = str(path or "").strip()
        if not path:
            raise ValueError("route path is required")
        clean_scope = str(resource_scope or "").strip()
        if clean_scope and clean_scope not in {"node", "node_group"}:
            raise ValueError(f"unsupported resource_scope: {clean_scope}")

        def decorator(func_or_cls: Any) -> Any:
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
        """WebSocket 路由声明（支持宿主前置 resource_scope 鉴权）。"""
        path = str(path or "").strip()
        if not path:
            raise ValueError("ws_route path is required")
        clean_scope = str(resource_scope or "").strip()
        if clean_scope and clean_scope not in {"node", "node_group"}:
            raise ValueError(f"unsupported resource_scope: {clean_scope}")

        def decorator(func_or_cls: Any) -> Any:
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
        """审计动作声明。"""
        action = str(action or "").strip()
        if not action:
            raise ValueError("audit action is required")

        def decorator(func_or_cls: Any) -> Any:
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
        """数据模型声明。"""
        def decorator(func_or_cls: Any) -> Any:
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
        """节点动作声明。"""
        name = str(name or "").strip()
        if not name:
            raise ValueError("node_action name is required")

        def decorator(func_or_cls: Any) -> Any:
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
        """定时任务声明。"""
        if schedule is None:
            schedule = kwargs.pop("schedule", None)
        if not schedule:
            raise ValueError("scheduler_job schedule is required")

        def decorator(func_or_cls: Any) -> Any:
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
        """插件间 API 声明。"""
        name = str(name or "").strip()
        if not name:
            raise ValueError("plugin_api name is required")

        def decorator(func_or_cls: Any) -> Any:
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
        """插件间 Hook 声明。"""
        name = str(name or "").strip()
        if not name:
            raise ValueError("plugin_hook name is required")

        def decorator(func_or_cls: Any) -> Any:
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
        """前端组件声明。"""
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
        """返回所有 Hook 声明（供 loader 消费）。"""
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
        if self._frozen:
            raise RuntimeError("plugin declaration is frozen")
