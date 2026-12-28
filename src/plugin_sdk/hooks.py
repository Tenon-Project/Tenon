"""Python Hook 声明装饰器 — 用于替代 YAML 中的业务定义。

每个装饰器为被装饰的函数或类添加 ``_plugin_hook`` 属性（``list``），
支持在同一对象上叠加多个 Hook 声明。装饰器不改变被装饰对象的行为，
仅做元数据标注，由宿主 manifest 聚合器在注册阶段读取。

用法:
    from src.plugin_sdk.hooks import route, audit_action, scheduler_job

    @route("/api/plugins/my-plugin/items", methods=["GET"])
    @audit_action("list_items", module="my_plugin")
    def list_items(request):
        ...

    @scheduler_job("*/5 * * * *")
    def cleanup_expired():
        ...
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any, Callable


_DECLARED_HOOKS: dict[str, list[dict[str, Any]]] = defaultdict(list)


def declared_hooks_for_module(module_name: str) -> list[dict[str, Any]]:
    """返回模块及其子模块在装饰阶段显式登记的 Hook。"""
    prefix = f"{module_name}."
    entries: dict[tuple[str, str, tuple[tuple[str, str], ...]], dict[str, Any]] = {}
    for declared_module, declarations in _DECLARED_HOOKS.items():
        if declared_module == module_name or declared_module.startswith(prefix):
            for declaration in declarations:
                metadata = tuple(sorted(
                    (str(key), repr(value))
                    for key, value in declaration.items()
                    if key != "handler"
                ))
                key = (
                    str(declaration.get("type") or ""),
                    str(declaration.get("handler_name") or ""),
                    metadata,
                )
                entries[key] = dict(declaration)
    return list(entries.values())


def clear_declared_hooks_for_module(module_name: str) -> None:
    """移除模块及其子模块的 Hook 声明，用于插件运行时重载。"""
    prefix = f"{module_name}."
    for declared_module in tuple(_DECLARED_HOOKS):
        if declared_module == module_name or declared_module.startswith(prefix):
            del _DECLARED_HOOKS[declared_module]


def _append_hook(target: Any, hook_entry: dict[str, Any]) -> Any:
    """在插件模块的显式 Hook 注册表中登记目标对象。"""
    declaration = dict(hook_entry)
    declaration["handler"] = target
    declaration["handler_name"] = target.__qualname__
    _DECLARED_HOOKS[target.__module__].append(declaration)
    return target


def route(
    path: str,
    methods: list[str] | None = None,
    required_permission: str | None = None,
    **kwargs: Any,
) -> Callable:
    """API 路由声明。

    Args:
        path: 路由路径（如 ``"/api/plugins/my-plugin/items"``）。
        methods: 允许的 HTTP 方法列表，默认 ``["GET"]``。
        required_permission: 所需权限码（可选）。

    Returns:
        装饰器函数。
    """
    methods = list(methods) if methods else ["GET"]
    path = str(path or "").strip()
    if not path:
        raise ValueError("route path is required")

    def decorator(func_or_cls: Any) -> Any:
        """登记路由声明到被装饰对象。"""
        entry: dict[str, Any] = {
            "type": "route",
            "path": path,
            "methods": methods,
        }
        entry.update(kwargs)
        if required_permission:
            entry["permission"] = str(required_permission)
        return _append_hook(func_or_cls, entry)

    return decorator


def ws_route(
    path: str,
    required_permission: str | None = None,
    **kwargs: Any,
) -> Callable:
    """WebSocket 路由声明。

    Args:
        path: WebSocket 路由路径。
        required_permission: 所需权限码（可选）。

    Returns:
        装饰器函数。
    """
    path = str(path or "").strip()
    if not path:
        raise ValueError("ws_route path is required")

    def decorator(func_or_cls: Any) -> Any:
        """登记 WebSocket 路由声明到被装饰对象。"""
        entry: dict[str, Any] = {
            "type": "ws_route",
            "path": path,
        }
        entry.update(kwargs)
        if required_permission:
            entry["permission"] = str(required_permission)
        return _append_hook(func_or_cls, entry)

    return decorator


def audit_action(
    action: str,
    module: str | None = None,
    **kwargs: Any,
) -> Callable:
    """审计动作声明。

    Args:
        action: 审计动作标识（如 ``"create_item"``）。
        module: 所属模块名（可选）。

    Returns:
        装饰器函数。
    """
    action = str(action or "").strip()
    if not action:
        raise ValueError("audit action is required")

    def decorator(func_or_cls: Any) -> Any:
        """登记审计动作声明到被装饰对象。"""
        entry: dict[str, Any] = {
            "type": "audit_action",
            "action": action,
        }
        entry.update(kwargs)
        if module:
            entry["module"] = str(module)
        return _append_hook(func_or_cls, entry)

    return decorator


def model(
    name: str | None = None,
    fields: dict | None = None,
    **kwargs: Any,
) -> Callable:
    """数据模型声明。

    Args:
        name: 模型名（可选，默认使用被装饰类名）。
        fields: 字段定义字典（可选）。

    Returns:
        装饰器函数。
    """
    def decorator(func_or_cls: Any) -> Any:
        """登记数据模型声明到被装饰类。"""
        resolved_name = str(name) if name else func_or_cls.__name__
        entry: dict[str, Any] = {
            "type": "model",
            "name": resolved_name,
        }
        entry.update(kwargs)
        if fields is not None:
            entry["fields"] = dict(fields)
        return _append_hook(func_or_cls, entry)

    return decorator


def node_action(
    name: str,
    needs_signature: bool = False,
    **kwargs: Any,
) -> Callable:
    """节点动作声明。

    Args:
        name: 节点动作名称（如 ``"restart_service"``）。
        needs_signature: 是否需要 HMAC 签名，默认 ``False``。

    Returns:
        装饰器函数。
    """
    name = str(name or "").strip()
    if not name:
        raise ValueError("node_action name is required")

    def decorator(func_or_cls: Any) -> Any:
        """登记节点动作声明到被装饰对象。"""
        entry: dict[str, Any] = {
            "type": "node_action",
            "name": name,
            "needs_signature": bool(needs_signature),
        }
        entry.update(kwargs)
        return _append_hook(func_or_cls, entry)

    return decorator


def event(name: str, **kwargs: Any) -> Callable:
    """事件订阅声明。

    Args:
        name: 事件名称（点分隔命名，如 ``"plugin_domain.resource.completed"``）。

    Returns:
        装饰器函数。
    """
    name = str(name or "").strip()
    if not name:
        raise ValueError("event name is required")

    def decorator(func_or_cls: Any) -> Any:
        """登记事件订阅声明到被装饰对象。"""
        entry: dict[str, Any] = {
            "type": "event",
            "name": name,
        }
        entry.update(kwargs)
        return _append_hook(func_or_cls, entry)

    return decorator


def scheduler_job(schedule: Any = None, **kwargs: Any) -> Callable:
    """定时任务声明。

    Args:
        schedule: cron 表达式（如 ``"*/5 * * * *"``）或间隔秒数（如 ``"300"``）。

    Returns:
        装饰器函数。
    """
    if schedule is None:
        schedule = kwargs.pop("schedule", None)
    if not schedule:
        raise ValueError("scheduler_job schedule is required")

    def decorator(func_or_cls: Any) -> Any:
        """登记定时任务声明到被装饰对象。"""
        entry: dict[str, Any] = {
            "type": "scheduler_job",
            "schedule": schedule,
        }
        entry.update(kwargs)
        return _append_hook(func_or_cls, entry)

    return decorator


def plugin_api(name: str, **kwargs: Any) -> Callable:
    """插件间 API 声明。

    声明本插件向其他插件暴露的 API 接口。

    Args:
        name: API 名称（如 ``"get_config"``）。

    Returns:
        装饰器函数。
    """
    name = str(name or "").strip()
    if not name:
        raise ValueError("plugin_api name is required")

    def decorator(func_or_cls: Any) -> Any:
        """登记插件间 API 声明到被装饰对象。"""
        entry: dict[str, Any] = {
            "type": "plugin_api",
            "name": name,
        }
        entry.update(kwargs)
        return _append_hook(func_or_cls, entry)

    return decorator


def plugin_hook(name: str, **kwargs: Any) -> Callable:
    """插件间 Hook 声明。

    声明本插件响应其他插件触发的 Hook。

    Args:
        name: Hook 名称（如 ``"on_config_changed"``）。

    Returns:
        装饰器函数。
    """
    name = str(name or "").strip()
    if not name:
        raise ValueError("plugin_hook name is required")

    def decorator(func_or_cls: Any) -> Any:
        """登记插件间 Hook 声明到被装饰对象。"""
        entry: dict[str, Any] = {
            "type": "plugin_hook",
            "name": name,
        }
        entry.update(kwargs)
        return _append_hook(func_or_cls, entry)

    return decorator


def frontend_component(
    component_type: str,
    **kwargs: Any,
) -> Callable:
    """前端组件声明。

    Args:
        component_type: 组件类型 — ``page`` / ``widget`` / ``dashboard`` / ``menu_item``。
        **kwargs: 组件额外配置（如 ``title``、``icon``、``order`` 等）。

    Returns:
        装饰器函数。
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
        """登记前端组件声明到被装饰对象。"""
        entry: dict[str, Any] = {
            "type": "frontend_component",
            "component_type": component_type,
        }
        entry.update(kwargs)
        return _append_hook(func_or_cls, entry)

    return decorator


__all__ = [
    "audit_action",
    "clear_declared_hooks_for_module",
    "event",
    "frontend_component",
    "declared_hooks_for_module",
    "model",
    "node_action",
    "plugin_api",
    "plugin_hook",
    "route",
    "scheduler_job",
    "ws_route",
]
