"""调用级 SDK 上下文与插件绑定。"""

from __future__ import annotations

from asyncio import CancelledError  # 收窄异常类型；本模块不提供异步运行时能力
from contextlib import contextmanager
from contextvars import ContextVar


_current_context = ContextVar("src.plugin_sdk_context", default=None)
_current_plugin = ContextVar("src.plugin_sdk_plugin", default=None)


def get_context():
    """返回当前调用绑定的 SDK 上下文。

    Returns:
        当前调用的 SDK 上下文。

    Raises:
        RuntimeError: 在宿主调用上下文之外访问时抛出。
    """
    context = _current_context.get()
    if context is None:
        raise RuntimeError("plugin SDK context is unavailable outside a host invocation")
    return context


def get_plugin(expected_plugin_id: str = ""):
    """返回当前或宿主注册表中的插件实例。

    处理器绑定的插件代码通过 ``bind_plugin`` 获得当前实例；
    后台代码可传入 ``expected_plugin_id`` 从宿主注册表解析
    存活实例，兼容旧 ``pluginsdk.runtime`` 行为，同时让
    新插件代码停留在现代 SDK 命名空间。

    Args:
        expected_plugin_id: 期望的插件 ID；为空时只使用当前绑定。

    Returns:
        插件实例或其 ``sdk_service`` 门面。

    Raises:
        RuntimeError: 上下文不匹配、无绑定或无法解析实例时抛出。
    """
    plugin = _current_plugin.get()
    if plugin is not None:
        plugin_id = str(plugin.plugin_id or "")
        if expected_plugin_id and plugin_id != expected_plugin_id:
            raise RuntimeError(f"当前插件上下文不匹配: {plugin_id}")
        try:
            sdk_service = plugin.sdk_service
        except AttributeError:
            return plugin
        if (
            sdk_service is not None
            and str(sdk_service.plugin_id or "") == plugin_id
        ):
            return sdk_service
        return plugin
    if not expected_plugin_id:
        raise RuntimeError("当前插件运行时上下文不存在")
    try:
        from src.plugin_sdk import get_plugin as _resolve_plugin
        return _resolve_plugin(expected_plugin_id)
    except Exception as exc:
        raise RuntimeError(f"无法解析插件实例: {expected_plugin_id}") from exc


def get_caller_plugin_id(default: str = "") -> str:
    """返回插件 API/Hook 处理器的可信调用方插件 ID。

    Args:
        default: 无调用上下文时返回的默认值。

    Returns:
        可信调用方插件 ID；上下文不可用时返回 ``default``。
    """
    try:
        from src.apps.plugin.core.invocation import get_current_invocation
    except Exception:
        return default
    invocation = get_current_invocation()
    if invocation is None:
        return default
    return str(invocation.caller_plugin_id or default)


def get_actor_user_id(default=None):
    """返回当前调用的可信精确最终用户 ID。

    Args:
        default: 无调用上下文或无最终用户时返回的默认值。

    Returns:
        精确的正整数用户 ID。

    Raises:
        TypeError: ``actor_user_id`` 不是精确 int 时抛出。
        ValueError: ``actor_user_id`` 不是正整数时抛出。
    """
    try:
        from src.apps.plugin.core.invocation import get_current_invocation
    except Exception:
        return default
    invocation = get_current_invocation()
    if invocation is None or invocation.actor_user_id is None:
        return default
    actor_user_id = invocation.actor_user_id
    if type(actor_user_id) is not int:
        raise TypeError("invocation actor_user_id 必须是精确 int")
    if actor_user_id <= 0:
        raise ValueError("invocation actor_user_id 必须是正整数")
    return actor_user_id


def get_invocation_project_ids(default: tuple[str, ...] = ()) -> tuple[str, ...]:
    """返回当前调用绑定的可信项目范围。

    Args:
        default: 无调用上下文时返回的默认元组。

    Returns:
        非空字符串项目 ID 元组。

    Raises:
        TypeError: ``project_ids`` 不是非空字符串元组时抛出。
    """
    try:
        from src.apps.plugin.core.invocation import get_current_invocation
    except Exception:
        return default
    invocation = get_current_invocation()
    if invocation is None:
        return default
    project_ids = invocation.project_ids
    if type(project_ids) is not tuple or any(
        type(project_id) is not str or not project_id
        for project_id in project_ids
    ):
        raise TypeError("invocation project_ids 必须是非空字符串 tuple")
    return project_ids


def get_node_action_origin(default=None) -> tuple[str, str] | None:
    """读取本次宿主派发的已验证节点 UUID 与注册 action。

    该来源信息仅由通过认证的 Node 网关提供，不来自帧内
    调用方可控的 JSON；它随复制的调用上下文贯穿嵌套的
    插件 API 调用，并在派发退出时重置。

    Args:
        default: 无已验证来源时返回的默认值。

    Returns:
        ``(node_uuid, action)`` 元组；无来源时返回 ``default``。
    """
    from src.apps.plugin.core.invocation import get_authenticated_node_action_origin
    value = get_authenticated_node_action_origin()
    if value is None:
        return default
    return (value.node_uuid, value.action)


def get_invocation_delegation_id(default: str = "") -> str:
    """返回当前调用的宿主已验证委托 ID。

    Args:
        default: 无调用上下文时返回的默认值。

    Returns:
        委托 ID 字符串。

    Raises:
        TypeError: ``delegation_id`` 不是字符串时抛出。
    """
    try:
        from src.apps.plugin.core.invocation import get_current_invocation
    except Exception:
        return default
    invocation = get_current_invocation()
    if invocation is None:
        return default
    delegation_id = invocation.delegation_id
    if type(delegation_id) is not str:
        raise TypeError("invocation delegation_id 必须是字符串")
    return delegation_id


@contextmanager
def bind_plugin(plugin):
    """在上下文管理器作用域内绑定插件实例。

    Args:
        plugin: 要绑定的插件实例。

    Yields:
        绑定的插件实例；退出作用域时自动恢复原绑定。
    """
    token = _current_plugin.set(plugin)
    try:
        yield plugin
    finally:
        _current_plugin.reset(token)


@contextmanager
def bind_context(context):
    """在上下文管理器作用域内绑定 SDK 上下文。

    Args:
        context: 要绑定的 SDK 上下文。

    Yields:
        绑定的 SDK 上下文；退出作用域时自动恢复原绑定。
    """
    token = _current_context.set(context)
    try:
        yield context
    finally:
        _current_context.reset(token)
