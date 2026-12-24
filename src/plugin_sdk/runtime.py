"""Invocation-local SDK context and plugin binding."""

from __future__ import annotations

from asyncio import CancelledError  # narrow exception type; no asynchronous runtime capability
from contextlib import contextmanager
from contextvars import ContextVar


_current_context = ContextVar("src.plugin_sdk_context", default=None)
_current_plugin = ContextVar("src.plugin_sdk_plugin", default=None)


def get_context():
    context = _current_context.get()
    if context is None:
        raise RuntimeError("plugin SDK context is unavailable outside a host invocation")
    return context


def get_plugin(expected_plugin_id: str = ""):
    """Return the current or live host plugin instance.

    Handler-bound plugin code gets the current instance from ``bind_plugin``.
    Background code can pass ``expected_plugin_id`` to resolve the live plugin
    from the host registry, matching the legacy ``pluginsdk.runtime`` behavior
    while keeping new plugin code on the modern SDK namespace.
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
    """Return the trusted caller plugin id for plugin API/hook handlers."""
    try:
        from src.apps.plugin.core.invocation import get_current_invocation
    except Exception:
        return default
    invocation = get_current_invocation()
    if invocation is None:
        return default
    return str(invocation.caller_plugin_id or default)


def get_actor_user_id(default=None):
    """Return the trusted exact final-user id for the current invocation."""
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
    """Return the trusted project scope bound to the current invocation."""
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
    """Read the verified node UUID and registered action of this host dispatch.

    The origin is supplied exclusively by the authenticated Node gateway,
    not by a frame's caller-controlled JSON. It survives nested plugin API
    calls through copied invocation context and is reset on dispatch exit.
    """
    from src.apps.plugin.core.invocation import get_authenticated_node_action_origin
    value = get_authenticated_node_action_origin()
    if value is None:
        return default
    return (value.node_uuid, value.action)


def get_invocation_delegation_id(default: str = "") -> str:
    """Return the host-verified delegation id for the current invocation."""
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
    token = _current_plugin.set(plugin)
    try:
        yield plugin
    finally:
        _current_plugin.reset(token)


@contextmanager
def bind_context(context):
    token = _current_context.set(context)
    try:
        yield context
    finally:
        _current_context.reset(token)
