"""Tenon 插件请求身份辅助工具。"""

from __future__ import annotations

from src.plugin_sdk.request import PluginRequestIdentity, load_request


def get_request_identity(request) -> PluginRequestIdentity:
    """加载请求并返回归一化的请求者身份。

    Args:
        request: 原始请求对象（Django/DRF/PluginRequest 均可）。

    Returns:
        归一化后的 ``PluginRequestIdentity``。
    """
    return load_request(request).identity


def get_user_id(request) -> int | str | None:
    """返回请求对应的用户 ID。

    Args:
        request: 原始请求对象。

    Returns:
        用户 ID；无法识别时返回 ``None``。
    """
    return get_request_identity(request).actor_id


def get_username(request) -> str | None:
    """返回请求对应的用户名。

    Args:
        request: 原始请求对象。

    Returns:
        用户名；无法识别时返回 ``None``。
    """
    return get_request_identity(request).username


def is_node_request(request) -> bool:
    """判断请求是否来自节点。

    Args:
        request: 原始请求对象。

    Returns:
        是节点请求返回 ``True``，否则返回 ``False``。
    """
    return bool(get_request_identity(request).is_node)


def get_node_uuid(request) -> str | None:
    """返回节点请求的节点 UUID。

    Args:
        request: 原始请求对象。

    Returns:
        节点 UUID；非节点请求或无 UUID 时返回 ``None``。
    """
    return get_request_identity(request).node_uuid or None


__all__ = [
    "get_node_uuid",
    "get_request_identity",
    "get_user_id",
    "get_username",
    "is_node_request",
]
