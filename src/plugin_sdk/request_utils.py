"""Request identity helpers for Tenon plugins."""

from __future__ import annotations

from src.plugin_sdk.request import PluginRequestIdentity, load_request


def get_request_identity(request) -> PluginRequestIdentity:
    return load_request(request).identity


def get_user_id(request) -> int | str | None:
    return get_request_identity(request).actor_id


def get_username(request) -> str | None:
    return get_request_identity(request).username


def is_node_request(request) -> bool:
    return bool(get_request_identity(request).is_node)


def get_node_uuid(request) -> str | None:
    return get_request_identity(request).node_uuid or None


__all__ = [
    "get_node_uuid",
    "get_request_identity",
    "get_user_id",
    "get_username",
    "is_node_request",
]
