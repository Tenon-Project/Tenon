"""LP 上下文作用域（Context）注册表与校验器。"""
from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from uuid import UUID


def _canonicalize_contexts(contexts: Mapping[str, object] | None) -> dict[str, str]:
    """将上下文映射归一化为按键排序的非空字符串字典。

    Args:
        contexts: 原始上下文映射，或 None。

    Returns:
        归一化后的 ``dict[str, str]``。
    """
    if not contexts:
        return {}
    normalized: dict[str, str] = {}
    for key in sorted(contexts.keys(), key=lambda item: str(item).strip()):
        clean_key = str(key or "").strip()
        clean_val = str(contexts[key] if contexts[key] is not None else "").strip()
        if clean_key and clean_val:
            normalized[clean_key] = clean_val
    return normalized


class InvalidPermissionContextError(ValueError):
    """权限上下文键或值非法时抛出的异常。"""


@dataclass(frozen=True)
class ContextSpec:
    """权限上下文键的注册规范。"""

    key: str
    label_key: str
    description_key: str
    validator: Callable[[str], bool]
    owner: str = "core"


def _is_positive_int_str(value: str) -> bool:
    """判断 ``value`` 是否为不超过 19 位的正整数字符串。

    Args:
        value: 待校验的上下文值字符串。

    Returns:
        符合正整数字符串格式时返回 True。
    """
    return bool(re.fullmatch(r"[1-9][0-9]{0,18}", value))


def _is_uuid_str(value: str) -> bool:
    """判断 ``value`` 是否为合法 UUID 字符串。

    Args:
        value: 待校验的上下文值字符串。

    Returns:
        可成功解析为 UUID 时返回 True。
    """
    try:
        UUID(str(value))
        return True
    except (ValueError, TypeError, AttributeError):
        return False


def _is_safe_plugin_ctx_value(value: str) -> bool:
    """判断插件上下文值是否仅包含安全字符。

    Args:
        value: 待校验的插件上下文值字符串。

    Returns:
        符合安全字符正则时返回 True。
    """
    return bool(re.fullmatch(r"[A-Za-z0-9_.:-]{1,120}", value))


_BUILTIN_CONTEXTS: dict[str, ContextSpec] = {
    "node_group": ContextSpec(
        key="node_group",
        label_key="permissionManagement.contexts.nodeGroup",
        description_key="permissionManagement.contexts.nodeGroupDesc",
        validator=_is_positive_int_str,
        owner="group_manager",
    ),
    "node": ContextSpec(
        key="node",
        label_key="permissionManagement.contexts.node",
        description_key="permissionManagement.contexts.nodeDesc",
        validator=_is_uuid_str,
        owner="node_manager",
    ),
}

_PLUGIN_CONTEXTS: dict[str, ContextSpec] = {}
_PLUGIN_CTX_KEY_RE = re.compile(r"^plugin:[a-zA-Z0-9_-]+:[a-zA-Z0-9_.-]+$")


def register_plugin_context(plugin_id: str, local_key: str, *, label_key: str = "", description_key: str = "") -> str:
    """注册归属于指定插件的命名空间上下文键。

    Args:
        plugin_id: 插件唯一标识。
        local_key: 插件本地上下文键名。
        label_key: 可选的显示名称 i18n 键。
        description_key: 可选的描述 i18n 键。

    Returns:
        形如 ``plugin:<plugin_id>:<local_key>`` 的完整上下文键。

    Raises:
        InvalidPermissionContextError: 拼接后的上下文键格式非法时抛出。
    """
    full_key = f"plugin:{plugin_id}:{local_key}"
    if not _PLUGIN_CTX_KEY_RE.fullmatch(full_key):
        raise InvalidPermissionContextError(f"非法的插件上下文键: {full_key}")
    _PLUGIN_CONTEXTS[full_key] = ContextSpec(
        key=full_key,
        label_key=label_key or full_key,
        description_key=description_key or "",
        validator=_is_safe_plugin_ctx_value,
        owner=f"plugin.{plugin_id}",
    )
    return full_key


def unregister_plugin_contexts(plugin_id: str) -> None:
    """注销归属于 ``plugin_id`` 的全部上下文键。

    Args:
        plugin_id: 需要清理上下文的插件唯一标识。
    """
    prefix = f"plugin:{plugin_id}:"
    for key in [k for k in _PLUGIN_CONTEXTS if k.startswith(prefix)]:
        _PLUGIN_CONTEXTS.pop(key, None)


def get_context_spec(key: str) -> ContextSpec | None:
    """查询已注册的内置或插件上下文规范。

    Args:
        key: 待查询的上下文键。

    Returns:
        匹配的 ``ContextSpec``，未注册时返回 None。
    """
    return _BUILTIN_CONTEXTS.get(key) or _PLUGIN_CONTEXTS.get(key)


def validate_contexts(contexts: Mapping[str, object] | None) -> dict[str, str]:
    """校验并归一化上下文键值对，拒绝未注册键与非法值。

    Args:
        contexts: 原始上下文映射，或 None。

    Returns:
        校验并归一化后的 ``dict[str, str]``。

    Raises:
        InvalidPermissionContextError: 不是映射、键数超过 8 个、含未注册键或值校验失败时抛出。
    """
    if contexts is None:
        return {}
    if not isinstance(contexts, Mapping):
        raise InvalidPermissionContextError("contexts 必须是对象字典")
    if len(contexts) > 8:
        raise InvalidPermissionContextError("单个节点最多支持 8 个上下文键")
    normalized = _canonicalize_contexts(contexts)
    for key, value in normalized.items():
        spec = get_context_spec(key)
        if spec is None:
            raise InvalidPermissionContextError(f"未注册的权限上下文键: {key}")
        if not spec.validator(value):
            raise InvalidPermissionContextError(f"权限上下文 '{key}' 的值格式非法: {value}")
    return normalized


def list_registered_contexts() -> list[dict[str, str]]:
    """返回全部已注册的内置与插件上下文元数据字典列表。

    Returns:
        适用于 API 响应的上下文元数据字典列表。
    """
    specs = list(_BUILTIN_CONTEXTS.values()) + list(_PLUGIN_CONTEXTS.values())
    return [
        {
            "key": spec.key,
            "labelKey": spec.label_key,
            "descriptionKey": spec.description_key,
            "owner": spec.owner,
        }
        for spec in specs
    ]
