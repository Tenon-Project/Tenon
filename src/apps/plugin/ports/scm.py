"""代码托管（SCM）提供方注册表：管理提供方的操作定义与调用分发。"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Callable, Mapping

from src.plugin_sdk.errors import PluginUnavailableError


_IDENTIFIER_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,99}$")
_OPERATION_RE = re.compile(r"^[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+$")


@dataclass(slots=True)
class ScmProviderDefinition:
    """代码托管提供方定义：提供方标识与其允许执行的操作映射。"""

    provider_id: str
    operations: Mapping[str, Callable[[object, str], object]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        """校验提供方标识与操作映射的合法性，并归一化为不可变映射。"""
        provider_id = str(self.provider_id or "").strip()
        if not _IDENTIFIER_RE.fullmatch(provider_id):
            raise ValueError("provider_id is invalid")
        normalized: dict[str, Callable[[object, str], object]] = {}
        for name, handler in dict(self.operations or {}).items():
            operation = str(name or "").strip()
            if not _OPERATION_RE.fullmatch(operation) or not callable(handler):
                raise ValueError("SCM provider operation is invalid")
            normalized[operation] = handler
        self.provider_id = provider_id
        self.operations = MappingProxyType(normalized)


class ScmProviderRegistry:
    """代码托管提供方注册表：注册、注销提供方并向选定提供方分发操作调用。"""

    def __init__(self, *, default_provider_id: str = "") -> None:
        """初始化注册表，记录默认提供方标识。

        Args:
            default_provider_id: 默认提供方标识符；为空时按唯一注册项推断。
        """
        self._providers: dict[str, ScmProviderDefinition] = {}
        self._default_provider_id = str(default_provider_id or "").strip()

    def register(self, definition: ScmProviderDefinition) -> None:
        """注册一个 SCM 提供方定义。

        Args:
            definition: 待注册的提供方定义。

        Raises:
            TypeError: 定义不是 ScmProviderDefinition 类型。
            ValueError: 该提供方标识已被注册。
        """
        if not isinstance(definition, ScmProviderDefinition):
            raise TypeError("definition must be ScmProviderDefinition")
        if definition.provider_id in self._providers:
            raise ValueError("SCM provider is already registered")
        self._providers[definition.provider_id] = definition

    def unregister(self, provider_id: str) -> None:
        """注销指定标识的提供方。

        Args:
            provider_id: 要注销的提供方标识符。
        """
        self._providers.pop(str(provider_id or "").strip(), None)

    def _selected(self) -> ScmProviderDefinition:
        """解析当前应使用的提供方定义。

        Returns:
            选定的 SCM 提供方定义。

        Raises:
            PluginUnavailableError: 默认提供方不可用，或未配置且注册项不唯一。
        """
        if self._default_provider_id:
            provider = self._providers.get(self._default_provider_id)
            if provider is None:
                raise PluginUnavailableError("default SCM provider is unavailable")
            return provider
        if len(self._providers) != 1:
            raise PluginUnavailableError("default SCM provider is not configured")
        return next(iter(self._providers.values()))

    def call(self, *, caller_plugin_id: str, operation: str, payload: object) -> object:
        """调用选定提供方执行指定操作，并在调用上下文中传递调用方信息。

        Args:
            caller_plugin_id: 调用方插件标识。
            operation: 要执行的操作名。
            payload: 传递给操作处理器的负载。

        Returns:
            操作处理器的返回结果。

        Raises:
            ValueError: 调用方标识或操作名非法，或负载中携带 caller_plugin_id。
            LookupError: 该操作在选定提供方中不可用。
        """
        caller = str(caller_plugin_id or "").strip()
        if not _IDENTIFIER_RE.fullmatch(caller):
            raise ValueError("caller_plugin_id is invalid")
        if isinstance(payload, Mapping) and "caller_plugin_id" in payload:
            raise ValueError("caller_plugin_id must not be supplied in payload")
        operation = str(operation or "").strip()
        if not _OPERATION_RE.fullmatch(operation):
            raise ValueError("SCM operation is invalid")
        provider = self._selected()
        handler = provider.operations.get(operation)
        if handler is None:
            raise LookupError("SCM provider operation is unavailable")
        from src.apps.plugin.core.invocation import (
            InvocationContextManager,
            create_invocation_context,
            get_current_invocation,
        )

        parent = get_current_invocation()
        invocation = create_invocation_context(
            caller_plugin_id=caller,
            target_plugin_id=provider.provider_id,
            capability="plugin.api",
            callable_name=f"scm.provider.{operation}",
            actor_user_id=parent.actor_user_id if parent is not None else None,
            request_id=parent.request_id if parent is not None else "",
        )
        with InvocationContextManager(invocation):
            return handler(payload, caller)


default_scm_provider_registry = ScmProviderRegistry()


__all__ = [
    "ScmProviderDefinition",
    "ScmProviderRegistry",
    "default_scm_provider_registry",
]
