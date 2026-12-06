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
    provider_id: str
    operations: Mapping[str, Callable[[object, str], object]] = field(default_factory=dict)

    def __post_init__(self) -> None:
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
    def __init__(self, *, default_provider_id: str = "") -> None:
        self._providers: dict[str, ScmProviderDefinition] = {}
        self._default_provider_id = str(default_provider_id or "").strip()

    def register(self, definition: ScmProviderDefinition) -> None:
        if not isinstance(definition, ScmProviderDefinition):
            raise TypeError("definition must be ScmProviderDefinition")
        if definition.provider_id in self._providers:
            raise ValueError("SCM provider is already registered")
        self._providers[definition.provider_id] = definition

    def unregister(self, provider_id: str) -> None:
        self._providers.pop(str(provider_id or "").strip(), None)

    def _selected(self) -> ScmProviderDefinition:
        if self._default_provider_id:
            provider = self._providers.get(self._default_provider_id)
            if provider is None:
                raise PluginUnavailableError("default SCM provider is unavailable")
            return provider
        if len(self._providers) != 1:
            raise PluginUnavailableError("default SCM provider is not configured")
        return next(iter(self._providers.values()))

    def call(self, *, caller_plugin_id: str, operation: str, payload: object) -> object:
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
