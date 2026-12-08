"""对已授权插件调用执行身份、类型、速率和审计边界。"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import fields, is_dataclass
from time import monotonic

from src.apps.core.plugin_services.contracts import (
    PluginInvocationIdentity,
    SystemOperationGrant,
    SystemServiceAuditRecord,
)
from src.apps.core.plugin_services.registry import SystemServiceRegistry
from src.plugin_sdk.errors import (
    PluginError,
    PluginNotFoundError,
    PluginPermissionError,
    PluginRateLimitError,
    PluginUnavailableError,
    PluginValidationError,
)


class SystemServiceDispatcher:
    def __init__(
        self,
        registry: SystemServiceRegistry,
        *,
        audit_sink: Callable[[SystemServiceAuditRecord], None] | None = None,
    ):
        self._registry = registry
        self._audit_sink = audit_sink
        self._rate_windows: dict[tuple[str, str, str], list[float]] = {}

    def dispatch(
        self,
        identity: PluginInvocationIdentity,
        grants: tuple[SystemOperationGrant, ...],
        service: str,
        operation: str,
        request: object,
    ) -> object:
        if not isinstance(identity, PluginInvocationIdentity):
            raise PluginPermissionError("插件调用身份无效")
        service, operation = str(service), str(operation)
        if not any(
            grant.service == service and grant.operation == operation
            for grant in tuple(grants)
            if isinstance(grant, SystemOperationGrant)
        ):
            raise PluginPermissionError("插件未获授权调用该系统服务操作")

        spec = self._registry.get(service, operation)
        if spec is None:
            raise PluginNotFoundError("声明的系统服务操作不存在")
        if not isinstance(request, spec.request_type):
            request = self._coerce_request(request, spec.request_type)
        if spec.requires_delegation and not identity.delegation_id:
            raise PluginPermissionError("系统服务操作需要宿主审批委托")
        self._check_rate(identity, service, operation, spec.max_calls, spec.window_seconds)
        try:
            response = spec.handler(identity, request)
        except PluginError:
            raise
        except PermissionError as exc:
            raise PluginPermissionError("系统服务拒绝该操作") from exc
        except (ValueError, TypeError) as exc:
            raise PluginValidationError("系统服务请求校验失败") from exc
        except LookupError as exc:
            raise PluginNotFoundError() from exc
        except (TimeoutError, ConnectionError) as exc:
            raise PluginUnavailableError("系统服务暂时不可用", retryable=True) from exc
        except Exception as exc:
            raise PluginUnavailableError("系统服务暂时不可用", retryable=True) from exc
        if not isinstance(response, spec.response_type):
            raise PluginUnavailableError("系统服务返回不符合契约", retryable=False)
        if spec.audit != "none" and self._audit_sink is not None:
            self._audit_sink(
                SystemServiceAuditRecord(
                    identity=identity,
                    service=service,
                    operation=operation,
                    effect=spec.effect,
                    level=spec.audit,
                )
            )
        return response

    @staticmethod
    def _coerce_request(request: object, request_type: type) -> object:
        """把插件 SDK 的同构请求对象转换为宿主注册的请求类型。

        SDK 为每个系统服务定义自己的只读 dataclass，不能 import 宿主类型；
        以字段名做严格映射，缺字段/多字段都拒绝，保持契约校验的 fail-closed。
        """
        if is_dataclass(request):
            payload = {field.name: getattr(request, field.name) for field in fields(request)}
        elif isinstance(request, Mapping):
            payload = dict(request)
        else:
            raise PluginValidationError("系统服务请求类型不符合契约")
        try:
            return request_type(**payload)
        except TypeError as exc:
            raise PluginValidationError("系统服务请求类型不符合契约") from exc

    def _check_rate(
        self,
        identity: PluginInvocationIdentity,
        service: str,
        operation: str,
        max_calls: int,
        window_seconds: int,
    ) -> None:
        key = (identity.caller_plugin_id, service, operation)
        now = monotonic()
        threshold = now - window_seconds
        calls = [stamp for stamp in self._rate_windows.get(key, ()) if stamp > threshold]
        if len(calls) >= max_calls:
            raise PluginRateLimitError(retry_after=window_seconds)
        calls.append(now)
        self._rate_windows[key] = calls
