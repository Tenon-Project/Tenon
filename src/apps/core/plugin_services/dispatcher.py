"""对已授权插件调用执行身份、类型、速率和审计边界。"""

from __future__ import annotations

from collections.abc import Callable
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
    """系统服务分发器：校验授权、类型、委托与速率后调用 handler 并落审计。"""

    def __init__(
        self,
        registry: SystemServiceRegistry,
        *,
        audit_sink: Callable[[SystemServiceAuditRecord], None] | None = None,
    ):
        """初始化分发器：注册表、审计回调与滑动窗口速率记录。"""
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
        """分发一次系统服务调用并返回响应。

        Args:
            identity: 宿主构造的插件调用身份。
            grants: 该调用方已获授权的操作列表。
            service: 目标服务名。
            operation: 目标操作名。
            request: 类型化请求对象。

        Returns:
            handler 返回的响应对象。

        Raises:
            PluginPermissionError: 身份无效、未授权、缺委托或 handler 拒绝。
            PluginNotFoundError: 操作未注册或目标资源不存在。
            PluginValidationError: 请求类型或校验失败。
            PluginRateLimitError: 超出速率窗口限制。
            PluginUnavailableError: 服务暂时不可用或响应不符合契约。
        """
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
            raise PluginValidationError("系统服务请求类型不符合契约")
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
            if (spec.effect == "read" and spec.audit == "sensitive_read"
                    and not identity.delegation_id and spec.is_routine_read is not None
                    and spec.is_routine_read(identity, request, response) is True):
                return response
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

    def _check_rate(
        self,
        identity: PluginInvocationIdentity,
        service: str,
        operation: str,
        max_calls: int,
        window_seconds: int,
    ) -> None:
        """滑动窗口速率检查：窗口内超限即抛 PluginRateLimitError。

        Raises:
            PluginRateLimitError: 窗口内调用次数已达上限。
        """
        key = (identity.caller_plugin_id, service, operation)
        now = monotonic()
        threshold = now - window_seconds
        calls = [stamp for stamp in self._rate_windows.get(key, ()) if stamp > threshold]
        if len(calls) >= max_calls:
            raise PluginRateLimitError(retry_after=window_seconds)
        calls.append(now)
        self._rate_windows[key] = calls
