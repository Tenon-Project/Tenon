"""标准插件错误模型。

SDK 和宿主响应都使用这些稳定字段，前端可以据此做默认呈现：
权限态、字段错误、限流倒计时、可重试提示和 trace 关联。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class PluginError(Exception):
    message: str = "插件错误"
    code: str = "PLUGIN_ERROR"
    retryable: bool = False
    retry_after: int | None = None
    trace_id: str = ""
    request_id: str = ""
    field_errors: dict[str, list[str]] = field(default_factory=dict)
    details: dict[str, Any] = field(default_factory=dict)
    docs_url: str = ""

    def __post_init__(self):
        Exception.__init__(self, self.message)

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "message": self.message,
            "retryable": self.retryable,
            "retry_after": self.retry_after,
            "trace_id": self.trace_id,
            "request_id": self.request_id,
            "field_errors": self.field_errors,
            "details": self.details,
            "docs_url": self.docs_url,
        }


class PluginPermissionError(PluginError):
    def __init__(self, message: str = "插件权限不足", **kwargs):
        super().__init__(message=message, code=kwargs.pop("code", "PLUGIN_PERMISSION_DENIED"), **kwargs)


class PluginValidationError(PluginError):
    def __init__(self, message: str = "插件参数校验失败", **kwargs):
        super().__init__(message=message, code=kwargs.pop("code", "PLUGIN_VALIDATION_ERROR"), **kwargs)


class PluginConflictError(PluginError):
    def __init__(self, message: str = "插件资源冲突", **kwargs):
        super().__init__(message=message, code=kwargs.pop("code", "PLUGIN_CONFLICT"), retryable=kwargs.pop("retryable", True), **kwargs)


class PluginNotFoundError(PluginError):
    def __init__(self, message: str = "插件资源不存在", **kwargs):
        super().__init__(message=message, code=kwargs.pop("code", "PLUGIN_NOT_FOUND"), **kwargs)


class PluginQuotaError(PluginError):
    def __init__(self, message: str = "插件资源配额不足", **kwargs):
        super().__init__(
            message=message,
            code=kwargs.pop("code", "PLUGIN_QUOTA_EXCEEDED"),
            retryable=kwargs.pop("retryable", False),
            **kwargs,
        )


class PluginRateLimitError(PluginError):
    def __init__(self, message: str = "插件调用被限流", **kwargs):
        super().__init__(message=message, code=kwargs.pop("code", "PLUGIN_RATE_LIMITED"), retryable=kwargs.pop("retryable", True), **kwargs)


class PluginUnavailableError(PluginError):
    def __init__(self, message: str = "插件能力不可用", **kwargs):
        super().__init__(message=message, code=kwargs.pop("code", "PLUGIN_UNAVAILABLE"), retryable=kwargs.pop("retryable", True), **kwargs)


class PluginQuotaUnconfiguredError(PluginUnavailableError):
    """A required finite quota is absent; configuring it is not a transient retry."""

    def __init__(self, message: str = "插件资源配额未配置", **kwargs):
        super().__init__(message=message, code=kwargs.pop("code", "PLUGIN_QUOTA_UNCONFIGURED"), retryable=kwargs.pop("retryable", False), **kwargs)


__all__ = [
    "PluginConflictError",
    "PluginError",
    "PluginNotFoundError",
    "PluginPermissionError",
    "PluginQuotaError",
    "PluginQuotaUnconfiguredError",
    "PluginRateLimitError",
    "PluginUnavailableError",
    "PluginValidationError",
]
