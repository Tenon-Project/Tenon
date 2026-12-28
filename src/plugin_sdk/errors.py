"""标准插件错误模型。

SDK 和宿主响应都使用这些稳定字段，前端可以据此做默认呈现：
权限态、字段错误、限流倒计时、可重试提示和 trace 关联。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class PluginError(Exception):
    """插件标准错误模型：稳定字段供 SDK、宿主响应与前端默认呈现。"""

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
        """以 message 初始化 Exception 基类。"""
        Exception.__init__(self, self.message)

    def to_dict(self) -> dict[str, Any]:
        """导出稳定字段的字典表示，供序列化与前端呈现。"""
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
    """插件权限不足。"""

    def __init__(self, message: str = "插件权限不足", **kwargs):
        """构造权限不足错误，默认错误码 PLUGIN_PERMISSION_DENIED。"""
        super().__init__(message=message, code=kwargs.pop("code", "PLUGIN_PERMISSION_DENIED"), **kwargs)


class PluginValidationError(PluginError):
    """插件参数校验失败。"""

    def __init__(self, message: str = "插件参数校验失败", **kwargs):
        """构造参数校验错误，默认错误码 PLUGIN_VALIDATION_ERROR。"""
        super().__init__(message=message, code=kwargs.pop("code", "PLUGIN_VALIDATION_ERROR"), **kwargs)


class PluginConflictError(PluginError):
    """插件资源冲突（默认可重试）。"""

    def __init__(self, message: str = "插件资源冲突", **kwargs):
        """构造资源冲突错误，默认错误码 PLUGIN_CONFLICT、可重试。"""
        super().__init__(message=message, code=kwargs.pop("code", "PLUGIN_CONFLICT"), retryable=kwargs.pop("retryable", True), **kwargs)


class PluginNotFoundError(PluginError):
    """插件资源不存在。"""

    def __init__(self, message: str = "插件资源不存在", **kwargs):
        """构造资源不存在错误，默认错误码 PLUGIN_NOT_FOUND。"""
        super().__init__(message=message, code=kwargs.pop("code", "PLUGIN_NOT_FOUND"), **kwargs)


class PluginQuotaError(PluginError):
    """插件资源配额不足。"""

    def __init__(self, message: str = "插件资源配额不足", **kwargs):
        """构造配额不足错误，默认错误码 PLUGIN_QUOTA_EXCEEDED。"""
        super().__init__(
            message=message,
            code=kwargs.pop("code", "PLUGIN_QUOTA_EXCEEDED"),
            retryable=kwargs.pop("retryable", False),
            **kwargs,
        )


class PluginRateLimitError(PluginError):
    """插件调用被限流（默认可重试）。"""

    def __init__(self, message: str = "插件调用被限流", **kwargs):
        """构造限流错误，默认错误码 PLUGIN_RATE_LIMITED、可重试。"""
        super().__init__(message=message, code=kwargs.pop("code", "PLUGIN_RATE_LIMITED"), retryable=kwargs.pop("retryable", True), **kwargs)


class PluginUnavailableError(PluginError):
    """插件能力不可用（默认可重试）。"""

    def __init__(self, message: str = "插件能力不可用", **kwargs):
        """构造能力不可用错误，默认错误码 PLUGIN_UNAVAILABLE、可重试。"""
        super().__init__(message=message, code=kwargs.pop("code", "PLUGIN_UNAVAILABLE"), retryable=kwargs.pop("retryable", True), **kwargs)


class PluginQuotaUnconfiguredError(PluginUnavailableError):
    """必需的有限配额缺失；配置它不是一次瞬态重试能解决的。"""

    def __init__(self, message: str = "插件资源配额未配置", **kwargs):
        """构造配额未配置错误，默认错误码 PLUGIN_QUOTA_UNCONFIGURED、不可重试。"""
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
