"""宿主提供的通用 Runtime 控制面契约。"""

from .contracts import (
    ContractValidationError,
    RuntimePlacement,
    RuntimeHostCapability,
    RuntimeLease,
    RuntimeSpec,
    RuntimeStartCommand,
    RuntimeStopCommand,
    parse_resource_placement,
    parse_runtime_host_capability,
    parse_runtime_lease,
    parse_runtime_spec,
    parse_runtime_start_command,
    parse_runtime_stop_command,
)


def ensure_runtime_models() -> None:
    """兼容旧启动流程；Runtime 表由 Django migrations 管理。"""
    return None


__all__ = [
    "ContractValidationError",
    "RuntimePlacement",
    "RuntimeHostCapability",
    "RuntimeLease",
    "RuntimeSpec",
    "RuntimeStartCommand",
    "RuntimeStopCommand",
    "ensure_runtime_models",
    "parse_resource_placement",
    "parse_runtime_host_capability",
    "parse_runtime_lease",
    "parse_runtime_spec",
    "parse_runtime_start_command",
    "parse_runtime_stop_command",
]
