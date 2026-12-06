"""Typed Host approval delegation for one exact plugin operation."""

from __future__ import annotations

import json
import math
import re
from collections.abc import Callable, Mapping
from contextlib import AbstractContextManager
from dataclasses import dataclass


_IDENTITY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")


def _identity(value: object, field: str) -> str:
    if type(value) is not str or not _IDENTITY.fullmatch(value):
        raise ValueError(f"{field} 无效")
    return value


def canonical_hook_payload(payload: Mapping[str, object]) -> str:
    if not isinstance(payload, Mapping):
        raise TypeError("Hook payload 必须是映射")

    def reject_nonfinite(value: object) -> None:
        if isinstance(value, float) and not math.isfinite(value):
            raise ValueError("Hook payload 不允许非有限数值")
        if isinstance(value, Mapping):
            if any(type(key) is not str for key in value):
                raise TypeError("Hook payload 键必须是字符串")
            for nested in value.values():
                reject_nonfinite(nested)
        elif isinstance(value, (list, tuple)):
            for nested in value:
                reject_nonfinite(nested)

    reject_nonfinite(payload)
    try:
        encoded = json.dumps(
            dict(payload),
            ensure_ascii=True,
            allow_nan=False,
            separators=(",", ":"),
            sort_keys=True,
        )
    except (TypeError, ValueError) as exc:
        raise ValueError("Hook payload 必须是 JSON 值") from exc
    if len(encoded.encode("utf-8")) > 32768:
        raise ValueError("Hook payload 超过审批上限")
    return encoded


@dataclass(frozen=True)
class ApprovalExecutionRequest:
    run_id: str
    tool_call_id: str
    tool_name: str
    target_plugin_id: str
    hook_name: str
    operation_id: str
    hook_payload_json: str
    system_service: str
    system_operation: str
    requires_step_up: bool

    def __post_init__(self) -> None:
        for value, field in (
            (self.run_id, "run_id"),
            (self.tool_call_id, "tool_call_id"),
            (self.tool_name, "tool_name"),
            (self.target_plugin_id, "target_plugin_id"),
            (self.hook_name, "hook_name"),
            (self.operation_id, "operation_id"),
            (self.system_service, "system_service"),
            (self.system_operation, "system_operation"),
        ):
            _identity(value, field)
        if type(self.requires_step_up) is not bool:
            raise TypeError("requires_step_up 必须是 bool")
        if type(self.hook_payload_json) is not str:
            raise TypeError("hook_payload_json 必须是字符串")
        try:
            payload = json.loads(self.hook_payload_json)
        except (TypeError, json.JSONDecodeError) as exc:
            raise ValueError("hook_payload_json 无效") from exc
        if not isinstance(payload, dict) or canonical_hook_payload(payload) != self.hook_payload_json:
            raise ValueError("hook_payload_json 必须是规范 JSON 对象")


@dataclass(frozen=True)
class ApprovalExecutionDecisionRequest:
    approval_id: str
    approved: bool
    two_factor_code: str = ""
    two_factor_method: str = ""

    def __post_init__(self) -> None:
        _identity(self.approval_id, "approval_id")
        if type(self.approved) is not bool:
            raise TypeError("approved 必须是 bool")
        for value, field in (
            (self.two_factor_code, "two_factor_code"),
            (self.two_factor_method, "two_factor_method"),
        ):
            if type(value) is not str or len(value) > 256:
                raise ValueError(f"{field} 无效")


@dataclass(frozen=True)
class ApprovalExecutionBindRequest:
    approval_id: str

    def __post_init__(self) -> None:
        _identity(self.approval_id, "approval_id")


@dataclass(frozen=True)
class ApprovalExecutionDecision:
    approval_id: str
    status: str
    step_up_verified: bool = False

    def __post_init__(self) -> None:
        _identity(self.approval_id, "approval_id")
        if self.status not in {"pending", "approved", "rejected"}:
            raise ValueError("审批状态无效")
        if type(self.step_up_verified) is not bool:
            raise TypeError("step_up_verified 必须是 bool")


class ApprovedExecutionScope(AbstractContextManager["ApprovedExecutionScope"]):
    """Host-created scope; callbacks never cross into request payloads."""

    __slots__ = ("__enter_callback", "__exit_callback", "__token", "__entered")

    def __init__(self, enter_callback: Callable[[], object], exit_callback: Callable[[object], None]):
        if not callable(enter_callback) or not callable(exit_callback):
            raise TypeError("审批 scope callback 无效")
        self.__enter_callback = enter_callback
        self.__exit_callback = exit_callback
        self.__token: object | None = None
        self.__entered = False

    def __enter__(self) -> "ApprovedExecutionScope":
        if self.__entered:
            raise RuntimeError("审批 scope 不得重复进入")
        self.__token = self.__enter_callback()
        self.__entered = True
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> bool:
        if self.__entered:
            token, self.__token, self.__entered = self.__token, None, False
            self.__exit_callback(token)
        return False


class ApprovalExecutionClient:
    __slots__ = ("__gateway",)

    def __init__(self, gateway):
        self.__gateway = gateway

    def request(self, request: ApprovalExecutionRequest) -> ApprovalExecutionDecision:
        return self.__gateway.call_system("approval_execution", "execution.request", request)

    def decide(self, request: ApprovalExecutionDecisionRequest) -> ApprovalExecutionDecision:
        return self.__gateway.call_system("approval_execution", "execution.decide", request)

    def approved_execution(self, approval_id: str) -> ApprovedExecutionScope:
        return self.__gateway.call_system(
            "approval_execution",
            "execution.bind",
            ApprovalExecutionBindRequest(approval_id),
        )


__all__ = [
    "ApprovalExecutionBindRequest",
    "ApprovalExecutionClient",
    "ApprovalExecutionDecision",
    "ApprovalExecutionDecisionRequest",
    "ApprovalExecutionRequest",
    "ApprovedExecutionScope",
    "canonical_hook_payload",
]
