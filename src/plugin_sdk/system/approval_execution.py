"""面向单个精确插件操作的类型化宿主审批委托。"""

from __future__ import annotations

import json
import math
import re
from collections.abc import Callable, Mapping
from contextlib import AbstractContextManager
from dataclasses import dataclass


_IDENTITY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")


def _identity(value: object, field: str) -> str:
    """校验字段为符合身份模式的合法标识字符串。"""
    if type(value) is not str or not _IDENTITY.fullmatch(value):
        raise ValueError(f"{field} 无效")
    return value


def canonical_hook_payload(payload: Mapping[str, object]) -> str:
    """把 Hook payload 序列化为规范 JSON（排序键、紧凑分隔符、ASCII 转义）。

    Args:
        payload: 待序列化的 Hook payload，必须是 JSON 可序列化值的映射。

    Returns:
        可用于逐字节比对的规范 JSON 字符串。

    Raises:
        TypeError: payload 不是映射或其键不是字符串时抛出。
        ValueError: 含非有限数值、不是 JSON 值或超过大小上限时抛出。
    """
    if not isinstance(payload, Mapping):
        raise TypeError("Hook payload 必须是映射")

    def reject_nonfinite(value: object) -> None:
        """递归拒绝非有限浮点数与非字符串键。"""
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
    """审批执行请求：把一次 Agent 工具调用绑定到单个精确插件操作。"""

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
        """校验标识字段格式、布尔类型及 hook_payload_json 的规范 JSON 形态。"""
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
    """审批执行决定请求：携带批准/拒绝结果与可选二次验证信息。"""

    approval_id: str
    approved: bool
    two_factor_code: str = ""
    two_factor_method: str = ""

    def __post_init__(self) -> None:
        """校验 approval_id 格式与决定、二次验证字段的类型和长度。"""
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
    """审批执行绑定请求：把已批准的审批绑定到当前执行范围。"""

    approval_id: str

    def __post_init__(self) -> None:
        """校验 approval_id 格式。"""
        _identity(self.approval_id, "approval_id")


@dataclass(frozen=True)
class ApprovalExecutionDecision:
    """审批执行决定结果：携带审批状态与二次验证核验结论。"""

    approval_id: str
    status: str
    step_up_verified: bool = False

    def __post_init__(self) -> None:
        """校验 approval_id 格式、状态枚举与 step_up_verified 类型。"""
        _identity(self.approval_id, "approval_id")
        if self.status not in {"pending", "approved", "rejected"}:
            raise ValueError("审批状态无效")
        if type(self.step_up_verified) is not bool:
            raise TypeError("step_up_verified 必须是 bool")


class ApprovedExecutionScope(AbstractContextManager["ApprovedExecutionScope"]):
    """宿主创建的已批准执行范围；回调不会跨入请求载荷。"""

    __slots__ = ("__enter_callback", "__exit_callback", "__token", "__entered")

    def __init__(self, enter_callback: Callable[[], object], exit_callback: Callable[[object], None]):
        """保存进入/退出范围的宿主回调。"""
        if not callable(enter_callback) or not callable(exit_callback):
            raise TypeError("审批 scope callback 无效")
        self.__enter_callback = enter_callback
        self.__exit_callback = exit_callback
        self.__token: object | None = None
        self.__entered = False

    def __enter__(self) -> "ApprovedExecutionScope":
        """进入已批准执行范围；重复进入会被拒绝。

        Returns:
            范围自身，供 ``with`` 语句绑定。

        Raises:
            RuntimeError: 同一范围被重复进入时抛出。
        """
        if self.__entered:
            raise RuntimeError("审批 scope 不得重复进入")
        self.__token = self.__enter_callback()
        self.__entered = True
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> bool:
        """退出范围并调用宿主退出回调；不吞掉任何异常。

        Returns:
            恒为 ``False``，异常继续向外传播。
        """
        if self.__entered:
            token, self.__token, self.__entered = self.__token, None, False
            self.__exit_callback(token)
        return False


class ApprovalExecutionClient:
    """审批执行系统服务客户端：发起请求、提交决定与绑定已批准执行范围。"""

    __slots__ = ("__gateway",)

    def __init__(self, gateway):
        """保存宿主注入的系统服务网关。"""
        self.__gateway = gateway

    def request(self, request: ApprovalExecutionRequest) -> ApprovalExecutionDecision:
        """为单个插件操作发起审批执行并返回当前决定。

        Args:
            request: 审批执行请求。

        Returns:
            审批执行决定。
        """
        return self.__gateway.call_system("approval_execution", "execution.request", request)

    def decide(self, request: ApprovalExecutionDecisionRequest) -> ApprovalExecutionDecision:
        """对一条审批执行提交批准或拒绝决定。

        Args:
            request: 审批执行决定请求。

        Returns:
            审批执行决定。
        """
        return self.__gateway.call_system("approval_execution", "execution.decide", request)

    def approved_execution(self, approval_id: str) -> ApprovedExecutionScope:
        """把已批准的审批绑定为可用的执行范围。

        Args:
            approval_id: 审批 ID。

        Returns:
            已批准执行范围的上下文管理器。
        """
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
