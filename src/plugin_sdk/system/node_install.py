"""不暴露可复用凭据的节点安装/修复系统服务客户端。"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping

from src.plugin_sdk.system._base import FixedSystemClient, SystemGateway


def _safe_mapping(values: Mapping[str, object]) -> tuple[tuple[str, object], ...]:
    """把映射归一化为 ``(键, 值)`` 元组序列，供冻结请求携带。"""
    return tuple((str(key), value) for key, value in values.items())


@dataclass(frozen=True)
class RepairContextRequest:
    """读取修复上下文的请求。"""

    task_id: str


@dataclass(frozen=True)
class RepairContext:
    """修复上下文：任务绑定的节点、允许命令与审批要求。"""

    task_id: str
    node_id: str
    node_name: str
    allowed_commands: tuple[str, ...]
    requires_approval: bool
    task_version: int


@dataclass(frozen=True)
class RepairCommandRequest:
    """执行修复命令的请求，携带幂等键防重复执行。"""

    task_id: str
    command: str
    parameters: tuple[tuple[str, object], ...]
    idempotency_key: str


@dataclass(frozen=True)
class RepairCommandResult:
    """修复命令的执行结果与日志摘要。"""

    request_id: str
    state: str
    summary: str
    exit_status: int | None = None
    log: str = ""
    duration_ms: int = 0


@dataclass(frozen=True)
class RepairSessionRequest:
    """挂载修复会话的请求，携带期望任务版本做并发校验。"""

    task_id: str
    request_id: str
    idempotency_key: str
    expected_task_version: int


@dataclass(frozen=True)
class RepairSession:
    """修复会话句柄：会话 ID、关联请求与当前状态。"""

    session_id: str
    request_id: str
    state: str


class NodeInstallClient(FixedSystemClient):
    """将安装/修复意图交给宿主执行，绝不返回 SSH 密钥或密码。"""

    __slots__ = ()

    def __init__(self, gateway: SystemGateway):
        """保存宿主注入的系统服务网关。"""
        super().__init__(gateway)

    def get_repair_context(self, *, task_id: str) -> RepairContext:
        """读取修复任务的上下文（节点、允许命令、审批要求）。

        Args:
            task_id: 修复任务 ID。

        Returns:
            修复上下文对象。

        Raises:
            TypeError: 宿主返回的上下文不符合契约时抛出。
        """
        raw = self._dispatch(
            "node_install", "repair_context.read", RepairContextRequest(task_id=str(task_id))
        )
        if isinstance(raw, RepairContext):
            return raw
        if not isinstance(raw, dict):
            raise TypeError("宿主返回的修复上下文不符合契约")
        return RepairContext(
            task_id=str(raw["task_id"]),
            node_id=str(raw["node_id"]),
            node_name=str(raw["node_name"]),
            allowed_commands=tuple(str(item) for item in raw.get("allowed_commands", ())),
            requires_approval=bool(raw.get("requires_approval")),
            task_version=int(raw["task_version"]),
        )

    def execute_repair_command(
        self,
        *,
        task_id: str,
        command: str,
        parameters: Mapping[str, object],
        idempotency_key: str,
    ) -> RepairCommandResult:
        """在宿主授权下执行一条修复命令。

        Args:
            task_id: 修复任务 ID。
            command: 待执行的命令，必须在上下文的允许列表内。
            parameters: 命令参数映射。
            idempotency_key: 幂等键，防止同一命令重复执行。

        Returns:
            命令执行结果，含状态、摘要与日志。

        Raises:
            TypeError: 宿主返回的执行结果不符合契约时抛出。
        """
        raw = self._dispatch(
            "node_install",
            "repair_command.execute",
            RepairCommandRequest(
                task_id=str(task_id),
                command=str(command),
                parameters=_safe_mapping(parameters),
                idempotency_key=str(idempotency_key),
            ),
        )
        if isinstance(raw, RepairCommandResult):
            return raw
        if not isinstance(raw, dict):
            raise TypeError("宿主返回的修复执行结果不符合契约")
        return RepairCommandResult(
            request_id=str(raw["request_id"]),
            state=str(raw["state"]),
            summary=str(raw.get("summary") or ""),
            exit_status=(None if raw.get("exit_status") is None else int(raw["exit_status"])),
            log=str(raw.get("log") or ""),
            duration_ms=int(raw.get("duration_ms") or 0),
        )

    def attach_repair_session(
        self,
        *,
        task_id: str,
        request_id: str,
        idempotency_key: str,
        expected_task_version: int,
    ) -> RepairSession:
        """把已执行的修复请求挂载到修复会话。

        Args:
            task_id: 修复任务 ID。
            request_id: 已执行的修复命令请求 ID。
            idempotency_key: 幂等键，防止重复挂载。
            expected_task_version: 期望的任务版本号，用于并发校验。

        Returns:
            修复会话句柄。

        Raises:
            TypeError: 宿主返回的会话不符合契约时抛出。
        """
        raw = self._dispatch(
            "node_install",
            "repair_session.attach",
            RepairSessionRequest(
                task_id=str(task_id),
                request_id=str(request_id),
                idempotency_key=str(idempotency_key),
                expected_task_version=int(expected_task_version),
            ),
        )
        if isinstance(raw, RepairSession):
            return raw
        if not isinstance(raw, dict):
            raise TypeError("宿主返回的修复会话不符合契约")
        return RepairSession(
            session_id=str(raw["session_id"]),
            request_id=str(raw["request_id"]),
            state=str(raw["state"]),
        )


__all__ = [
    "NodeInstallClient",
    "RepairCommandRequest",
    "RepairCommandResult",
    "RepairContext",
    "RepairContextRequest",
    "RepairSession",
    "RepairSessionRequest",
]
