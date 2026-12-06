"""不暴露可复用凭据的节点安装/修复系统服务客户端。"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping

from src.plugin_sdk.system._base import FixedSystemClient, SystemGateway


def _safe_mapping(values: Mapping[str, object]) -> tuple[tuple[str, object], ...]:
    return tuple((str(key), value) for key, value in values.items())


@dataclass(frozen=True)
class RepairContextRequest:
    task_id: str


@dataclass(frozen=True)
class RepairContext:
    task_id: str
    node_id: str
    node_name: str
    allowed_commands: tuple[str, ...]
    requires_approval: bool
    task_version: int


@dataclass(frozen=True)
class RepairCommandRequest:
    task_id: str
    command: str
    parameters: tuple[tuple[str, object], ...]
    idempotency_key: str


@dataclass(frozen=True)
class RepairCommandResult:
    request_id: str
    state: str
    summary: str
    exit_status: int | None = None
    log: str = ""
    duration_ms: int = 0


@dataclass(frozen=True)
class RepairSessionRequest:
    task_id: str
    request_id: str
    idempotency_key: str
    expected_task_version: int


@dataclass(frozen=True)
class RepairSession:
    session_id: str
    request_id: str
    state: str


class NodeInstallClient(FixedSystemClient):
    """将安装/修复意图交给宿主执行，绝不返回 SSH 密钥或密码。"""

    __slots__ = ()

    def __init__(self, gateway: SystemGateway):
        super().__init__(gateway)

    def get_repair_context(self, *, task_id: str) -> RepairContext:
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
