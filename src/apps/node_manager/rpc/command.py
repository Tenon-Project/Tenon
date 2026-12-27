"""节点 Shell 命令与定时任务 RPC 客户端。"""
from __future__ import annotations

import uuid as _uuid
from collections.abc import AsyncIterator, Mapping
from typing import Any

from src.apps.core.realtime.gateway_client import GatewayStreamChunk
from src.apps.node_manager.rpc.registry import DomainRpcBase, int_or_zero
from src.gen.tenon_proto.tenon.common.v1 import common_pb2
from src.gen.tenon_proto.tenon.node.v1 import command_pb2

SVC = "/tenon.node.v1.CommandExecutionService"

_TASK_ACTION_MAP = {
    "add": command_pb2.SCHEDULED_TASK_ACTION_ADD,
    "remove": command_pb2.SCHEDULED_TASK_ACTION_REMOVE,
    "reload": command_pb2.SCHEDULED_TASK_ACTION_RELOAD,
}


class CommandRpcClient(DomainRpcBase):
    """强类型节点命令与定时任务 RPC 客户端。"""

    SVC = SVC

    async def run_shell_stream(
        self,
        node_uuid: str,
        *,
        task_uuid: str,
        shell: str,
        base_path: str = "",
        request_id: str = "",
        actor_user_id: int | str | None = None,
        timeout_ms: int | None = None,
    ) -> AsyncIterator[GatewayStreamChunk]:
        """以流式方式在节点上执行 Shell 命令，逐帧产出输出。"""
        req = command_pb2.RunShellRequest(
            task_uuid=str(task_uuid),
            shell=str(shell),
            base_path=str(base_path or ""),
            request_id=str(request_id or _uuid.uuid4()),
        )
        async for chunk in self._client.invoke_server_stream(
            node_uuid,
            f"{SVC}/RunShell",
            req,
            response_cls=command_pb2.RunShellOutputFrame,
            actor_user_id=actor_user_id,
            timeout_ms=timeout_ms,
        ):
            yield chunk

    def run_shell_sync(
        self,
        node_uuid: str,
        *,
        task_uuid: str,
        shell: str,
        base_path: str = "",
        request_id: str = "",
        actor_user_id: int | str | None = None,
        timeout_ms: int | None = None,
    ) -> list[GatewayStreamChunk]:
        """同步在节点上执行 Shell 命令，返回全部输出帧。"""
        req = command_pb2.RunShellRequest(
            task_uuid=str(task_uuid),
            shell=str(shell),
            base_path=str(base_path or ""),
            request_id=str(request_id or _uuid.uuid4()),
        )
        return self._client.invoke_server_stream_sync(
            node_uuid,
            f"{SVC}/RunShell",
            req,
            response_cls=command_pb2.RunShellOutputFrame,
            actor_user_id=actor_user_id,
            timeout_ms=timeout_ms,
        )

    async def abort_shell(
        self,
        node_uuid: str,
        *,
        task_uuid: str,
        request_id: str = "",
        actor_user_id: int | str | None = None,
    ) -> common_pb2.Ack:
        """异步中止节点上正在执行的 Shell 任务。"""
        req = command_pb2.AbortShellRequest(task_uuid=str(task_uuid), request_id=str(request_id or ""))
        return await self._unary(
            node_uuid, f"{SVC}/AbortShell", req, common_pb2.Ack,
            actor_user_id=actor_user_id, bypass_backpressure=True,
        )

    def abort_shell_sync(
        self,
        node_uuid: str,
        *,
        task_uuid: str,
        request_id: str = "",
        actor_user_id: int | str | None = None,
    ) -> common_pb2.Ack:
        """同步中止节点上正在执行的 Shell 任务。"""
        req = command_pb2.AbortShellRequest(task_uuid=str(task_uuid), request_id=str(request_id or ""))
        return self._unary_sync(
            node_uuid, f"{SVC}/AbortShell", req, common_pb2.Ack,
            actor_user_id=actor_user_id, bypass_backpressure=True,
        )

    async def exec_shell_single_stream(
        self,
        node_uuid: str,
        *,
        request_id: str,
        shell: str,
        base_path: str = "",
        timeout_seconds: int = 60,
        capture_stdout: bool = True,
        max_output_lines: int = 10_000,
        actor_user_id: int | str | None = None,
    ) -> AsyncIterator[GatewayStreamChunk]:
        """异步执行单次 Shell 命令，按帧流式产出输出。"""
        req = command_pb2.ExecShellSingleRequest(
            request_id=str(request_id),
            shell=str(shell),
            base_path=str(base_path or ""),
            timeout_seconds=int(timeout_seconds),
            capture_stdout=bool(capture_stdout),
            max_output_lines=int(max_output_lines),
        )
        async for chunk in self._client.invoke_server_stream(
            node_uuid,
            f"{SVC}/ExecShellSingle",
            req,
            response_cls=command_pb2.ExecShellSingleFrame,
            actor_user_id=actor_user_id,
            timeout_ms=max(1000, int(timeout_seconds) * 1000 + 5000),
        ):
            yield chunk

    def exec_shell_single_sync(
        self,
        node_uuid: str,
        *,
        request_id: str,
        shell: str,
        base_path: str = "",
        timeout_seconds: int = 60,
        capture_stdout: bool = True,
        max_output_lines: int = 10_000,
        actor_user_id: int | str | None = None,
    ) -> list[GatewayStreamChunk]:
        """同步执行单次 Shell 命令，返回全部输出帧。"""
        req = command_pb2.ExecShellSingleRequest(
            request_id=str(request_id),
            shell=str(shell),
            base_path=str(base_path or ""),
            timeout_seconds=int(timeout_seconds),
            capture_stdout=bool(capture_stdout),
            max_output_lines=int(max_output_lines),
        )
        return self._client.invoke_server_stream_sync(
            node_uuid,
            f"{SVC}/ExecShellSingle",
            req,
            response_cls=command_pb2.ExecShellSingleFrame,
            actor_user_id=actor_user_id,
            timeout_ms=max(1000, int(timeout_seconds) * 1000 + 5000),
        )

    def exec_shell_single_collect(
        self,
        node_uuid: str,
        *,
        request_id: str,
        shell: str,
        base_path: str = "",
        timeout_seconds: int = 60,
        capture_stdout: bool = True,
        max_output_lines: int = 10_000,
        actor_user_id: int | str | None = None,
    ) -> dict[str, Any]:
        """执行单次命令并按 ``ExecShellSingleFrame`` 帧协议聚合结果。"""
        chunks = self.exec_shell_single_sync(
            node_uuid,
            request_id=request_id,
            shell=shell,
            base_path=base_path,
            timeout_seconds=timeout_seconds,
            capture_stdout=capture_stdout,
            max_output_lines=max_output_lines,
            actor_user_id=actor_user_id,
        )
        stdout_parts: list[str] = []
        stderr_parts: list[str] = []
        exit_code: int | None = None
        finished_at: int | None = None
        truncated = False
        error = ""
        completed = False

        for chunk in chunks:
            msg = chunk.message
            if not isinstance(msg, command_pb2.ExecShellSingleFrame):
                continue
            kind = str(msg.event_kind or "")
            if kind == "output":
                text = bytes(msg.payload or b"").decode("utf-8", errors="replace")
                if str(msg.stream or "stdout").lower() == "stderr":
                    stderr_parts.append(text)
                else:
                    stdout_parts.append(text)
            elif kind == "completed":
                completed = True
                exit_code = int(msg.exit_code) if msg.has_exit_code else None
                finished_at = int(msg.finished_at) if msg.finished_at else None
                truncated = bool(msg.truncated)
                error = str(msg.error or "")

        if not completed and chunks:
            last = chunks[-1]
            if last.grpc_code not in (0, None) and not error:
                error = str(last.error_message or "NODE_RPC_FAILED")
        if exit_code is None and not error:
            exit_code = 0

        succeeded = (exit_code == 0) and not error
        return {
            "request_id": request_id,
            "ok": succeeded,
            "status": "completed" if succeeded else "failed",
            "exit_code": exit_code,
            "finished_at": finished_at,
            "stdout": "".join(stdout_parts),
            "stderr": "".join(stderr_parts),
            "truncated": truncated,
            "error": error,
        }

    def manage_scheduled_task(
        self,
        node_uuid: str,
        *,
        action: str,
        task: Mapping[str, Any] | None = None,
        task_uuid: str = "",
        actor_user_id: int | str | None = None,
    ) -> common_pb2.Ack:
        """新增、移除或重载节点的定时任务。"""
        action_enum = _TASK_ACTION_MAP.get(
            str(action or "").strip().lower(),
            command_pb2.SCHEDULED_TASK_ACTION_UNSPECIFIED,
        )
        task_spec = None
        if isinstance(task, Mapping) and task:
            task_spec = common_pb2.ScheduledTaskSpec(
                uuid=str(task.get("uuid") or task_uuid),
                name=str(task.get("name") or ""),
                type=str(task.get("type") or ""),
                exec_path=str(task.get("exec_path") or ""),
                shell=str(task.get("shell") or ""),
                time=int_or_zero(task.get("time")),
                week=[int(w) for w in (task.get("week") or [])],
                exec_count=int_or_zero(task.get("exec_count")),
                count=int_or_zero(task.get("count")),
            )
        req = command_pb2.ManageScheduledTaskRequest(
            action=action_enum,
            task=task_spec,
            task_uuid=str(task_uuid or (task.get("uuid") if isinstance(task, Mapping) else "") or ""),
        )
        return self._unary_sync(
            node_uuid, f"{SVC}/ManageScheduledTask", req, common_pb2.Ack,
            actor_user_id=actor_user_id,
        )


default_command_rpc = CommandRpcClient()
