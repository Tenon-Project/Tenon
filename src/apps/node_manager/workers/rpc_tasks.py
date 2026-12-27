"""需要异步 Server-Stream RPC 支持的 node_manager 队列任务处理器。"""
from __future__ import annotations

from asgiref.sync import sync_to_async

from src.apps.node_manager.rpc import default_command_rpc, default_diagnostics_rpc
from src.apps.workers.task_queue import task_handler
from src.gen.tenon_proto.tenon.node.v1 import command_pb2, diagnostics_pb2


@task_handler("node_manager.exec_shell_single")
def handle_exec_shell_single_task(payload: dict) -> dict[str, object]:
    """在 Worker 线程内流式消费 ``CommandExecutionService.ExecShellSingle`` 写入命令句柄。"""
    from src.apps.plugin.core.port_adapters import (
        publish_command_completion_sentinel,
        publish_command_output_chunk,
        update_command_handle_completion,
    )

    request_id = str(payload["request_id"])
    node_uuid = str(payload["node_uuid"])
    chunks = default_command_rpc.exec_shell_single_sync(
        node_uuid,
        request_id=request_id,
        shell=str(payload["shell"]),
        base_path=str(payload.get("base_path") or "/"),
        timeout_seconds=int(payload.get("timeout_seconds") or 60),
        capture_stdout=bool(payload.get("capture_stdout", True)),
        max_output_lines=int(payload.get("max_output_lines") or 10_000),
        actor_user_id=payload.get("actor_user_id"),
    )
    completed = False
    for chunk in chunks:
        msg = chunk.message
        if not isinstance(msg, command_pb2.ExecShellSingleFrame):
            continue
        if msg.event_kind == "output":
            publish_command_output_chunk(
                request_id,
                stream=str(msg.stream or "stdout"),
                seq=int(msg.seq or 0),
                payload=bytes(msg.payload or b""),
            )
        elif msg.event_kind == "completed":
            completed = True
            exit_code = int(msg.exit_code) if msg.has_exit_code else None
            finished_at = int(msg.finished_at) if msg.finished_at else None
            truncated = bool(msg.truncated)
            error = str(msg.error or "")
            update_command_handle_completion(
                request_id,
                exit_code=exit_code,
                finished_at=finished_at,
                truncated=truncated,
                error=error,
            )
            publish_command_completion_sentinel(
                request_id,
                exit_code=exit_code,
                finished_at=finished_at,
                truncated=truncated,
                error=error,
            )
    return {"request_id": request_id, "completed": completed}


@task_handler("node_manager.system_log_follow_stream")
def handle_system_log_follow_stream_task(payload: dict) -> dict[str, object]:
    """在 Worker 线程内消费 ``DiagnosticsService.FollowSystemLogs`` 实时日志流。"""
    import asyncio
    from src.apps.node_manager.models import NodeLogFollowSession
    from src.apps.node_manager.services.system_log_follow import NodeSystemLogFollowService

    follow_id = str(payload["follow_id"])
    item = NodeLogFollowSession.objects.filter(follow_id=follow_id).first()
    if item is None:
        return {"follow_id": follow_id, "skipped": True}

    node_uuid = str(item.node_id)
    req_id = str(item.request_id)
    handle_started = sync_to_async(NodeSystemLogFollowService.handle_started, thread_sensitive=True)
    handle_entry = sync_to_async(NodeSystemLogFollowService.handle_entry, thread_sensitive=True)
    handle_result = sync_to_async(NodeSystemLogFollowService.handle_result, thread_sensitive=True)
    is_stopping = sync_to_async(
        lambda: NodeLogFollowSession.objects.filter(
            follow_id=follow_id,
            status=NodeLogFollowSession.Status.STOPPING,
        ).exists(),
        thread_sensitive=True,
    )

    async def _run() -> None:
        """消费实时日志流并按帧类型回调会话服务的开始、条目与结果处理。"""
        started = False
        async for chunk in default_diagnostics_rpc.follow_system_logs_stream(
            node_uuid,
            request_id=req_id,
            source=item.source,
            service_id=item.service_id,
            contains=item.contains,
            max_seconds=item.max_seconds,
            actor_user_id=item.requested_by_id,
        ):
            if await is_stopping():
                await handle_result(node_uuid, {"request_id": req_id, "status": "stopped"})
                return
            frame = chunk.message
            if not isinstance(frame, diagnostics_pb2.SystemLogFollowFrame):
                continue
            kind = str(frame.event_kind or "").strip().lower()
            if kind == "started" and not started:
                started = True
                await handle_started(node_uuid, {"request_id": req_id})
            elif kind == "entry":
                if not started:
                    started = True
                    await handle_started(node_uuid, {"request_id": req_id})
                await handle_entry(node_uuid, {
                    "request_id": req_id,
                    "sequence": int(frame.sequence),
                    "entry": str(frame.entry or ""),
                })
            elif kind == "result":
                await handle_result(node_uuid, {
                    "request_id": req_id,
                    "status": str(frame.status or "completed"),
                    "error_code": str(frame.error_code or ""),
                    "error": str(frame.error or ""),
                })
                return
        await handle_result(node_uuid, {"request_id": req_id, "status": "completed"})

    asyncio.run(_run())
    return {"follow_id": follow_id, "done": True}
