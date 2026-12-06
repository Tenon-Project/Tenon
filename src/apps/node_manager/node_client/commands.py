from __future__ import annotations

import base64

from asgiref.sync import sync_to_async

from src.apps.node_manager.protocol import (
    DRIFT_COLLECT_PROBE,
    DRIFT_PROBE_RESULT,
    DOWNLOAD_FILE_ADD_TASKS,
    EXECUTE_OUTPUT,
    EXECUTE_RESULT,
    EXECUTE_RUN_SHELL,
    EXECUTE_START,
    EXECUTE_STOP,
    EXECUTE_STDOUT_CHUNK,
    PANEL_ARTIFACT_UPLOAD_RESULT,
    PANEL_SYSTEM_MAINTENANCE_PROGRESS,
    PANEL_SYSTEM_MAINTENANCE_RESULT,
    PANEL_EXEC_SHELL_SINGLE_COMPLETED,
    PANEL_EXEC_SHELL_SINGLE_OUTPUT,
    TASK_PROCESS_OUTPUT,
    TASK_PROCESS_START,
    TASK_PROCESS_STOP,
)
from src.apps.node_manager.protocol.schemas import parse_system_maintenance_event, parse_task_process_payload
from src.apps.screen.utils import screenUtil
from src.util.logger import Log


@Log.catch
async def run_shell(consumer, data):
    Log.debug("集群命令发送")
    await consumer.send_action(EXECUTE_RUN_SHELL, data)


@Log.catch
async def download_files(consumer, data):
    Log.debug("新增下载文件任务")
    await consumer.send_action(DOWNLOAD_FILE_ADD_TASKS, data)


@Log.catch
async def collect_drift_probe(consumer, event):
    data = event.get("data") if isinstance(event, dict) else event
    await consumer.send_action(DRIFT_COLLECT_PROBE, data or {})


@Log.catch
async def drift_probe_result(consumer, data: dict):
    if not isinstance(data, dict):
        return
    run_uuid = str(data.get("run_uuid") or data.get("request_id") or "").strip()
    results = data.get("results")
    if not run_uuid or not isinstance(results, list):
        return
    node_uuid = str(consumer._node_client__node_uuid)
    from src.apps.group.drift.services.drift_service import DriftService

    await sync_to_async(DriftService.process_result, thread_sensitive=True)(
        run_uuid=run_uuid,
        node_uuid=node_uuid,
        results=results,
        verified_node=consumer._node_client__node,
    )


@Log.catch
async def group_task_change(consumer, data: dict[str, str | dict]):
    action = data.get("action", "")
    if not action:
        return
    Log.info(f"节点任务状态改变:{action}")
    await consumer.send_action(f"task:{action}", payload=data.get("data"))


@Log.catch
async def execute_start(consumer, data: dict):
    if consumer._node_client__session:
        await consumer._node_client__session.command.handle_start(data)


@Log.catch
async def execute_output(consumer, data: dict):
    if consumer._node_client__session:
        await consumer._node_client__session.command.handle_output(data)


@Log.catch
async def execute_stdout_chunk(consumer, data: dict):
    if consumer._node_client__session:
        await consumer._node_client__session.command.stdout_chunk(data)


@Log.catch
async def execute_stop(consumer, data: dict):
    if consumer._node_client__session:
        await consumer._node_client__session.command.handle_stop(data)


@Log.catch
async def execute_result(consumer, data: dict):
    await execute_stop(consumer, data)


@Log.catch
async def system_maintenance_progress(consumer, data: dict):
    payload, errors = parse_system_maintenance_event(data, result=False)
    if errors or payload is None:
        Log.warning(f"节点维护进度消息校验失败: {errors[:3]}")
        return
    from src.apps.node_manager.services.system_maintenance import NodeMaintenanceService
    await sync_to_async(NodeMaintenanceService.handle_progress, thread_sensitive=True)(str(consumer._node_client__node_uuid), payload)


@Log.catch
async def system_maintenance_result(consumer, data: dict):
    payload, errors = parse_system_maintenance_event(data, result=True)
    if errors or payload is None:
        Log.warning(f"节点维护结果消息校验失败: {errors[:3]}")
        return
    from src.apps.node_manager.services.system_maintenance import NodeMaintenanceService
    await sync_to_async(NodeMaintenanceService.handle_result, thread_sensitive=True)(str(consumer._node_client__node_uuid), payload)


@Log.catch
async def network_diagnose_result(consumer, data: dict):
    if not isinstance(data, dict) or set(data) - {"request_id", "ok", "result", "error_code", "error"}:
        return
    from src.apps.node_manager.services.network_diagnostics import handle_result
    await sync_to_async(handle_result, thread_sensitive=True)(str(consumer._node_client__node_uuid), data)


@Log.catch
async def diagnostic_collect_result(consumer, data: dict):
    allowed = {"request_id", "ok", "local_path", "size_bytes", "error_code", "error"}
    if not isinstance(data, dict) or set(data) - allowed or not isinstance(data.get("ok"), bool):
        return
    from src.apps.node_manager.services.diagnostics import NodeDiagnosticService
    await sync_to_async(NodeDiagnosticService.handle_collection_result, thread_sensitive=True)(str(consumer._node_client__node_uuid), data)


@Log.catch
async def system_log_query_result(consumer, data: dict):
    allowed = {"request_id", "ok", "result", "error_code", "error"}
    if not isinstance(data, dict) or set(data) - allowed or not isinstance(data.get("ok"), bool):
        return
    from src.apps.node_manager.services.system_logs import NodeSystemLogService
    await sync_to_async(NodeSystemLogService.handle_result, thread_sensitive=True)(str(consumer._node_client__node_uuid), data)


@Log.catch
async def system_log_follow_started(consumer, data: dict):
    if not isinstance(data, dict) or set(data) != {"request_id"}:
        return
    from src.apps.node_manager.services.system_log_follow import NodeSystemLogFollowService
    await sync_to_async(NodeSystemLogFollowService.handle_started, thread_sensitive=True)(str(consumer._node_client__node_uuid), data)


@Log.catch
async def system_log_follow_entry(consumer, data: dict):
    if not isinstance(data, dict) or set(data) != {"request_id", "sequence", "entry"}:
        return
    from src.apps.node_manager.services.system_log_follow import NodeSystemLogFollowService
    await sync_to_async(NodeSystemLogFollowService.handle_entry, thread_sensitive=True)(str(consumer._node_client__node_uuid), data)


@Log.catch
async def system_log_follow_result(consumer, data: dict):
    allowed = {"request_id", "status", "error_code", "error"}
    if not isinstance(data, dict) or set(data) - allowed:
        return
    from src.apps.node_manager.services.system_log_follow import NodeSystemLogFollowService
    await sync_to_async(NodeSystemLogFollowService.handle_result, thread_sensitive=True)(str(consumer._node_client__node_uuid), data)

@Log.catch
async def inventory_collect_result(consumer, data: dict):
    if not isinstance(data, dict) or set(data) - {"request_id", "ok", "result", "error_code", "error"}:
        return
    from src.apps.node_manager.services.inventory import handle_inventory_result
    await sync_to_async(handle_inventory_result, thread_sensitive=True)(str(consumer._node_client__node_uuid), data)


@Log.catch
async def package_inventory_collect_result(consumer, data: dict):
    allowed = {"request_id", "ok", "result", "error_code", "error"}
    if not isinstance(data, dict) or set(data) - allowed or not isinstance(data.get("ok"), bool):
        return
    from src.apps.node_manager.services.inventory import handle_package_inventory_result
    await sync_to_async(handle_package_inventory_result, thread_sensitive=True)(str(consumer._node_client__node_uuid), data)


@Log.catch
async def gpu_health_collect_result(consumer, data: dict):
    """接收节点 GPU 健康采集结果，交由资产服务做闭集校验与持久化。"""
    allowed = {"request_id", "ok", "result", "error_code", "error"}
    if not isinstance(data, dict) or set(data) - allowed or not isinstance(data.get("ok"), bool):
        return
    from src.apps.node_manager.services.gpu_health import handle_gpu_health_result
    await sync_to_async(handle_gpu_health_result, thread_sensitive=True)(str(consumer._node_client__node_uuid), data)


@Log.catch
async def storage_operation_result(consumer, data: dict):
    """接收磁盘操作结果，推进操作状态机。

    节点回执是 ``StorageOperationResult.to_data()``：除 request_id/ok/data 外
    还带 platform/tier/before/after/error_code/message/raw_error_summary/
    duration_ms。字段集必须与节点完全对齐，否则真实回执会被当成非法消息丢弃，
    操作永远停在 ``sent`` 直到超时。
    """
    allowed = {
        "request_id", "ok", "tier", "operation", "platform",
        "before", "after", "data", "error_code", "message",
        "raw_error_summary", "error", "duration_ms",
    }
    if not isinstance(data, dict) or set(data) - allowed or not isinstance(data.get("ok"), bool):
        return
    from src.apps.node_manager.services.storage import handle_storage_operation_result
    await sync_to_async(handle_storage_operation_result, thread_sensitive=True)(
        str(consumer._node_client__node_uuid), data,
    )


@Log.catch
async def storage_inventory_result(consumer, data: dict):
    """接收磁盘与存储清单结果，交由存储服务做闭集校验与持久化。"""
    allowed = {
        "request_id", "ok", "data", "error_code", "message", "error",
        "platform", "tier", "operation", "before", "after",
        "raw_error_summary", "duration_ms",
    }
    if not isinstance(data, dict) or set(data) - allowed or not isinstance(data.get("ok"), bool):
        return
    from src.apps.node_manager.services.storage import handle_storage_inventory_result
    await sync_to_async(handle_storage_inventory_result, thread_sensitive=True)(
        str(consumer._node_client__node_uuid), data,
    )


@Log.catch
async def storage_config_result(consumer, data: dict):
    """接收数据根目录切换回执。"""
    allowed = {"request_id", "ok", "data", "error_code", "message", "error"}
    if not isinstance(data, dict) or set(data) - allowed or not isinstance(data.get("ok"), bool):
        return
    from src.apps.node_manager.services.storage import handle_storage_config_result
    await sync_to_async(handle_storage_config_result, thread_sensitive=True)(
        str(consumer._node_client__node_uuid), data,
    )


@Log.catch
async def storage_config_receipt_result(consumer, data: dict):
    """接收切根回执查询结果，用于面板重连后对账。"""
    allowed = {"request_id", "ok", "receipts", "error_code", "message", "error"}
    if not isinstance(data, dict) or set(data) - allowed:
        return
    # 外层 ok=False 表示查询本身失败（无权限/参数非法）：此时 receipts 即使
    # 有内容也不可信，不能拿去对账。
    if data.get("ok") is not True:
        return
    receipts = data.get("receipts")
    if not isinstance(receipts, list):
        return
    from src.apps.node_manager.services.storage import reconcile_data_root_receipts
    await sync_to_async(reconcile_data_root_receipts, thread_sensitive=True)(
        str(consumer._node_client__node_uuid), receipts,
    )


@Log.catch
async def storage_credential_result(consumer, data: dict):
    """接收凭据写入回执。

    面板不持久化凭据引用（引用只在调用方上下文里有效），因此这里只做结构与
    失败告警：成功回执写 info，失败回执写 warning，便于运维定位"填了密码但
    连接仍然失败"的问题。
    """
    allowed = {"request_id", "ok", "credential_ref", "error_code", "message", "error"}
    if not isinstance(data, dict) or set(data) - allowed or not isinstance(data.get("ok"), bool):
        return
    node_uuid = str(consumer._node_client__node_uuid)
    from src.apps.node_manager.services.storage import handle_storage_credential_result
    await sync_to_async(handle_storage_credential_result, thread_sensitive=True)(node_uuid, data)
    if not data.get("ok"):
        Log.warning(
            f"节点 {node_uuid} 存储凭据写入失败: "
            f"{data.get('error_code') or ''} {str(data.get('message') or '')[:256]}"
        )


@Log.catch
async def docker_builder_prune_result(consumer, data: dict):
    """接收构建缓存清理回执；结果只写日志，不落业务表。"""
    if not isinstance(data, dict) or not isinstance(data.get("ok"), bool):
        return
    node_uuid = str(consumer._node_client__node_uuid)
    if data.get("ok"):
        Log.info(f"节点 {node_uuid} 构建缓存清理完成")
    else:
        Log.warning(f"节点 {node_uuid} 构建缓存清理失败: {data.get('message') or data.get('error_code')}")


@Log.catch
async def system_user_query_result(consumer, data: dict):
    """接收系统用户查询回执，推进对应操作。

    节点回执除 request_id/ok 外还带 users/total/page/page_size/quota_mode/
    usage_scanned_at/error_code/message；字段集必须与节点完全对齐，否则真实
    回执会被当成非法消息丢弃，查询永远停在 ``sent`` 直到超时。
    """
    allowed = {
        "request_id", "ok", "users", "total", "page", "page_size",
        "quota_mode", "usage_scanned_at", "error_code", "message",
    }
    if not isinstance(data, dict) or set(data) - allowed or not isinstance(data.get("ok"), bool):
        return
    from src.apps.node_manager.services.system_users import SystemUserService
    await sync_to_async(SystemUserService.handle_result, thread_sensitive=True)(
        str(consumer._node_client__node_uuid), data,
    )


@Log.catch
async def system_user_manage_result(consumer, data: dict):
    """接收受管用户管理回执，推进操作状态机。"""
    allowed = {
        "request_id", "ok", "operation", "target", "detail", "results",
        "error_code", "message", "duration_ms",
    }
    if not isinstance(data, dict) or set(data) - allowed or not isinstance(data.get("ok"), bool):
        return
    from src.apps.node_manager.services.system_users import SystemUserService
    await sync_to_async(SystemUserService.handle_result, thread_sensitive=True)(
        str(consumer._node_client__node_uuid), data,
    )


@Log.catch
async def maintenance_preview_execute_result(consumer, data: dict):
    allowed = {"request_id", "preview_id", "snapshot_sha256", "ok", "result", "error_code", "error"}
    if not isinstance(data, dict) or set(data) - allowed or not isinstance(data.get("ok"), bool):
        return
    from src.apps.node_manager.services.maintenance_preview import MaintenancePreviewService
    await sync_to_async(MaintenancePreviewService.handle_execution_result, thread_sensitive=True)(
        str(consumer._node_client__node_uuid), data,
    )


@Log.catch
async def package_cache_preview_result(consumer, data: dict):
    allowed = {"request_id", "ok", "result", "error_code", "error"}
    if not isinstance(data, dict) or set(data) - allowed or not isinstance(data.get("ok"), bool):
        return
    from src.apps.node_manager.services.maintenance_preview import MaintenancePreviewService
    await sync_to_async(MaintenancePreviewService.handle_package_cache_preview_result, thread_sensitive=True)(
        str(consumer._node_client__node_uuid), data,
    )


@Log.catch
async def package_cache_execute_result(consumer, data: dict):
    allowed = {"request_id", "preview_id", "snapshot_sha256", "ok", "result", "error_code", "error"}
    if not isinstance(data, dict) or set(data) - allowed or not isinstance(data.get("ok"), bool):
        return
    from src.apps.node_manager.services.maintenance_preview import MaintenancePreviewService
    await sync_to_async(MaintenancePreviewService.handle_package_cache_execution_result, thread_sensitive=True)(
        str(consumer._node_client__node_uuid), data,
    )


@Log.catch
async def exec_shell_single_output(consumer, data: dict):
    request_id = data.get("request_id")
    if not request_id:
        return
    from src.apps.plugin.core.port_adapters import publish_command_output_chunk

    payload_b64 = data.get("bytes_b64") or data.get("chunk_b64")
    if isinstance(payload_b64, str) and payload_b64:
        payload = base64.b64decode(payload_b64)
    else:
        raw = data.get("chunk", data.get("line", ""))
        payload = raw if isinstance(raw, bytes) else str(raw or "").encode("utf-8", errors="replace")
    publish_command_output_chunk(
        str(request_id),
        stream=str(data.get("stream", "stdout")),
        seq=int(data.get("seq") or 0),
        payload=payload,
    )


@Log.catch
async def exec_shell_single_completed(consumer, data: dict):
    request_id = data.get("request_id")
    if not request_id:
        return
    from src.apps.plugin.core.port_adapters import (
        publish_command_completion_sentinel,
        update_command_handle_completion,
    )

    exit_code = data.get("exit_code", data.get("code"))
    finished_at = data.get("finished_at")
    truncated = bool(data.get("truncated", False))
    error = str(data.get("error", ""))
    exit_code_value = None
    if isinstance(exit_code, int) and not isinstance(exit_code, bool):
        exit_code_value = int(exit_code)
    finished_at_value = None
    if isinstance(finished_at, (int, float)) and not isinstance(finished_at, bool):
        finished_at_value = int(finished_at)
    update_command_handle_completion(
        str(request_id),
        exit_code=exit_code_value,
        finished_at=finished_at_value,
        truncated=truncated,
        error=error,
    )
    publish_command_completion_sentinel(
        str(request_id),
        exit_code=exit_code_value,
        finished_at=finished_at_value,
        truncated=truncated,
        error=error,
    )


def _process_plugin_artifact_upload_result(node_uuid: str, data: dict) -> None:
    """处理通用插件制品回包（仅状态机和入队，不做对象存储 IO）。"""
    from src.apps.plugin.core.port_adapters import (
        ARTIFACT_UPLOAD_ALLOWED_RESULT_FIELDS,
        _read_artifact_upload_status,
        begin_artifact_upload_verification,
        fail_artifact_upload_verification,
        update_artifact_upload_status,
    )

    if set(data) - ARTIFACT_UPLOAD_ALLOWED_RESULT_FIELDS:
        return
    request_id = data.get("request_id")
    if not request_id:
        return
    state = _read_artifact_upload_status(str(request_id))
    if state is None:
        return
    if node_uuid and str(state.get("node_uuid") or "") != node_uuid:
        Log.warning("节点尝试更新不属于自身的制品上传状态")
        return
    status = data.get("status")
    if status not in {"uploading", "completed", "failed"}:
        return
    if status == "failed":
        error = str(data.get("error") or "artifact upload failed")[:1024]
        fail_artifact_upload_verification(str(request_id), error)
        return
    if status == "uploading":
        if state.get("status") in {"pending", "uploading"}:
            update_artifact_upload_status(str(request_id), status="uploading")
        return

    # 节点的 completed 仅表示上传已结束。对象大小和摘要必须由 Worker 从
    # S3存储 独立读取，禁止在 WebSocket 路径中做对象存储 IO，也禁止把节点
    # 自报数据直接写成最终事实。
    claimed = begin_artifact_upload_verification(
        str(request_id),
        node_uuid=node_uuid,
        reported_checksum_hex=data.get("checksum_hex"),
    )
    if claimed is None:
        return
    try:
        from src.apps.workers.task_queue import TaskQueue

        TaskQueue.enqueue(
            queue="node-results",
            task_type="node.artifact_upload.verify",
            payload={"request_id": str(request_id)},
            idempotency_key=f"artifact-upload-verify:{request_id}",
        )
    except Exception as exc:
        Log.error(f"制品上传校验任务入队失败 request_id={request_id}: {type(exc).__name__}: {exc}")
        fail_artifact_upload_verification(str(request_id), "制品独立校验任务无法入队")


@Log.catch
async def artifact_upload_result(consumer, data: dict):
    from src.apps.node_manager.services.diagnostics import NodeDiagnosticService

    if consumer is not None:
        node_uuid = str(consumer._node_client__node_uuid)
        if await sync_to_async(NodeDiagnosticService.handle_upload_result, thread_sensitive=True)(node_uuid, data):
            return
    else:
        node_uuid = ""
    await sync_to_async(_process_plugin_artifact_upload_result, thread_sensitive=True)(node_uuid, data)


def _parse_task_process_payload(data: dict, action: str) -> dict[str, object] | None:
    payload, errors = parse_task_process_payload(data, action)
    if errors or payload is None:
        Log.warning(f"节点任务进程消息校验失败: action={action}, errors={errors[:3]}")
        return None
    return payload.to_data()


@Log.catch
async def task_process_start(consumer, data: dict):
    payload = _parse_task_process_payload(data, TASK_PROCESS_START)
    if payload is None:
        return
    screenUtil.task_runtime(consumer._node_client__node_uuid, payload["timestamp"])
    if consumer._node_client__session:
        await consumer._node_client__session.task.handle_process_start(payload)


async def task_process_output(consumer, data: dict):
    payload = _parse_task_process_payload(data, TASK_PROCESS_OUTPUT)
    if payload is None:
        return
    screenUtil.task_runtime(consumer._node_client__node_uuid, payload["timestamp"])
    if consumer._node_client__session:
        await consumer._node_client__session.task.handle_process_output(payload)


async def task_process_stop(consumer, data: dict):
    payload = _parse_task_process_payload(data, TASK_PROCESS_STOP)
    if payload is None:
        return
    screenUtil.task_stop(consumer._node_client__node_uuid)
    if consumer._node_client__session:
        await consumer._node_client__session.task.handle_process_stop(payload)


COMMAND_ACTIONS = {
    EXECUTE_START: execute_start,
    EXECUTE_OUTPUT: execute_output,
    EXECUTE_STDOUT_CHUNK: execute_stdout_chunk,
    EXECUTE_STOP: execute_stop,
    EXECUTE_RESULT: execute_result,
    PANEL_EXEC_SHELL_SINGLE_OUTPUT: exec_shell_single_output,
    PANEL_EXEC_SHELL_SINGLE_COMPLETED: exec_shell_single_completed,
    PANEL_ARTIFACT_UPLOAD_RESULT: artifact_upload_result,
    PANEL_SYSTEM_MAINTENANCE_PROGRESS: system_maintenance_progress,
    PANEL_SYSTEM_MAINTENANCE_RESULT: system_maintenance_result,
    DRIFT_PROBE_RESULT: drift_probe_result,
    TASK_PROCESS_START: task_process_start,
    TASK_PROCESS_OUTPUT: task_process_output,
    TASK_PROCESS_STOP: task_process_stop,
}
