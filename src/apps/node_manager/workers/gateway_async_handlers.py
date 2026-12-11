"""AsyncNodeEvent 子类型处理器（冻结装饰器注册表，零长链 if/elif）。"""
from __future__ import annotations

import base64
import json
from collections.abc import Callable, Mapping
from types import MappingProxyType
from typing import Any

from asgiref.sync import async_to_sync
from django.core.cache import cache
from django.db import transaction

from src.util.logger import Log

AsyncPayloadFn = Callable[[str, dict[str, Any]], None]
_REGISTRY: dict[str, AsyncPayloadFn] = {}


def async_payload_handler(field_name: str):
    """注册一个 ``AsyncNodeEvent`` oneof 子类型处理函数。"""
    key = str(field_name or "").strip()
    if not key:
        raise ValueError("async_payload_handler field_name 不能为空")

    def _decorator(fn: AsyncPayloadFn) -> AsyncPayloadFn:
        if key in _REGISTRY:
            raise ValueError(f"重复注册 AsyncNodeEvent 处理器: {key}")
        _REGISTRY[key] = fn
        return fn

    return _decorator


def _str_dict(raw: Any) -> dict[str, Any]:
    return dict(raw) if isinstance(raw, Mapping) else {}


def _decode_bytes(raw: Any) -> bytes:
    if isinstance(raw, (bytes, bytearray)):
        return bytes(raw)
    if isinstance(raw, str) and raw:
        try:
            return base64.b64decode(raw)
        except Exception:
            return raw.encode("utf-8", errors="replace")
    return b""


def _dispatch_maintenance_event(node_uuid: str, payload: dict[str, Any], *, is_result: bool) -> None:
    from src.apps.node_manager.services.maintenance_schemas import parse_system_maintenance_event
    from src.apps.node_manager.services.system_maintenance import NodeMaintenanceService

    parsed, errors = parse_system_maintenance_event(payload, result=is_result)
    if parsed is None:
        Log.warning(f"[GatewayAsync] 忽略非法 system_maintenance result={is_result} ({node_uuid}): {errors}")
        return
    (NodeMaintenanceService.handle_result if is_result else NodeMaintenanceService.handle_progress)(node_uuid, parsed)


@async_payload_handler("system_maintenance_progress")
def _on_system_maintenance_progress(node_uuid: str, payload: dict[str, Any]) -> None:
    _dispatch_maintenance_event(node_uuid, payload, is_result=False)


@async_payload_handler("system_maintenance_result")
def _on_system_maintenance_result(node_uuid: str, payload: dict[str, Any]) -> None:
    _dispatch_maintenance_event(node_uuid, payload, is_result=True)


@async_payload_handler("upgrade_status")
def _on_upgrade_status(node_uuid: str, payload: dict[str, Any]) -> None:
    from src.apps.node_manager.services.agent_upgrade import AgentUpgradeService

    phase = str(payload.get("phase") or payload.get("status") or "").strip().lower()
    if not phase:
        return
    AgentUpgradeService.handle_node_event(node_uuid, payload, phase)


def _handle_deploy_bundle_callback(node_uuid: str, payload: dict[str, Any], *, complete: bool) -> None:
    from src.apps.group.file_send.node_protocol import (
        NodeCallbackPayloadError,
        parse_deploy_bundle_complete,
        parse_deploy_bundle_progress,
    )
    from src.apps.group.file_send.services.file_send_service_v2 import FileSendServiceV2
    from src.apps.node_manager.models import Node

    try:
        parsed = parse_deploy_bundle_complete(dict(payload)) if complete else parse_deploy_bundle_progress(dict(payload))
    except NodeCallbackPayloadError as exc:
        Log.warning(f"[GatewayAsync] 忽略非法 deploy_bundle 回执 node={node_uuid} complete={complete}: {exc}")
        return
    data = {"status": parsed.status, "downloaded_files": parsed.downloaded, "error_message": parsed.error} if complete else {
        "status": "downloading",
        "downloaded_files": parsed.downloaded,
    }
    FileSendServiceV2.update_progress(
        task_uuid=parsed.task_uuid,
        node_uuid=node_uuid,
        data=data,
        verified_node=Node.objects.filter(uuid=node_uuid).first(),
    )


@async_payload_handler("deploy_bundle_progress")
def _on_deploy_bundle_progress(node_uuid: str, payload: dict[str, Any]) -> None:
    _handle_deploy_bundle_callback(node_uuid, payload, complete=False)


@async_payload_handler("deploy_bundle_complete")
def _on_deploy_bundle_complete(node_uuid: str, payload: dict[str, Any]) -> None:
    _handle_deploy_bundle_callback(node_uuid, payload, complete=True)


@async_payload_handler("file_download_result")
def _on_file_download_result(node_uuid: str, payload: dict[str, Any]) -> None:
    from src.apps.group.file_send.models import File_DistributionTask
    from src.apps.node_manager.models import Node, Node_Event
    from src.apps.plugin.core.event_bus import EventBus

    task_id = str(payload.get("task") or payload.get("task_uuid") or "").strip()
    file_hash = str(payload.get("file") or payload.get("file_hash") or "").strip()
    if not task_id or not file_hash:
        return
    node = Node.objects.filter(uuid=node_uuid).first()
    if node is None:
        return
    with transaction.atomic():
        task = File_DistributionTask.objects.select_for_update().filter(uuid=task_id).first()
        if task is None:
            return
        file_obj = task.files.filter(file_hash=file_hash).first()
        progress = task.progress.select_for_update().filter(node=node).first()
        if file_obj is None or progress is None:
            return
        ok = bool(payload.get("ok", payload.get("success", False)))
        if ok:
            progress.success_files.add(file_obj)
            total = task.files.count()
            succ = progress.success_files.count()
            fail = progress.failure_files.count()
            if total > 0 and succ + fail >= total:
                progress.status = "Failure" if fail else "Success"
                progress.save(update_fields=["status"])
        else:
            progress.failure_files.add(file_obj)
            progress.status = "Failure"
            progress.save(update_fields=["status"])
            err_type = str(payload.get("error_type") or "DOWNLOAD_ERROR")
            err_content = str(payload.get("error_content") or payload.get("error") or "")
            Node_Event.objects.create(
                node=node,
                type=f"文件下载失败（{err_type}）"[:128],
                description=err_content[:512],
                level="Error",
            )
    evt_name = "file.download_success" if ok else "file.download_failure"
    evt_payload = {"task_uuid": task_id, "node_uuid": node_uuid, "file": file_hash}
    if not ok:
        evt_payload["error_type"] = str(payload.get("error_type") or "")
        evt_payload["error_content"] = str(payload.get("error_content") or payload.get("error") or "")
    EventBus().publish_sync(evt_name, evt_payload)


@async_payload_handler("task_process")
def _on_task_process(node_uuid: str, payload: dict[str, Any]) -> None:
    from src.apps.group.group_task.utils.GroupTaskResultUtil import GroupTaskResultUtil
    from src.apps.node_manager.services.maintenance_schemas import parse_task_process_payload
    from src.apps.screen.utils import screenUtil

    kind = str(payload.get("event_kind") or payload.get("kind") or "").strip().lower()
    action = f"task:process_{kind}"
    candidate: dict[str, Any] = {
        "uuid": payload.get("uuid") or payload.get("task_uuid"),
        "mark": payload.get("mark") or payload.get("process_id") or "",
        "timestamp": payload.get("timestamp"),
    }
    if kind == "output":
        candidate["line"] = payload.get("line") if payload.get("line") is not None else ""
    elif kind == "stop":
        candidate["code"] = payload.get("code")
        candidate["error"] = payload.get("error") if payload.get("error") is not None else ""
        if "interrupted" in payload:
            candidate["interrupted"] = payload.get("interrupted")

    parsed, errors = parse_task_process_payload(candidate, action)
    if parsed is None:
        Log.warning(f"[GatewayAsync] 忽略非法 task_process ({node_uuid}, {action}): {errors}")
        return
    normalized = parsed.to_data()
    util = GroupTaskResultUtil(node_uuid)
    if kind == "start":
        screenUtil.task_runtime(node_uuid, parsed.timestamp)
        async_to_sync(util.handle_task_start)(normalized)
    elif kind == "output":
        async_to_sync(util.handle_task_output)(normalized)
    elif kind == "stop":
        screenUtil.task_stop(node_uuid)
        async_to_sync(util.handle_task_stop)(normalized)


@async_payload_handler("shell_single_output")
def _on_shell_single_output(node_uuid: str, payload: dict[str, Any]) -> None:
    from src.apps.plugin.core.port_adapters import publish_command_output_chunk

    request_id = str(payload.get("request_id") or "").strip()
    if not request_id:
        return
    publish_command_output_chunk(
        request_id,
        stream=str(payload.get("stream") or "stdout"),
        seq=int(payload.get("seq") or 0),
        payload=_decode_bytes(payload.get("payload")),
    )


@async_payload_handler("shell_single_completed")
def _on_shell_single_completed(node_uuid: str, payload: dict[str, Any]) -> None:
    from src.apps.plugin.core.port_adapters import (
        publish_command_completion_sentinel,
        update_command_handle_completion,
    )

    request_id = str(payload.get("request_id") or "").strip()
    if not request_id:
        return
    exit_code = int(payload["exit_code"]) if payload.get("has_exit_code") else None
    finished_at = int(payload["finished_at"]) if payload.get("finished_at") else None
    truncated = bool(payload.get("truncated", False))
    error = str(payload.get("error") or "")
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


@async_payload_handler("command_async_output")
def _on_command_async_output(node_uuid: str, payload: dict[str, Any]) -> None:
    from src.apps.core.realtime.pending_result import pending_result_store
    from src.apps.group.commandExecution.utils.group_command_manager import GroupCommandManager

    task_uuid = str(payload.get("uuid") or payload.get("task_uuid") or "").strip()
    request_id = str(payload.get("request_id") or "").strip()
    kind = str(payload.get("event_kind") or payload.get("kind") or "").strip().lower()
    if not task_uuid:
        return
    mgr = GroupCommandManager(node_uuid)
    data = {"uuid": task_uuid, **payload}
    if kind == "start":
        async_to_sync(mgr.start)(data)
    elif kind in ("output", "stdout_chunk"):
        async_to_sync(mgr.stdout_chunk)(data)
    elif kind in ("stop", "completed"):
        async_to_sync(mgr.stop)(data)
        if request_id:
            pending_result_store.resolve(request_id, {
                "status_code": payload.get("code", 0),
                "code": payload.get("code", 0),
                "duration_ms": payload.get("duration_ms", 0),
            })


@async_payload_handler("artifact_upload_result")
def _on_artifact_upload_result(node_uuid: str, payload: dict[str, Any]) -> None:
    from src.apps.node_manager.services.diagnostics import NodeDiagnosticService
    from src.apps.plugin.core.port_adapters import (
        ARTIFACT_UPLOAD_ALLOWED_RESULT_FIELDS,
        _read_artifact_upload_status,
        begin_artifact_upload_verification,
        fail_artifact_upload_verification,
        update_artifact_upload_status,
    )
    from src.apps.workers.task_queue import TaskQueue

    if not isinstance(payload, Mapping):
        return
    if NodeDiagnosticService.handle_upload_result(node_uuid, payload):
        return
    extra_keys = set(payload.keys()) - ARTIFACT_UPLOAD_ALLOWED_RESULT_FIELDS
    if extra_keys:
        Log.warning(f"[GatewayAsync] 拒绝未知字段 artifact_upload_result node={node_uuid} keys={sorted(extra_keys)}")
        return
    request_id = str(payload.get("request_id") or "").strip()
    if not request_id:
        return
    state = _read_artifact_upload_status(request_id)
    if state is None or (node_uuid and str(state.get("node_uuid") or "") != node_uuid):
        return
    status = str(payload.get("status") or "").strip().lower()
    if status == "failed":
        fail_artifact_upload_verification(request_id, str(payload.get("error") or "artifact upload failed")[:1024])
    elif status == "uploading":
        if state.get("status") in {"pending", "uploading"}:
            update_artifact_upload_status(request_id, status="uploading")
    elif status == "completed":
        claimed = begin_artifact_upload_verification(
            request_id,
            node_uuid=node_uuid,
            reported_checksum_hex=payload.get("checksum_hex"),
        )
        if claimed is not None:
            TaskQueue.enqueue(
                queue="node-results",
                task_type="node.artifact_upload.verify",
                payload={"request_id": request_id},
                idempotency_key=f"artifact-upload-verify:{request_id}",
            )


@async_payload_handler("plugin_runtime_log")
def _on_plugin_runtime_log(node_uuid: str, payload: dict[str, Any]) -> None:
    Log.info(f"[NodePluginLog] node={node_uuid} plugin={payload.get('plugin_id')} msg={str(payload.get('message') or '')[:512]}")


@async_payload_handler("node_message")
def _on_node_message(node_uuid: str, payload: dict[str, Any]) -> None:
    from django.utils import timezone
    from src.apps.node_manager.models import Node, Node_Event

    node = Node.objects.filter(uuid=node_uuid).first()
    if node is None:
        return
    now = timezone.now()
    Node_Event.objects.create(
        node=node,
        type=str(payload.get("type") or "node_message")[:128],
        description=str(payload.get("desc") or payload.get("description") or "")[:1024],
        level=str(payload.get("level") or "Info")[:32],
        end_time=now,
    )


@async_payload_handler("action_failed")
def _on_action_failed(node_uuid: str, payload: dict[str, Any]) -> None:
    from src.apps.core.realtime.pending_result import pending_result_store

    request_id = str(payload.get("request_id") or "").strip()
    Log.warning(
        f"[NodeActionFailed] node={node_uuid} action={payload.get('action')} "
        f"code={payload.get('error_code')} error={payload.get('error')}"
    )
    if request_id:
        pending_result_store.resolve(request_id, {
            "ok": False,
            "error": str(payload.get("error") or "NODE_ACTION_FAILED"),
            "error_code": str(payload.get("error_code") or "ACTION_FAILED"),
        })


@async_payload_handler("system_operation_result")
def _on_system_operation_result(node_uuid: str, payload: dict[str, Any]) -> None:
    from src.apps.node_manager.services.system_operations import NodeSystemOperationService

    NodeSystemOperationService.handle_node_result(node_uuid, payload)


@async_payload_handler("remote_desktop_status")
def _on_remote_desktop_status(node_uuid: str, payload: dict[str, Any]) -> None:
    sid = str(payload.get("session_id") or "").strip()
    if sid:
        cache.set(f"remote_desktop:node_status:{sid}", payload, timeout=3600)


@async_payload_handler("plugin_lifecycle")
def _on_plugin_lifecycle(node_uuid: str, payload: dict[str, Any]) -> None:
    from src.apps.plugin.core.manager import plugin_manager

    op = str(payload.get("operation") or payload.get("event") or "").strip().lower()
    plugin_id = str(payload.get("plugin_id") or "").strip()
    if not plugin_id:
        return
    if op == "uninstall":
        plugin_manager.handle_uninstall_result(
            plugin_id,
            node_uuid,
            bool(payload.get("ok")),
            error=str(payload.get("error") or ""),
            request_id=str(payload.get("request_id") or "") or None,
        )
        return
    plugin_manager.handle_node_plugin_sync_result(
        plugin_id=plugin_id,
        node_uuid=node_uuid,
        version=str(payload.get("version") or ""),
        ok=bool(payload.get("ok")),
        changed=bool(payload.get("changed", False)),
        error=str(payload.get("error") or ""),
        request_id=str(payload.get("request_id") or ""),
    )


@async_payload_handler("drift_probe_result")
def _on_drift_probe_result(node_uuid: str, payload: dict[str, Any]) -> None:
    from src.apps.group.drift.services.baseline_service import BaselineService
    from src.apps.group.drift.services.drift_service import DriftService
    from src.apps.node_manager.models import Node

    node = Node.objects.filter(uuid=node_uuid).first()
    req_type = str(payload.get("request_type") or "").strip().lower()
    run_uuid = str(payload.get("run_uuid") or payload.get("request_id") or "").strip()
    results = payload.get("results") or []
    if req_type == "baseline" and run_uuid and results:
        first = results[0] if isinstance(results[0], Mapping) else {}
        BaselineService.process_baseline_result(
            request_id=run_uuid,
            node_uuid=node_uuid,
            value=str(first.get("actual_value", first.get("value", ""))),
            verified_node=node,
        )
        return
    if run_uuid and isinstance(results, list):
        DriftService.process_result(
            run_uuid=run_uuid,
            node_uuid=node_uuid,
            results=results,
            verified_node=node,
        )


@async_payload_handler("plugin_node_action")
def _on_plugin_node_action(node_uuid: str, payload: dict[str, Any]) -> None:
    action = str(payload.get("action") or "").strip()
    raw_json = payload.get("payload_json")
    if not action.startswith("plugin:") or len(action) > 200 or not isinstance(raw_json, str):
        Log.warning(f"[GatewayAsync] 忽略非法 plugin node action node={node_uuid}")
        return
    if len(raw_json.encode("utf-8")) > 1024 * 1024:
        Log.warning(f"[GatewayAsync] 忽略超长 plugin node action node={node_uuid}")
        return
    try:
        data = json.loads(raw_json)
    except (TypeError, ValueError):
        Log.warning(f"[GatewayAsync] 忽略无效 JSON plugin node action node={node_uuid}")
        return
    if not isinstance(data, dict):
        Log.warning(f"[GatewayAsync] 忽略非对象 plugin node action node={node_uuid}")
        return
    event_node_uuid = str(data.get("node_uuid") or "").strip()
    if event_node_uuid and event_node_uuid.casefold() != node_uuid.casefold():
        Log.warning(f"[GatewayAsync] 拒绝节点身份不匹配的 plugin node action node={node_uuid}")
        return

    from src.apps.plugin.core.manager import plugin_manager

    result = async_to_sync(plugin_manager.handle_plugin_action)(action, data)
    if result is None or (isinstance(result, Mapping) and result.get("error")):
        Log.warning(
            f"[GatewayAsync] plugin node action 处理失败 node={node_uuid} action={action}"
        )


ASYNC_PAYLOAD_HANDLERS: MappingProxyType[str, AsyncPayloadFn] = MappingProxyType(dict(_REGISTRY))


def dispatch_async_node_event(node_uuid: str, raw_payload: dict[str, Any]) -> bool:
    """O(1) 分派 ``AsyncNodeEvent`` oneof 子类型到对应业务服务。"""
    if not isinstance(raw_payload, Mapping):
        return False
    explicit_kind = str(raw_payload.get("payload_kind") or "").strip()
    if explicit_kind and explicit_kind in ASYNC_PAYLOAD_HANDLERS:
        sub = _str_dict(raw_payload.get(explicit_kind) if explicit_kind in raw_payload else raw_payload)
        ASYNC_PAYLOAD_HANDLERS[explicit_kind](node_uuid, sub)
        return True

    for key, handler in ASYNC_PAYLOAD_HANDLERS.items():
        if key in raw_payload and isinstance(raw_payload[key], Mapping):
            handler(node_uuid, _str_dict(raw_payload[key]))
            return True

    Log.debug(f"[GatewayAsyncEvent] 未匹配任何已注册子类型 node={node_uuid} keys={sorted(raw_payload.keys())}")
    return False
