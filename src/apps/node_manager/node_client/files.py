from __future__ import annotations

import time

from asgiref.sync import sync_to_async

from src.apps.group.file_send.node_protocol import (
    NodeCallbackPayloadError,
    parse_deploy_bundle_complete,
    parse_deploy_bundle_progress,
)
from src.apps.node_manager.node_client import runtime
from src.apps.node_manager.protocol import (
    FILE_DEPLOY_BUNDLE_COMPLETE,
    FILE_DEPLOY_BUNDLE_PROGRESS,
    FILE_DOWNLOAD_FAILURE,
    FILE_DOWNLOAD_SUCCESS,
)
from src.util.cache_keys import CACHE_PREFIX_DOCKER_RESPONSE
from src.util.logger import Log


MAX_PENDING_REQUESTS = 512


@Log.catch
async def file_manager_action(consumer, event):
    runtime.cleanup_request_senders(consumer._node_client__file_manager_request_senders)
    data = event.get("data") or {}
    request_id = data.get("request_id")
    sender = event.get("sender")
    if request_id and len(consumer._node_client__file_manager_request_senders) >= MAX_PENDING_REQUESTS:
        return await runtime.send_pending_overflow(consumer, sender, "file_manager_response", "node_file:error", request_id)
    if request_id:
        timestamp = time.time()
        consumer._node_client__file_manager_request_senders[request_id] = {
            "sender": sender,
            "response_cache_key": event.get("response_cache_key"),
            "request_user_id": event.get("request_user_id"),
            "timestamp": timestamp,
        }
        if consumer._node_client__session:
            consumer._node_client__session.file_manager.register_request(
                request_id,
                sender,
                event.get("response_cache_key"),
                event.get("request_user_id"),
                timestamp,
            )
    await consumer.send_action(event.get("action"), data)


@Log.catch
async def docker_action(consumer, event):
    runtime.cleanup_request_senders(consumer._node_client__docker_manager_request_senders)
    data = event.get("data") or {}
    request_id = data.get("request_id")
    if request_id and len(consumer._node_client__docker_manager_request_senders) >= MAX_PENDING_REQUESTS:
        return await runtime.send_pending_overflow(
            consumer,
            event.get("sender"),
            CACHE_PREFIX_DOCKER_RESPONSE,
            "docker:error",
            request_id,
            event.get("response_cache_key"),
        )
    if request_id:
        timestamp = time.time()
        consumer._node_client__docker_manager_request_senders[request_id] = {
            "sender": event.get("sender"),
            "response_cache_key": event.get("response_cache_key"),
            "request_user_id": event.get("request_user_id"),
            "suppress_control_response": bool(event.get("suppress_control_response")),
            "timestamp": timestamp,
        }
        if consumer._node_client__session:
            consumer._node_client__session.docker.register_request(
                request_id,
                event.get("sender"),
                event.get("response_cache_key"),
                event.get("request_user_id"),
                timestamp,
                suppress_control_response=bool(event.get("suppress_control_response")),
            )
    await consumer.send_action(event.get("action"), data)


@Log.catch
async def file_manager_result(consumer, data: dict):
    if consumer._node_client__session:
        await consumer._node_client__session.file_manager.handle_result(data)


@Log.catch
async def docker_manager_result(consumer, data: dict):
    if consumer._node_client__session:
        await consumer._node_client__session.docker.handle_result(data)


async def update_file_progress_status(consumer, task, progress, force_status: str | None = None):
    if force_status:
        progress.status = force_status
        await progress.asave(update_fields=["status"])
        return
    from asgiref.sync import sync_to_async

    total = await sync_to_async(task.files.count)()
    success_count = await sync_to_async(progress.success_files.count)()
    failure_count = await sync_to_async(progress.failure_files.count)()
    if total > 0 and success_count + failure_count >= total:
        progress.status = "Failure" if failure_count else "Success"
        await progress.asave(update_fields=["status"])


async def abort_file_distribution(consumer, reason: str):
    try:
        from asgiref.sync import sync_to_async
        from src.apps.group.file_send.models import File_DistributionTask
        from src.apps.group.file_send.services.file_send_service_v2 import FileSendServiceV2

        def mark_offline():
            progresses = File_DistributionTask.Progress.objects.filter(
                node=consumer._node_client__node,
                status="Activity",
            )
            v1_changed = progresses.update(status="Offline")
            v2_changed = FileSendServiceV2.mark_node_offline(
                node_uuid=str(consumer._node_client__node_uuid),
                reason=reason,
            )
            return v1_changed, v2_changed

        v1_changed, v2_changed = await sync_to_async(
            mark_offline,
            thread_sensitive=True,
        )()
        if v1_changed or v2_changed:
            Log.warning(
                f"节点 {consumer._node_client__node_uuid} 断开，"
                f"已收敛文件分发进度: V1={v1_changed}, V2={v2_changed}"
            )
    except Exception as exc:
        Log.error(f"节点断开补偿文件分发状态失败: {exc}")


async def file_download_success(consumer, data: dict):
    if consumer._node_client__session:
        await consumer._node_client__session.file_manager.handle_download_success(data)


async def file_download_failure(consumer, data: dict):
    if consumer._node_client__session:
        await consumer._node_client__session.file_manager.handle_download_failure(data)


@Log.catch
async def deploy_bundle_progress(consumer, data: dict):
    try:
        payload = parse_deploy_bundle_progress(data)
    except NodeCallbackPayloadError:
        Log.warning(
            f"节点 {consumer._node_client__node_uuid} 返回非法 V2 文件分发进度载荷"
        )
        await consumer.close(3002)
        return
    from src.apps.group.file_send.services.file_send_service_v2 import FileSendServiceV2

    await sync_to_async(FileSendServiceV2.update_progress, thread_sensitive=True)(
        task_uuid=payload.task_uuid,
        node_uuid=str(consumer._node_client__node_uuid),
        data={
            "status": "downloading",
            "downloaded_files": payload.downloaded,
        },
        verified_node=consumer._node_client__node,
    )


@Log.catch
async def deploy_bundle_complete(consumer, data: dict):
    try:
        payload = parse_deploy_bundle_complete(data)
    except NodeCallbackPayloadError:
        Log.warning(
            f"节点 {consumer._node_client__node_uuid} 返回非法 V2 文件分发完成载荷"
        )
        await consumer.close(3002)
        return
    from src.apps.group.file_send.services.file_send_service_v2 import FileSendServiceV2

    await sync_to_async(FileSendServiceV2.update_progress, thread_sensitive=True)(
        task_uuid=payload.task_uuid,
        node_uuid=str(consumer._node_client__node_uuid),
        data={
            "status": payload.status,
            "downloaded_files": payload.downloaded,
            "error_message": payload.error,
        },
        verified_node=consumer._node_client__node,
    )


FILE_DOWNLOAD_ACTIONS = {
    FILE_DOWNLOAD_SUCCESS: file_download_success,
    FILE_DOWNLOAD_FAILURE: file_download_failure,
    FILE_DEPLOY_BUNDLE_PROGRESS: deploy_bundle_progress,
    FILE_DEPLOY_BUNDLE_COMPLETE: deploy_bundle_complete,
}
