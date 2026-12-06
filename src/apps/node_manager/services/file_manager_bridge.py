"""
FileManagerBridge — 文件管理器桥接

从 node_client 中提取的文件管理相关逻辑：
- file_manager:result → 操作结果路由
- file_download:success → 下载成功处理
- file_download:failure → 下载失败处理
"""
from __future__ import annotations

import time
from typing import TYPE_CHECKING, Dict

from asgiref.sync import sync_to_async
from django.core.cache import cache

from src.apps.core.contracts.node_commands import NodeChannelMessage
from src.apps.core.realtime.node_command_bus import default_node_command_bus
from src.apps.group.file_send.utils.taskUtils import (
    aexists_task_by_uuid, get_task_by_uuid, exists_node_in_task
)
from src.apps.node_manager.utils.nodeEventUtil import createEvent
from src.util.logger import Log

if TYPE_CHECKING:
    from src.apps.node_manager.node_client.consumer import node_client

REQUEST_TTL_SECONDS = 120


class FileManagerBridge:
    """文件管理器桥接服务"""

    def __init__(self, consumer: node_client, node_uuid: str):
        self._consumer = consumer
        self._node_uuid = node_uuid
        self._request_senders: Dict[str, dict] = {}

    async def handle_result(self, data: dict):
        """处理 file_manager:result — 按 request_id 路由结果"""
        request_id = data.get("request_id")
        action = data.get("action") or "unknown"
        if not request_id:
            Log.warning("节点文件管理器返回缺少 request_id")
            return
        request_info = self._request_senders.pop(request_id, None)
        # 收到已跟踪请求的响应后归还该节点占用的背压槽位
        if request_info:
            from src.apps.performance.enforcer import BackpressureEnforcer
            BackpressureEnforcer.decrement_pending(self._node_uuid)
        sender = request_info.get("sender") if isinstance(request_info, dict) else request_info
        response_cache_key = request_info.get("response_cache_key") if isinstance(request_info, dict) else None
        request_user_id = request_info.get("request_user_id") if isinstance(request_info, dict) else None
        if response_cache_key:
            cache.set(response_cache_key, {
                "request_id": request_id,
                "node_uuid": self._node_uuid,
                "request_user_id": request_user_id,
                "result": data,
            }, timeout=60)
        event = {
            "type": "file_manager_response",
            "action": f"node_file:{action}:result",
            "payload": data,
        }
        if sender:
            await default_node_command_bus.send_channel_event(
                sender,
                NodeChannelMessage(
                    node_uuid=self._node_uuid,
                    event_type=event["type"],
                    action=event["action"],
                    payload=event["payload"],
                ),
            )
        else:
            await default_node_command_bus.send_control_message(
                NodeChannelMessage(
                    node_uuid=self._node_uuid,
                    event_type=event["type"],
                    action=event["action"],
                    payload=event["payload"],
                )
            )

    async def handle_download_success(self, data: dict):
        """处理 file_download:success"""
        task_id = data.get("task")
        file_id = data.get("file")
        if not task_id or not file_id:
            return
        if not await aexists_task_by_uuid(task_id):
            Log.error(f'文件分发任务 {task_id} 不存在')
            return
        task = await sync_to_async(get_task_by_uuid)(task_id)
        if not await sync_to_async(exists_node_in_task)(task, self._consumer._node_client__node):
            Log.error(f'非法访问：文件 {file_id} 未分配到该节点')
            return
        try:
            file = await sync_to_async(task.files.all().get)(file_hash=file_id)
            progress = await task.progress.aget(node=self._consumer._node_client__node)
            await sync_to_async(progress.success_files.add)(file)
            await self._update_file_progress_status(task, progress)
            await task.asave()
        except Exception as e:
            Log.error(f"处理文件下载成功异常: {e}")
            return
        try:
            from src.apps.plugin.core.event_bus import EventBus
            await EventBus().publish('file.download_success', {
                'task_uuid': task_id,
                'node_uuid': self._node_uuid,
                'file': file_id,
            })
        except Exception as exc:
            Log.warning(f"发布文件下载成功事件失败 task={task_id} node={self._node_uuid} file={file_id}: {exc}")

    async def handle_download_failure(self, data: dict):
        """处理 file_download:failure"""
        task_id = data.get("task")
        file_id = data.get("file")
        error_type = data.get("error_type")
        error_content = data.get("error_content")
        if not task_id or not file_id:
            return
        if not await aexists_task_by_uuid(task_id):
            Log.error(f'文件分发任务 {task_id} 不存在')
            return
        task = await sync_to_async(get_task_by_uuid)(task_id)
        if not await sync_to_async(exists_node_in_task)(task, self._consumer._node_client__node):
            Log.error(f'非法访问：文件 {file_id} 未分配到该节点')
            return
        try:
            file = await sync_to_async(task.files.all().get)(file_hash=file_id)
            progress = await task.progress.aget(node=self._consumer._node_client__node)
            await sync_to_async(progress.failure_files.add)(file)
            await self._update_file_progress_status(task, progress, force_status='Failure')
            await task.asave()
            node = self._consumer._node_client__node
            await createEvent(node, f"文件下载失败（{error_type}）", error_content, 'Error', True)
        except Exception as e:
            Log.error(f"处理文件下载失败异常: {e}")
            return
        try:
            from src.apps.plugin.core.event_bus import EventBus
            await EventBus().publish('file.download_failure', {
                'task_uuid': task_id,
                'node_uuid': self._node_uuid,
                'file': file_id,
                'error_type': error_type,
                'error_content': error_content,
            })
        except Exception as exc:
            Log.warning(f"发布文件下载失败事件失败 task={task_id} node={self._node_uuid} file={file_id}: {exc}")

    async def _update_file_progress_status(self, task, progress, force_status: str | None = None):
        """按成功/失败文件数量更新节点文件分发总状态。"""
        if force_status:
            progress.status = force_status
            await progress.asave(update_fields=['status'])
            return
        total = await sync_to_async(task.files.count)()
        success_count = await sync_to_async(progress.success_files.count)()
        failure_count = await sync_to_async(progress.failure_files.count)()
        if total > 0 and success_count + failure_count >= total:
            progress.status = 'Failure' if failure_count else 'Success'
            await progress.asave(update_fields=['status'])

    async def abort_all(self, reason: str):
        """节点断开时补偿 V1/V2 文件分发进度。"""
        try:
            from src.apps.group.file_send.models import File_DistributionTask
            from src.apps.group.file_send.services.file_send_service_v2 import FileSendServiceV2
            node = self._consumer._node_client__node

            def mark_offline():
                progresses = File_DistributionTask.Progress.objects.filter(
                    node=node, status='Activity',
                )
                v1_changed = progresses.update(status='Offline')
                v2_changed = FileSendServiceV2.mark_node_offline(
                    node_uuid=self._node_uuid,
                    reason=reason,
                )
                return v1_changed, v2_changed

            v1_changed, v2_changed = await sync_to_async(
                mark_offline,
                thread_sensitive=True,
            )()
            if v1_changed or v2_changed:
                Log.warning(
                    f"节点 {self._node_uuid} 断开，"
                    f"已收敛文件分发进度: V1={v1_changed}, V2={v2_changed}"
                )
        except Exception as e:
            Log.error(f"节点断开补偿文件分发状态失败: {e}")

    def register_request(
            self,
            request_id: str,
            sender_channel: str | None,
            response_cache_key: str | None = None,
            request_user_id: int | None = None,
            timestamp: float = None,
    ):
        """注册请求-发送方映射"""
        self._request_senders[request_id] = {
            'sender': sender_channel,
            'response_cache_key': response_cache_key,
            'request_user_id': request_user_id,
            'timestamp': timestamp or time.time(),
        }

    def cleanup_expired(self):
        """清理过期的请求映射"""
        now = time.time()
        expired = [rid for rid, info in self._request_senders.items()
                   if now - float(info.get('timestamp', 0)) > REQUEST_TTL_SECONDS]
        for rid in expired:
            self._request_senders.pop(rid, None)
