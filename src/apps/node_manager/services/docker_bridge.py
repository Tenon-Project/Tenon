"""
DockerBridge — Docker 管理器桥接

从 node_client 中提取的 Docker 相关逻辑：
- docker:result → 操作结果路由
"""
from __future__ import annotations

import time
from typing import TYPE_CHECKING, Dict

from django.core.cache import cache

from src.apps.core.contracts.node_commands import NodeChannelMessage
from src.apps.core.realtime.node_command_bus import default_node_command_bus
from src.util.logger import Log

if TYPE_CHECKING:
    from src.apps.node_manager.node_client.consumer import node_client

REQUEST_TTL_SECONDS = 120


class DockerBridge:
    """Docker 管理器桥接服务"""

    def __init__(self, consumer: node_client, node_uuid: str):
        self._consumer = consumer
        self._node_uuid = node_uuid
        self._request_senders: Dict[str, dict] = {}

    async def handle_result(self, data: dict):
        """处理 docker:result — 按 request_id 路由结果"""
        from src.apps.node_manager.services.maintenance_preview import MaintenancePreviewService
        from asgiref.sync import sync_to_async

        await sync_to_async(MaintenancePreviewService.handle_docker_result, thread_sensitive=True)(self._node_uuid, data)
        request_id = data.get("request_id")
        resource = data.get("resource") or "unknown"
        operation = data.get("operation") or "unknown"
        if not request_id:
            Log.warning("节点Docker管理器返回缺少 request_id")
            return
        request_info = self._request_senders.pop(request_id, {})
        # 收到已跟踪请求的响应后归还该节点占用的背压槽位
        if request_info:
            from src.apps.performance.enforcer import BackpressureEnforcer
            BackpressureEnforcer.decrement_pending(self._node_uuid)
        response_cache_key = request_info.get("response_cache_key")
        request_user_id = request_info.get("request_user_id")
        if response_cache_key:
            cache.set(response_cache_key, {
                "request_id": request_id,
                "node_uuid": self._node_uuid,
                "request_user_id": request_user_id,
                "result": data,
            }, timeout=60)
        if request_info.get("suppress_control_response"):
            if not data.get("ok"):
                Log.warning(
                    "节点内部 Docker 请求失败: "
                    f"node_uuid={self._node_uuid}, request_id={request_id}"
                )
            return
        sender = request_info.get("sender")
        event = {
            "type": "docker_manager_response",
            "action": f"docker:{resource}:{operation}:result",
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

    def register_request(self, request_id: str, sender_channel: str,
                         response_cache_key: str = None,
                         request_user_id: int | None = None,
                         timestamp: float = None,
                         suppress_control_response: bool = False):
        """注册请求-发送方映射"""
        self._request_senders[request_id] = {
            'sender': sender_channel,
            'response_cache_key': response_cache_key,
            'request_user_id': request_user_id,
            'suppress_control_response': suppress_control_response,
            'timestamp': timestamp or time.time(),
        }

    async def abort_all(self, reason: str):
        """节点断开时通知并清理仍在等待的 Docker 请求。"""
        pending = list(self._request_senders.items())
        self._request_senders.clear()
        for request_id, request_info in pending:
            result = {
                "request_id": request_id,
                "ok": False,
                "message": reason,
                "code": "NODE_DISCONNECTED",
            }
            response_cache_key = request_info.get("response_cache_key")
            if response_cache_key:
                cache.set(response_cache_key, {
                    "request_id": request_id,
                    "node_uuid": self._node_uuid,
                    "request_user_id": request_info.get("request_user_id"),
                    "result": result,
                }, timeout=60)
            sender = request_info.get("sender")
            if sender:
                await default_node_command_bus.send_channel_event(
                    sender,
                    NodeChannelMessage(
                        node_uuid=self._node_uuid,
                        event_type="docker_manager_response",
                        action="docker:error",
                        payload=result,
                    ),
                )

    def cleanup_expired(self):
        """清理过期的请求映射"""
        now = time.time()
        expired = [rid for rid, info in self._request_senders.items()
                   if now - float(info.get('timestamp', 0)) > REQUEST_TTL_SECONDS]
        for rid in expired:
            self._request_senders.pop(rid, None)
