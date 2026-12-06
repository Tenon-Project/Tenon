"""
NodeSession — 节点连接会话管理

聚合所有 Bridge 服务，管理节点连接的完整生命周期。
node_client（WebSocket Consumer）通过 NodeSession 委托各 Bridge 处理业务逻辑。
"""
from __future__ import annotations

from typing import TYPE_CHECKING

from django.core.cache import cache
from src.util.cache_keys import CACHE_KEY_NODE_ONLINE

from src.apps.node_manager.services.telemetry_ingest import TelemetryIngestService
from src.apps.node_manager.services.terminal_bridge import TerminalBridge
from src.apps.node_manager.services.file_manager_bridge import FileManagerBridge
from src.apps.node_manager.services.docker_bridge import DockerBridge
from src.apps.node_manager.services.command_bridge import CommandBridge
from src.apps.node_manager.services.task_bridge import TaskBridge
from src.util.logger import Log

if TYPE_CHECKING:
    from src.apps.node_manager.node_client.consumer import node_client


class NodeSession:
    """节点连接会话 — 聚合所有 Bridge"""

    def __init__(self, consumer: node_client, node_uuid: str, node_name: str):
        self.consumer = consumer
        self.node_uuid = node_uuid
        self.node_name = node_name

        # 各 Bridge 服务
        self.telemetry = TelemetryIngestService(consumer, node_uuid)
        self.terminal = TerminalBridge(consumer, node_uuid)
        self.file_manager = FileManagerBridge(consumer, node_uuid)
        self.docker = DockerBridge(consumer, node_uuid)
        self.command = CommandBridge(consumer, node_uuid)
        self.task = TaskBridge(consumer, node_uuid)

    async def initialize(self):
        """连接建立后初始化"""
        self.command.initialize()
        self.task.initialize()
        Log.info(f"NodeSession 初始化完成: {self.node_name}")

    async def cleanup(self, reason: str = "节点断开"):
        """连接断开时清理"""
        await self.terminal.close_all()
        await self.command.abort_all(reason)
        await self.task.abort_all(reason)
        await self.file_manager.abort_all(reason)
        await self.docker.abort_all(reason)
        Log.info(f"NodeSession 清理完成: {self.node_name}")

    def update_cache_timeout(self, timeout: int = 16):
        """刷新 Redis 在线状态 TTL"""
        cache.set(f"{CACHE_KEY_NODE_ONLINE}_{self.node_uuid}", True, timeout=timeout)
