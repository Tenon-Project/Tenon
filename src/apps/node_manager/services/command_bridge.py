"""
CommandBridge — 集群命令执行桥接

从 node_client 中提取的集群命令执行相关逻辑：
- execute:start → 命令开始
- execute:output → 命令输出
- execute:stop → 命令结束
"""
from __future__ import annotations

from typing import TYPE_CHECKING

from src.apps.group.commandExecution.utils.group_command_manager import GroupCommandManager
from src.util.logger import Log

if TYPE_CHECKING:
    from src.apps.node_manager.node_client.consumer import node_client


class CommandBridge:
    """集群命令执行桥接服务"""

    def __init__(self, consumer: node_client, node_uuid: str):
        self._consumer = consumer
        self._node_uuid = node_uuid
        self._manager: GroupCommandManager | None = None

    def initialize(self):
        """初始化 GroupCommandManager"""
        self._manager = GroupCommandManager(self._node_uuid)

    async def handle_start(self, data: dict):
        """处理 execute:start"""
        exec_uuid = data.get("uuid")
        Log.info(f'{exec_uuid}:集群命令开始信号 node={self._node_uuid}')
        if self._manager:
            await self._manager.start(data)

    async def handle_output(self, data: dict):
        """处理 execute:output"""
        exec_uuid = data.get("uuid")
        Log.debug(f'{exec_uuid}:集群命令输出 node={self._node_uuid}')
        if self._manager:
            await self._manager.runtime(data)

    async def stdout_chunk(self, data: dict):
        """处理 ``execute:stdout_chunk`` 实时输出分片。"""
        exec_uuid = data.get("uuid")
        Log.debug(f'{exec_uuid}:集群命令实时输出分片')
        if self._manager:
            await self._manager.stdout_chunk(data)

    async def handle_stop(self, data: dict):
        """处理 execute:stop"""
        exec_uuid = data.get("uuid")
        Log.info(f'{exec_uuid}:集群命令结束 node={self._node_uuid}')
        if self._manager:
            await self._manager.stop(data)
        # 命令执行结束后归还该节点占用的背压槽位
        from src.apps.performance.enforcer import BackpressureEnforcer
        BackpressureEnforcer.decrement_pending(self._node_uuid)

    async def abort_all(self, reason: str):
        """中止所有命令"""
        if self._manager:
            await self._manager.abort_all(reason)
