"""
TaskBridge — 定时任务执行桥接

从 node_client 中提取的定时任务执行相关逻辑：
- task:process_start → 任务开始
- task:process_output → 任务输出
- task:process_stop → 任务结束
"""
from __future__ import annotations

from typing import TYPE_CHECKING

from src.apps.group.group_task.utils.GroupTaskResultUtil import GroupTaskResultUtil
from src.util.logger import Log

if TYPE_CHECKING:
    from src.apps.node_manager.node_client.consumer import node_client


class TaskBridge:
    """定时任务执行桥接服务"""

    def __init__(self, consumer: node_client, node_uuid: str):
        self._consumer = consumer
        self._node_uuid = node_uuid
        self._result_util: GroupTaskResultUtil | None = None

    def initialize(self):
        """初始化 GroupTaskResultUtil"""
        self._result_util = GroupTaskResultUtil(self._node_uuid)

    async def handle_process_start(self, data: dict):
        """处理 task:process_start"""
        task_uuid = data.get("uuid")
        Log.info(f'{task_uuid}:任务开始执行信号 node={self._node_uuid}')
        if self._result_util:
            await self._result_util.handle_task_start(data)

    async def handle_process_output(self, data: dict):
        """处理 task:process_output"""
        Log.debug(f'{data.get("uuid")}:任务输出 node={self._node_uuid}')
        if self._result_util:
            await self._result_util.handle_task_output(data)

    async def handle_process_stop(self, data: dict):
        """处理 task:process_stop"""
        Log.info(f'{data.get("uuid")}:任务结束信号 node={self._node_uuid}')
        if self._result_util:
            await self._result_util.handle_task_stop(data)

    async def abort_all(self, reason: str):
        """中止所有任务"""
        if self._result_util:
            await self._result_util.abort_all(reason)
