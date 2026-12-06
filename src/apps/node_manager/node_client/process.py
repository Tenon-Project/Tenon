from __future__ import annotations

import asyncio

from src.apps.node_manager.protocol import PROCESS_LIST_KILL, PROCESS_LIST_START
from src.util.logger import Log


@Log.catch
async def start_get_process_list(consumer, event):
    Log.debug("用户请求获取进程列表")
    if consumer._node_client__get_process_list is False:
        await consumer.send_action(PROCESS_LIST_START)
        consumer._node_client__check_get_process_list_activity_task = asyncio.create_task(
            consumer._node_client__check_get_process_list_activity()
        )
        consumer._node_client__get_process_list = True


@Log.catch
async def kill_process(consumer, event):
    pid = event["pid"]
    Log.debug(f"下发杀进程动作 pid={pid}")
    if pid:
        await consumer.send_action(PROCESS_LIST_KILL, {
            "pid": pid,
            "tree_mode": event["tree_mode"],
        })
