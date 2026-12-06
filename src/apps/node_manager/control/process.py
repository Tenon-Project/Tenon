from __future__ import annotations

import time

from django.core.cache import cache

from src.apps.node_manager.protocol import PROCESS_LIST_KILL, PROCESS_LIST_SHOW


async def show_process_list(consumer, event):
    await consumer.send_action(PROCESS_LIST_SHOW, event["process_list"])


async def get_process_list(consumer, data=None):
    """
    请求节点开始上报进程列表。

    分发器对带 payload 的消息统一传 ``(consumer, data)``；前端 ``process_list:load``
    总是带空对象，因此这里必须接受第二个参数，否则请求会以
    ``TypeError: takes 1 positional argument but 2 were given`` 失败，
    进程面板永远拿不到数据。

    通道事件名必须与节点 consumer（node_client）已绑定的方法名一致：
    ``send_to_node`` 的 ``event_type`` 会被 Channels 直接用作 consumer 方法名，
    缺少绑定即抛 ``ValueError`` 并杀死该节点连接。节点侧真正的通道事件是
    ``start_get_process_list``（见 node_client/consumer.py 的绑定），
    节点收到后才会向节点进程派发协议动作 ``process_list:start``。
    """
    if not await consumer.has_permission("node.process.read"):
        return await consumer.send_action("error:permission_denied", {
            "ok": False,
            "action": "process_list:load",
            "message": {"key": "api.common.permissionDenied"},
            "code": "PERMISSION_DENIED",
        })
    node_uuid = consumer._node_control__node_uuid
    cache.set(f"node_{node_uuid}_get_process_list_activity", time.time(), timeout=10)
    await consumer.send_to_node("start_get_process_list", sender_channel=consumer.channel_name)
    cached_process_list = cache.get(f"node_{node_uuid}_process_list")
    if cached_process_list:
        await consumer.send_action(PROCESS_LIST_SHOW, cached_process_list)


async def update_process_list_heartbeat(consumer, data=None):
    # 分发器对带 payload 的消息统一传 (consumer, data)；前端心跳附带空对象，
    # 不接受第二参数会让整个 node_control WebSocket 崩溃断连。
    if not await consumer.has_permission("node.process.read"):
        return
    cache.set(f"node_{consumer._node_control__node_uuid}_get_process_list_activity", time.time(), timeout=10)


async def kill_process(consumer, data):
    if not await consumer.has_permission("node.process.kill"):
        return await consumer.send_action("error:permission_denied", {
            "request_id": data.get("request_id"),
            "ok": False,
            "action": "process_list:kill",
            "message": {"key": "api.common.permissionDenied"},
            "code": "PERMISSION_DENIED",
        })
    await consumer.send_group_to_client("kill_process", {
        "pid": data.get("pid"),
        "tree_mode": data.get("tree_mode") or data.get("tree"),
    })


PROCESS_ACTIONS = {
    "process_list:load": get_process_list,
    "process_list:heartbeat": update_process_list_heartbeat,
    PROCESS_LIST_KILL: kill_process,
}
