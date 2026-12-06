from __future__ import annotations

from asgiref.sync import sync_to_async
from django.core.cache import cache

from src.apps.node_manager.models import Node_BaseInfo
from src.apps.node_manager.utils.tagUtil import aget_node_tags
from src.util.cache_keys import CACHE_KEY_NODE_USAGE


def _node_status_payload(consumer, online: bool) -> dict:
    return {
        "node_uuid": str(consumer._node_control__node_uuid),
        "node_name": consumer._node_control__node.name,
        "node_online": online,
    }


async def send_initial_data(consumer):
    usage_data = None
    node_system_info = None
    node = consumer._node_control__node
    if await Node_BaseInfo.objects.filter(node=node).aexists():
        consumer._node_control__node_base_info = await Node_BaseInfo.objects.aget(node=node)
        node_base_info = consumer._node_control__node_base_info
        node_system_info = {
            "hostname": node_base_info.hostname,
            "system_type": node_base_info.system,
            "system_version": node_base_info.system_release,
            "system_build_version": node_base_info.system_build_version,
            "system_boot_time": node_base_info.boot_time,
            "cpu_architecture": node_base_info.architecture,
            "memory_total": node_base_info.memory_total,
            "swap_total": node_base_info.swap_total,
            "core_count": node_base_info.core_count,
            "processor_count": node_base_info.processor_count,
        }
    if node_system_info:
        usage_data = cache.get(f"{CACHE_KEY_NODE_USAGE}_{node.uuid}")
    # 从 NodeGroupMembership 获取主组
    from src.apps.group.manager.models import NodeGroupMembership
    membership = await sync_to_async(
        lambda: NodeGroupMembership.objects.filter(node=node, primary=True).select_related("group").first()
    )()
    node_group = membership.group if membership else None
    await consumer.send_action("init", {
        "base_info": {
            "node_uuid": consumer._node_control__node_uuid,
            "node_name": node.name,
            "node_online": consumer._node_control__node_base_info.online if consumer._node_control__node_base_info else False,
            "node_description": node.description,
            "node_group_id": node_group.id if node_group else None,
            "node_group": node_group.name if node_group else None,
            "node_tags": await aget_node_tags(node),
            "node_system_info": node_system_info,
        },
        "usage": usage_data if usage_data else None,
    })


async def update_node_usage_data(consumer, event):
    await consumer.send_action("node:update_usage_data", event["usage_data"])


async def node_online(consumer, event):
    if consumer._node_control__node_base_info:
        consumer._node_control__node_base_info.online = True
    await consumer.send_action("node:online", _node_status_payload(consumer, True))
    await send_initial_data(consumer)


async def node_offline(consumer, event):
    if consumer._node_control__node_base_info:
        consumer._node_control__node_base_info.online = False
    await consumer.send_action("node:offline", _node_status_payload(consumer, False))
