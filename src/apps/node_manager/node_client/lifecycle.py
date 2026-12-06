from __future__ import annotations

import asyncio
import os.path

from asgiref.sync import sync_to_async
from channels.exceptions import StopConsumer
from django.apps import apps
from django.core.cache import cache
from django.utils import timezone

from src.apps.group.group_task.api import group_task
from src.apps.node_manager.models import Node, Node_BaseInfo, Node_Event
from src.apps.node_manager.node_client import plugins, runtime, telemetry
from src.apps.node_manager.node_client.channel_registry import get_control_consumer, register_channel, unregister_channel
from src.apps.node_manager.protocol import NODE_INIT_CONFIG
from src.apps.node_manager.services.node_session import NodeSession
from src.apps.screen.utils import screenUtil
from src.util.cache_keys import (
    CACHE_KEY_NODE_ONLINE,
    CACHE_PREFIX_NODE_SERVICE_ENDPOINT,
    CHANNEL_NODE_CLIENT,
)
from src.util.logger import Log


save_dir_base = apps.get_app_config("node_manager").terminal_record_save_dir


def _audit_publisher():
    """按需取审计发布入口。

    ``src.apps.core.audit.publisher`` 在导入期会连带加载模块注册表与事件总线；
    本模块位于节点连接/断连热路径，模块级导入会把这份依赖图前移到连接建立
    期，在 SQLite 测试库上与并发事务抢锁。审计是旁路，延迟到实际写日志时
    再解析即可。
    """
    from src.apps.core.audit.publisher import default_audit_publisher

    return default_audit_publisher


async def connect(consumer):
    consumer._node_client__closing = False
    consumer._node_client__node_uuid = consumer.scope.get("node_uuid")
    node_name = consumer.scope.get("username")
    consumer._node_client__name = node_name
    if not consumer._node_client__node_uuid or not node_name:
        Log.warning("node未认证")
        return await consumer.close(4001)
    node = await Node.objects.filter(uuid=consumer._node_client__node_uuid, name=node_name).afirst()
    if node is None:
        Log.warning(f"Node {node_name} does not exist")
        return await consumer.close(4001)
    consumer._node_client__config = apps.get_app_config("setting").get_config()
    online_key = f"{CACHE_KEY_NODE_ONLINE}_{consumer._node_client__node_uuid}"
    existing_control = get_control_consumer(str(consumer._node_client__node_uuid))
    if existing_control is not None:
        if cache.get(online_key) is not None:
            return await consumer.close(1000)
        existing_control._node_client__closing = True
        runtime.cancel_runtime_tasks(existing_control)
        unregister_channel(str(consumer._node_client__node_uuid), 'control', existing_control)
    if cache.get(online_key) is not None:
        Log.warning(f"Node {node.name} has been online, unable to connect")
        return await consumer.close(1000)
    consumer._node_client__node = node
    consumer._node_client__node_base_info = await Node_BaseInfo.objects.aget(node=node)
    consumer._node_client__node_base_info.online = True
    await consumer._node_client__node_base_info.asave()
    await consumer.accept()
    consumer._node_client__auth = True
    register_channel(str(consumer._node_client__node_uuid), 'control', consumer)
    consumer._node_client__node_terminal_record_dir = os.path.join(save_dir_base, str(node.uuid))
    consumer._node_client__file_manager_request_senders = {}
    consumer._node_client__docker_manager_request_senders = {}
    consumer._node_client__session = NodeSession(
        consumer,
        str(consumer._node_client__node_uuid),
        node_name,
    )
    await consumer._node_client__session.initialize()
    await consumer.channel_layer.group_add(
        f"{CHANNEL_NODE_CLIENT}_{node.uuid}",
        consumer.channel_name,
    )
    consumer._node_client__task = await group_task.by_node_uuid_get_task(node_uuid=consumer._node_client__node_uuid)
    await consumer.send_json({
        "action": NODE_INIT_CONFIG,
        "data": {
            "heartbeat_time": int(consumer._node_client__config.node.heartbeat_time),
            "upload_data_interval": int(consumer._node_client__config.node_usage.upload_data_interval),
            "task": consumer._node_client__task,
            "command_policy": {
                "disable_command_list": str(consumer._node_client__config.terminal_audit.disable_command_list or ""),
                "warn_command_list": str(consumer._node_client__config.terminal_audit.warn_command_list or ""),
            },
        },
    })
    await runtime.node_online(consumer)
    from src.apps.node_manager.services.system_operations import NodeSystemOperationService
    await sync_to_async(NodeSystemOperationService.mark_node_online, thread_sensitive=True)(str(node.uuid))
    await telemetry.load_alarm_setting(consumer)
    consumer._node_client__ip = consumer.scope["client"][0]
    consumer._node_client__loop = asyncio.get_running_loop()
    await sync_to_async(
        lambda: _audit_publisher().write_node_session_log(
            node.uuid,
            0,
            consumer._node_client__ip,
        ),
        thread_sensitive=True,
    )()
    consumer._node_client__check_node_timeout_task = asyncio.create_task(runtime.check_node_timeout(consumer))
    from src.apps.node_manager.utils.nodeEventUtil import createEvent
    await createEvent(node, "节点已连接", "", end_directly=True)
    Log.success(f"节点：{node_name}已连接")
    screenUtil.node_go_online({
        "uuid": str(consumer._node_client__node_uuid),
        "ip": consumer._node_client__ip,
        "name": consumer._node_client__name,
        "baseInfo": consumer._node_client__node_base_info,
    })
    from src.apps.plugin.core.event_bus import EventBus
    EventBus().publish_sync("node.online", {"uuid": str(consumer._node_client__node_uuid), "name": node_name})
    await plugins.sync_plugin_runtime_state(consumer)


async def disconnect(consumer, close_code):
    consumer._node_client__closing = True
    runtime.cancel_runtime_tasks(consumer)
    unregister_channel(str(consumer._node_client__node_uuid), 'control', consumer)
    if consumer._node_client__auth:
        node_name = consumer.scope.get("username")
        online_key = f"{CACHE_KEY_NODE_ONLINE}_{consumer._node_client__node.uuid}"
        owns_online_state = cache.get(online_key) == consumer.channel_name
        if owns_online_state:
            consumer._node_client__node_base_info.online = False
            await consumer._node_client__node_base_info.asave()
        await consumer.channel_layer.group_discard(
            f"{CHANNEL_NODE_CLIENT}_{consumer._node_client__node.uuid}",
            consumer.channel_name,
        )
        if owns_online_state:
            cache.delete(f"node_{consumer._node_client__node.uuid}_usage_last_update_time")
            cache.delete(online_key)
            cache.delete(
                f"{CACHE_PREFIX_NODE_SERVICE_ENDPOINT}{consumer._node_client__node.uuid}"
            )
        client_ip = consumer.scope["client"][0]
        await sync_to_async(
            lambda: _audit_publisher().write_node_session_log(
                consumer._node_client__node.uuid,
                1,
                client_ip,
            ),
            thread_sensitive=True,
        )()
        if owns_online_state:
            await runtime.node_offline(consumer)
            from src.apps.node_manager.services.system_operations import NodeSystemOperationService
            await sync_to_async(NodeSystemOperationService.mark_node_offline, thread_sensitive=True)(
                str(consumer._node_client__node.uuid)
            )
            from src.apps.node_manager.utils.nodeEventUtil import createEvent
            await createEvent(consumer._node_client__node, "节点已断开", "", end_directly=True)
            await Node_Event.objects.filter(node=consumer._node_client__node, end_time=None).aupdate(end_time=timezone.now())
            screenUtil.task_stop(consumer._node_client__node_uuid)
        try:
            from src.apps.plugin.core.manager import plugin_manager
            if owns_online_state:
                await sync_to_async(plugin_manager.mark_uninstall_node_offline, thread_sensitive=True)(
                    str(consumer._node_client__node_uuid)
                )
        except Exception as exc:
            Log.warning(f"标记节点插件卸载离线状态失败: {exc}")
        if consumer._node_client__session:
            await consumer._node_client__session.cleanup(f"节点断开({close_code})")
            consumer._node_client__session = None
        Log.success(f"节点：{node_name}已断开({close_code})")
        if owns_online_state:
            screenUtil.node_go_offline(consumer._node_client__node_uuid)
            screenUtil.remove_alarming(consumer._node_client__node.uuid)
            from src.apps.plugin.core.event_bus import EventBus
            EventBus().publish_sync("node.offline", {"uuid": str(consumer._node_client__node_uuid), "name": node_name})
    raise StopConsumer


async def receive(consumer, *args, **kwargs):
    if not await consumer.refresh_authentication():
        return
    if consumer._node_client__closing or get_control_consumer(str(consumer._node_client__node_uuid)) is not consumer:
        return
    await runtime.update_cache_timeout(consumer)
    await consumer._receive_authenticated(*args, **kwargs)
