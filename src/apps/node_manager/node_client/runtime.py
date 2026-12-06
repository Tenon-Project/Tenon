from __future__ import annotations

import asyncio
import time
from typing import TYPE_CHECKING

from django.core.cache import cache

from src.apps.core.contracts.node_commands import NodeChannelMessage
from src.apps.core.realtime.node_command_bus import default_node_command_bus
from src.apps.core.realtime.channels_adapter import default_channels_node_adapter
from src.apps.node_manager.node_client.channel_registry import get_control_consumer
from src.apps.node_manager.protocol import PROCESS_LIST_STOP
from src.apps.node_manager.protocol import PONG
from src.util.cache_keys import (
    CACHE_KEY_NODE_ONLINE,
    CACHE_KEY_NODE_USAGE,
    CACHE_PREFIX_NODE_CAPABILITIES,
    CACHE_PREFIX_NODE_SERVICE_ENDPOINT,
    CACHE_PREFIX_NODE_SAFE_FLAGS,
    CACHE_PREFIX_NODE_USAGE_EVENT,
    CACHE_TTL_NODE_HANDSHAKE_METADATA,
    CACHE_TTL_NODE_USAGE_EVENT_FINGERPRINT,
    CACHE_TTL_NODE_USAGE_EVENT_MIN_INTERVAL,
)
from src.util.logger import Log

if TYPE_CHECKING:
    from src.apps.node_manager.node_client.consumer import node_client
    from src.apps.node_manager.node_client.multi_channel import MultiChannelNodeConsumer


REQUEST_TTL_SECONDS = 120


@Log.catch
async def update_node_usage_update(
    consumer: "node_client | MultiChannelNodeConsumer",
    usage_data: dict,
) -> None:
    """遥测 usage 帧落缓存并广播到控制组，同时按需派生 node.usage_updated 事件。"""
    cache.set(
        f"{CACHE_KEY_NODE_USAGE}_{consumer._node_client__node.uuid}",
        usage_data,
        timeout=consumer._node_client__config.node_usage.upload_data_interval + 3,
    )
    await send_control_group(consumer, "update_node_usage_data", usage_data, payload_key="usage_data")
    _maybe_publish_usage_event(consumer, usage_data)


def _usage_fingerprint(usage_data: dict, memory_total: int | float | None) -> tuple | None:
    """计算遥测摘要指纹（分档取整），用于去重广播。

    原始值逐心跳抖动不应触发事件：cpu/内存按 2% 档、swap 按 2% 档、
    load1 按 0.25 档归整，磁盘/网络按 1MiB 档。任何非法结构返回 None。
    """
    if not isinstance(usage_data, dict):
        return None
    cpu = usage_data.get("cpu")
    memory = usage_data.get("memory")
    swap = usage_data.get("swap")
    if not isinstance(cpu, dict) or not isinstance(memory, dict):
        return None
    total = memory_total if isinstance(memory_total, (int, float)) and memory_total else 0
    mem_used = memory.get("used")
    mem_pct = (mem_used * 100 / total) if (total and isinstance(mem_used, (int, float))) else 0
    swap_used = swap.get("used") if isinstance(swap, dict) else 0
    total_mem = total or 0
    swap_pct = (swap_used * 100 / total_mem) if (total_mem and isinstance(swap_used, (int, float))) else 0
    loadavg = usage_data.get("loadavg")
    load1 = loadavg[0] if isinstance(loadavg, list) and loadavg else 0.0
    disk_io = (usage_data.get("disk") or {}).get("io") or {}
    net_io_all = ((usage_data.get("network") or {}).get("io") or {}).get("_all") or {}

    def _step(value, step: float) -> int:
        try:
            return int(round(float(value) / step))
        except (TypeError, ValueError):
            return 0

    return (
        _step(cpu.get("usage", 0), 2),
        _step(mem_pct, 2),
        _step(swap_pct, 2),
        _step(load1, 0.25),
        _step(disk_io.get("read_bytes", 0), 1048576),
        _step(disk_io.get("write_bytes", 0), 1048576),
        _step(net_io_all.get("bytes_sent", 0), 1048576),
        _step(net_io_all.get("bytes_recv", 0), 1048576),
    )


def _maybe_publish_usage_event(
    consumer: "node_client | MultiChannelNodeConsumer",
    usage_data: dict,
) -> None:
    """按变化检测 + 节流广播 node.usage_updated（有界、非阻断）。

    节点高频遥测（默认 3~5 秒一轮）不逐轮广播：指纹与上次广播相同则
    跳过，且两次广播最小间隔 ``CACHE_TTL_NODE_USAGE_EVENT_MIN_INTERVAL``
    秒。指纹键丢失只会导致多广播一次摘要，属信息冗余。
    """
    try:
        node_uuid = str(consumer._node_client__node_uuid)
        base_info = consumer._node_client__node_base_info
        memory_total = base_info.memory_total if base_info is not None else None
        fingerprint = _usage_fingerprint(usage_data, memory_total)
        if fingerprint is None:
            return
        key = CACHE_PREFIX_NODE_USAGE_EVENT + node_uuid
        last = cache.get(key)
        now = time.time()
        if last is not None and now - float(last[0]) < CACHE_TTL_NODE_USAGE_EVENT_MIN_INTERVAL:
            return
        if last is not None and fingerprint == tuple(last[1]):
            return
        cache.set(key, (now, fingerprint), timeout=CACHE_TTL_NODE_USAGE_EVENT_FINGERPRINT)
        from src.apps.core.events.host_publish import host_publish_plugin_event

        cpu = usage_data.get("cpu") or {}
        memory = usage_data.get("memory") or {}
        swap = usage_data.get("swap") or {}
        disk_io = (usage_data.get("disk") or {}).get("io") or {}
        net_io_all = ((usage_data.get("network") or {}).get("io") or {}).get("_all") or {}
        host_publish_plugin_event("node.usage_updated", {
            "node_uuid": node_uuid,
            "cpu_usage": cpu.get("usage"),
            "memory_used": memory.get("used"),
            "memory_total": memory_total,
            "swap_used": swap.get("used"),
            "loadavg": usage_data.get("loadavg"),
            "disk_read_bytes": disk_io.get("read_bytes"),
            "disk_write_bytes": disk_io.get("write_bytes"),
            "network_bytes_sent": net_io_all.get("bytes_sent"),
            "network_bytes_recv": net_io_all.get("bytes_recv"),
        })
    except Exception as exc:
        Log.warning(f"node.usage_updated 广播失败: {exc}")


@Log.catch
async def node_offline(consumer):
    await send_control_group(consumer, "node_offline")


@Log.catch
async def node_online(consumer):
    await update_cache_timeout(consumer)
    await send_control_group(consumer, "node_online")


@Log.catch
async def update_cache_timeout(consumer):
    """刷新节点在线锁和认证连接对端端点。"""
    timeout_seconds = consumer._node_client__config.node.timeout / 1000
    cache.set(
        f"{CACHE_KEY_NODE_ONLINE}_{consumer._node_client__node.uuid}",
        consumer.channel_name,
        timeout=timeout_seconds,
    )
    peer = consumer.scope.get("client") or ()
    peer_host = str(peer[0] if peer else "").strip()
    if peer_host:
        cache.set(
            f"{CACHE_PREFIX_NODE_SERVICE_ENDPOINT}{consumer._node_client__node.uuid}",
            {"channel_name": consumer.channel_name, "host": peer_host},
            timeout=timeout_seconds,
        )


async def process_list(consumer, data):
    cache.set(f"node_{consumer._node_client__node_uuid}_process_list", data, 5)
    await send_control_group(
        consumer,
        "show_process_list",
        {"process_list": sanitize_process_list(data)},
        payload_key="inline",
    )


def sanitize_process_list(data):
    if not isinstance(data, dict):
        return data
    process_list_items = data.get("process_list", [])
    if not isinstance(process_list_items, list):
        return data
    for proc in process_list_items:
        if not isinstance(proc, dict):
            continue
        for key, value in proc.items():
            if isinstance(value, str):
                proc[key] = value.encode("utf-8", errors="replace").decode("utf-8")
    return data


@Log.catch
async def check_get_process_list_activity(consumer):
    Log.debug("开始检查[获取进程列表]活动状态")
    while (
            not consumer._node_client__closing and
            cache.get(f"node_{consumer._node_client__node_uuid}_get_process_list_activity", False)
    ):
        await asyncio.sleep(1)
    if consumer._node_client__closing:
        return
    Log.debug("停止获取进程列表")
    consumer._node_client__get_process_list = False
    await consumer.send_action(PROCESS_LIST_STOP)


@Log.catch
async def check_node_timeout(consumer):
    online_key = f"{CACHE_KEY_NODE_ONLINE}_{consumer._node_client__node.uuid}"
    timeout_seconds = max(float(consumer._node_client__config.node.timeout) / 1000, 1.0)
    missing_since: float | None = None
    try:
        while not consumer._node_client__closing:
            try:
                current = cache.get(online_key, False)
            except Exception as exc:
                current = False
                Log.warning(f"节点在线锁读取失败，将在宽限期内重试: {type(exc).__name__}")
            if current == consumer.channel_name:
                missing_since = None
            elif current not in (False, None):
                break
            else:
                missing_since = missing_since or time.monotonic()
                if time.monotonic() - missing_since >= timeout_seconds:
                    break
            await asyncio.sleep(1)
    except asyncio.CancelledError:
        return
    if consumer._node_client__closing:
        return
    try:
        current = cache.get(online_key, False)
    except Exception:
        current = False
    if current == consumer.channel_name:
        return
    if current in (False, None):
        await consumer.close(3500)
    else:
        Log.info(f"[check_node_timeout] online key 已被新连接更新，旧连接不关闭 channel={consumer.channel_name}")


def cancel_runtime_tasks(consumer):
    for task in (
            consumer._node_client__check_get_process_list_activity_task,
            consumer._node_client__check_node_timeout_task,
    ):
        if task and not task.done():
            task.cancel()
    consumer._node_client__check_get_process_list_activity_task = None
    consumer._node_client__check_node_timeout_task = None


@Log.catch
async def handle_ping(consumer):
    await consumer.send_action(PONG)


@Log.catch
async def handle_heartbeat(
    consumer: node_client | MultiChannelNodeConsumer,
    data: dict[str, object] | None = None,
) -> None:
    """刷新已认证控制连接的命令订阅与在线状态。"""
    if consumer._node_client__closing or not consumer._node_client__auth or get_control_consumer(str(consumer._node_client__node.uuid)) is not consumer:
        return
    try:
        await default_channels_node_adapter.register_node_channel(
            str(consumer._node_client__node.uuid), consumer.channel_name,
        )
        await update_cache_timeout(consumer)
    except Exception as exc:
        Log.warning(f"节点心跳状态刷新失败，将等待下次重试: {type(exc).__name__}")
    await consumer.send_action(PONG)


@Log.catch
async def send_message(consumer, event):
    if isinstance(event, dict):
        action = event.get("action")
        payload_key = event.get("payload_key", "payload")
    else:
        # Channels 框架适配器在少数测试/兼容入口可能提供属性事件。
        action = event.action
        payload_key = event.payload_key
    if not action:
        Log.warning("send.message 缺少 action")
        return
    if payload_key == "inline":
        # inline 语义：业务字段被合并到 event 顶层。必须无条件从顶层提取，
        # 不能先取 ``event["payload"]``——业务字段本身就叫 payload 时（例如
        # ``{"request_id": ..., "payload": {...}}``）会命中内层子字典，把
        # 外层 request_id/operation 全部丢掉，节点收到一个空对象。
        if isinstance(event, dict):
            _RESERVED_KEYS = frozenset({
                "type", "action", "payload_key", "payload", "data",
                "sender", "response_cache_key", "request_user_id",
            })
            payload = {k: v for k, v in event.items() if k not in _RESERVED_KEYS}
            # ``payload`` 既是框架保留键又是业务字段名：业务确实在顶层放了
            # payload 时把它并回去，否则节点的操作参数会丢失。
            nested = event.get("payload")
            if isinstance(nested, dict):
                payload["payload"] = nested
        else:
            payload = event.payload or {}
        await consumer.send_action(action, payload or {})
        return
    if isinstance(event, dict):
        # 非 inline 模式按 payload_key 取业务数据。``data`` / ``payload`` 只是
        # 历史命名，不能代替调用方指定的键，否则 ``payload_key="usage_data"``
        # 这类用法会静默转发空对象。
        payload = event.get(payload_key)
        if payload is None:
            payload = event.get("data", event.get("payload"))
    else:
        payload = event.payload
    await consumer.send_action(action, {payload_key: payload or {}})


@Log.catch
async def handle_handshake(consumer, data):
    """处理节点握手消息，存储协议版本、能力和安全设置"""
    if not isinstance(data, dict):
        Log.warning("node:handshake 数据格式非法")
        return

    node = consumer._node_client__node
    update_fields = []

    protocol_version = data.get("protocol_version")
    if isinstance(protocol_version, int) and protocol_version != node.protocol_version:
        node.protocol_version = protocol_version
        update_fields.append("protocol_version")

    capabilities = data.get("capabilities")
    if isinstance(capabilities, list):
        node.capabilities = capabilities
        update_fields.append("capabilities")

    safe_flags = data.get("safe_flags")
    if isinstance(safe_flags, dict):
        node.safe_flags = safe_flags
        update_fields.append("safe_flags")

    if update_fields:
        from asgiref.sync import sync_to_async
        await sync_to_async(node.save)(update_fields=update_fields)
        Log.info(f"节点 {node.name} 握手更新: {update_fields}")

    # 缓存 safe_flags 供其他模块快速查询
    cache.set(
        f"{CACHE_PREFIX_NODE_SAFE_FLAGS}{consumer._node_client__node.uuid}",
        node.safe_flags,
        timeout=CACHE_TTL_NODE_HANDSHAKE_METADATA,
    )
    cache.set(
        f"{CACHE_PREFIX_NODE_CAPABILITIES}{consumer._node_client__node.uuid}",
        node.capabilities,
        timeout=CACHE_TTL_NODE_HANDSHAKE_METADATA,
    )

    # 握手完成后主动拉一次切根回执：面板可能因断线把变更误判为超时，
    # 而节点实际已经切根。只在节点声明支持该能力时查询，避免旧节点报
    # "不支持 action"。
    if isinstance(capabilities, list) and "node:storage_config_receipt_query" in capabilities:
        try:
            import uuid as _uuid

            from src.apps.core.contracts.node_commands import NodeChannelMessage
            from src.apps.core.realtime.node_command_bus import default_node_command_bus
            from src.apps.node_manager.protocol import NODE_STORAGE_CONFIG_RECEIPT_QUERY

            # 总线接受 NodeChannelMessage，并**返回**背压结果而不是抛错——
            # 必须消费返回值，否则背压时查询会静默失败。
            result = await default_node_command_bus.send_channel_message(
                NodeChannelMessage(
                    node_uuid=str(consumer._node_client__node.uuid),
                    event_type="send.message",
                    action=NODE_STORAGE_CONFIG_RECEIPT_QUERY,
                    payload={"request_id": ""},
                    request_id=str(_uuid.uuid4()),
                ),
            )
            if result.status not in {"sent", "queued"}:
                Log.warning(
                    f"节点 {node.name} 回执对账查询未送达: {result.status}"
                )
        except Exception as exc:  # noqa: BLE001 - 对账失败不影响握手
            Log.warning(f"节点 {node.name} 回执对账查询失败: {type(exc).__name__}: {exc}")


def cleanup_request_senders(request_map: dict):
    now = time.time()
    for request_id, info in list(request_map.items()):
        timestamp = info.get("timestamp") if isinstance(info, dict) else None
        if timestamp is not None and now - float(timestamp or 0) > REQUEST_TTL_SECONDS:
            request_map.pop(request_id, None)


def release_cache_key_if_owner(cache_key: str, owner: str) -> bool:
    """Only delete a cache key when its current value still belongs to owner."""
    if cache.get(cache_key) != owner:
        return False
    cache.delete(cache_key)
    return True


async def send_pending_overflow(
        consumer,
        sender: str | None,
        event_type: str,
        action: str,
        request_id: str,
        response_cache_key: str | None = None,
        request_user_id: int | None = None,
):
    result = {
        "request_id": request_id,
        "ok": False,
        "message": {"key": "api.common.tooManyRequests"},
        "code": "TOO_MANY_PENDING_REQUESTS",
    }
    if response_cache_key:
        cache.set(response_cache_key, {
            "request_id": request_id,
            "node_uuid": str(consumer._node_client__node_uuid),
            "request_user_id": request_user_id,
            "result": result,
        }, timeout=60)
    if sender:
        await default_node_command_bus.send_channel_event(
            sender,
            NodeChannelMessage(
                node_uuid=str(consumer._node_client__node_uuid),
                event_type=event_type,
                action=action,
                payload=result,
            ),
        )
    else:
        await send_control_group(consumer, event_type, result, action=action)


async def send_control_group(
        consumer,
        event_type: str,
        payload: object | None = None,
        *,
        payload_key: str = "payload",
        action: str = "",
        extra: tuple[tuple[str, object], ...] = (),
):
    await default_node_command_bus.send_control_message(
        NodeChannelMessage(
            node_uuid=str(consumer._node_client__node_uuid),
            event_type=event_type,
            payload=payload or {},
            payload_key=payload_key,
            action=action,
            extra=extra,
        )
    )
