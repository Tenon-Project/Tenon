from __future__ import annotations

import time
from datetime import datetime

from asgiref.sync import sync_to_async
from django.core.cache import cache
from django.utils import timezone

from src.apps.message.api.message import send_email
from src.apps.message.models import MessageBody
from src.apps.node_manager.models import Node_AlarmSetting, Node_Event
from src.apps.node_manager.node_client import runtime
from src.apps.node_manager.services import alarm_state
from src.apps.node_manager.utils.nodeEventUtil import createEvent, createPhase, stopEvent
from src.apps.node_manager.entity.alarm_setting import network_rate_to_bytes
from src.apps.node_manager.utils.nodeUtil import a_load_node_alarm_setting, refresh_node_info, update_disk_partition
from src.apps.screen.utils import screenUtil
from src.apps.tdengine.query import TDengineQuery
from src.util.calculate import calculate_percentage
from src.util.format import format_bytes
from src.util.logger import Log


def resolve_memory_total_for_usage(base_info, memory_data: dict) -> int | float:
    """Return a valid memory total and keep the in-memory base info current."""
    memory_total = base_info.memory_total
    if isinstance(memory_total, (int, float)) and memory_total > 0:
        return memory_total
    payload_total = memory_data.get("total") if isinstance(memory_data, dict) else None
    if isinstance(payload_total, (int, float)) and payload_total > 0:
        if base_info is not None:
            base_info.memory_total = payload_total
        return payload_total
    return 0


def safe_calculate_percentage(current_value, maximum_value, index: int = 1):
    if not isinstance(maximum_value, (int, float)) or maximum_value <= 0:
        return 0
    return calculate_percentage(current_value, maximum_value, index)


async def refresh_node_info_action(consumer, payload=None):
    if consumer._node_client__session:
        await consumer._node_client__session.telemetry.handle_refresh_info(payload or {})


def validate_running_data(payload: dict) -> bool:
    if not payload or not isinstance(payload, dict):
        return False
    required_keys = ["cpu", "memory", "swap", "disk", "network", "loadavg"]
    for key in required_keys:
        if key not in payload:
            return False
    cpu = payload.get("cpu")
    if not isinstance(cpu, dict):
        return False
    cpu_usage = cpu.get("usage")
    if not isinstance(cpu_usage, (int, float)) or not (0 <= cpu_usage <= 100):
        return False
    core_usage = cpu.get("core_usage")
    if not isinstance(core_usage, list):
        return False
    for usage in core_usage:
        if not isinstance(usage, (int, float)) or not (0 <= usage <= 100):
            return False
    memory = payload.get("memory")
    if not isinstance(memory, dict):
        return False
    memory_used = memory.get("used")
    if not isinstance(memory_used, (int, float)) or memory_used < 0:
        return False
    swap = payload.get("swap")
    if not isinstance(swap, dict):
        return False
    swap_used = swap.get("used")
    if swap_used is not None and (not isinstance(swap_used, (int, float)) or swap_used < 0):
        return False
    disk = payload.get("disk")
    if not isinstance(disk, dict) or "partition_list" not in disk or "io" not in disk:
        return False
    disk_io = disk.get("io")
    if not isinstance(disk_io, dict):
        return False
    for field in ("read_bytes", "write_bytes"):
        value = disk_io.get(field)
        if value is not None and (not isinstance(value, (int, float)) or value < 0):
            return False
    partition_list = disk.get("partition_list")
    if not isinstance(partition_list, list):
        return False
    for part in partition_list:
        if not isinstance(part, dict):
            return False
        for field in ("total", "used", "free"):
            value = part.get(field)
            if value is not None and not isinstance(value, (int, float)):
                return False
    network = payload.get("network")
    if not isinstance(network, dict) or "io" not in network:
        return False
    loadavg = payload.get("loadavg")
    if not isinstance(loadavg, list) or len(loadavg) != 3:
        return False
    for value in loadavg:
        if not isinstance(value, (int, float)) or value < 0:
            return False
    accelerators = payload.get("accelerators", [])
    if accelerators is None:
        return True
    if not isinstance(accelerators, list):
        return False
    for item in accelerators:
        if not isinstance(item, dict):
            return False
        usage = item.get("usage")
        if usage is not None and (not isinstance(usage, (int, float)) or not (0 <= usage <= 100)):
            return False
        memory = item.get("memory")
        if memory is not None:
            if not isinstance(memory, dict):
                return False
            for field in ("total", "used"):
                value = memory.get(field)
                if value is not None and (not isinstance(value, (int, float)) or value < 0):
                    return False
            memory_usage = memory.get("usage")
            if memory_usage is not None and (
                    not isinstance(memory_usage, (int, float)) or not (0 <= memory_usage <= 100)
            ):
                return False
        for field in ("temperature", "power"):
            value = item.get(field)
            if value is not None and not isinstance(value, (int, float)):
                return False
    return True


async def save_running_data(consumer, payload=None):
    session = consumer._node_client__session
    if session:
        await session.telemetry.handle_upload_running_data(payload or {})
        return

    from src.apps.node_manager.services.telemetry_ingest import TelemetryIngestService

    await TelemetryIngestService(
        consumer,
        str(consumer._node_client__node_uuid),
    ).handle_upload_running_data(payload or {})


async def _write_usage_if_due(cache_key: str, *, timeout: int, write_kwargs: dict) -> bool:
    if not cache.add(cache_key, time.time(), timeout=timeout):
        return False
    try:
        await TDengineQuery.write_node_usage_batch(**write_kwargs)
    except Exception:
        cache.delete(cache_key)
        raise
    return True


async def _save_running_data_impl(consumer, payload):
    screenUtil.node_go_online({
        "uuid": str(consumer._node_client__node_uuid),
        "ip": consumer._node_client__ip,
        "name": consumer._node_client__name,
        "baseInfo": consumer._node_client__node_base_info,
    })
    cpu_data = payload.get("cpu")
    memory_data = payload.get("memory")
    swap_data = payload.get("swap")
    disk_data = payload.get("disk")
    network_data = payload.get("network")
    loadavg_data = payload.get("loadavg")
    accelerator_data = payload.get("accelerators") or []
    swap_used = _numeric_or_zero(swap_data.get("used"))
    await refresh_node_info(consumer._node_client__node, payload)
    memory_total = resolve_memory_total_for_usage(consumer._node_client__node_base_info, memory_data)
    await update_disk_partition(consumer._node_client__node, disk_data["partition_list"])
    await handle_alarm_event(consumer, payload)
    cache_key = f"node_{consumer._node_client__node.uuid}_usage_last_update_time"
    try:
        await _write_usage_if_due(
            cache_key,
            timeout=consumer._node_client__config.node_usage.data_save_interval * 60,
            write_kwargs={
                "node_uuid": str(consumer._node_client__node.uuid),
                "cpu_usage": cpu_data["usage"],
                "memory_used": memory_data["used"],
                "swap_used": swap_used,
                "disk_io_read": disk_data["io"]["read_bytes"],
                "disk_io_write": disk_data["io"]["write_bytes"],
                "loadavg_1m": loadavg_data[0],
                "loadavg_5m": loadavg_data[1],
                "loadavg_15m": loadavg_data[2],
                "cpu_cores": [{"core_index": i, "usage": data} for i, data in enumerate(cpu_data["core_usage"])],
                "network_io": network_data["io"],
                "accelerators": accelerator_data,
            },
        )
    except Exception as exc:
        Log.warning(f"TDengine 写入遥测数据失败（非致命）: {exc}")
    await runtime.update_node_usage_update(consumer, {
        "timestamp": timezone.now().isoformat(),
        "cpu_core": {f"CPU {index}": data for index, data in enumerate(cpu_data["core_usage"])},
        "cpu_usage": cpu_data["usage"],
        "memory": memory_data["used"],
        "memory_used": safe_calculate_percentage(memory_data["used"], memory_total),
        "swap": swap_used,
        "disk_io": {
            "read": disk_data["io"]["read_bytes"],
            "write": disk_data["io"]["write_bytes"],
        },
        "disk_space": disk_data["partition_list"],
        "network_io": network_data["io"],
        "loadavg": {
            "one_minute": loadavg_data[0],
            "five_minute": loadavg_data[1],
            "fifteen_minute": loadavg_data[2],
        },
        "accelerators": accelerator_data,
    })


async def upload_node_msg(consumer, payload):
    await createEvent(
        consumer._node_client__node,
        payload.get("type"),
        payload.get("desc"),
        payload.get("level", "Info"),
        end_directly=True,
    )


async def reload_alarm_setting(consumer, event):
    Log.debug("重新加载告警设置......")
    try:
        status = consumer._node_client__alarm_status
        if status["cpu"]["event"] is not None:
            await stopEvent(status["cpu"]["event"])
        if status["memory"]["event"] is not None:
            await stopEvent(status["memory"]["event"])
        if status["network"]["send"]["event"] is not None:
            await stopEvent(status["network"]["send"]["event"])
        if status["network"]["recv"]["event"] is not None:
            await stopEvent(status["network"]["recv"]["event"])
        for item in status["disk"].values():
            if item["event"] is not None:
                await stopEvent(item["event"])
    except Exception as exc:
        Log.warning(f"停止旧告警事件失败，将沿用旧配置重建: {type(exc).__name__}: {exc}")
    # 阈值语义已变化，旧状态不再适用：停止全部事件并清空持久化镜像。
    await load_alarm_setting(consumer, hydrate=False)


async def load_alarm_setting(consumer, *, hydrate: bool = True):
    """加载告警设置并重建告警状态。

    ``hydrate=True``（连接建立）时从数据库恢复进行中的告警：事件链接、
    已通知标记、异常开始时间与冷却基准都不因重连丢失；部署前遗留的、没有
    状态行指向的告警事件会被补上结束时间。``hydrate=False``（阈值变更）
    时全部停止并清空镜像——阈值语义已经变化，旧状态不再适用。
    """
    node = consumer._node_client__node
    setting = await Node_AlarmSetting.objects.filter(node=node).afirst()
    if setting and setting.enable:
        Log.debug(f"节点{node.name}已启用告警")
        if hydrate:
            persisted = await sync_to_async(alarm_state.fetch_persisted_entries, thread_sensitive=True)(node)
            await sync_to_async(
                lambda: alarm_state.stop_untracked_open_events(
                    node,
                    {entry["event"].pk for entry in persisted.values() if entry.get("event") is not None},
                ),
                thread_sensitive=True,
            )()
        else:
            await clean_all_activity_alarm_events(consumer)
            # 内存 dict 只在连接存活期间可信：重启或重连后，进行中事件的唯一
            # 线索是镜像行，关闭或重载时必须沿它补齐结束时间，再清空镜像。
            await sync_to_async(alarm_state.stop_events_from_states, thread_sensitive=True)(node)
            await sync_to_async(alarm_state.clear_alarm_states, thread_sensitive=True)(node)
            persisted = {}
        consumer._node_client__alarm = True
        consumer._node_client__alarm_status = {
            "cpu": {"alerted": False, "event_start_time": None, "event_end_time": None, "event": None},
            "memory": {"alerted": False, "event_start_time": None, "event_end_time": None, "event": None},
            "network": {
                "send": {"alerted": False, "event_start_time": None, "event_end_time": None, "event": None},
                "recv": {"alerted": False, "event_start_time": None, "event_end_time": None, "event": None},
            },
            "disk": {},
        }
        alarm_state.overlay_persisted_status(consumer, persisted)
        alarm_state.sync_snapshot(consumer)
        consumer._node_client__alarm_setting = await a_load_node_alarm_setting(node)
    else:
        await clean_all_activity_alarm_events(consumer)
        await sync_to_async(alarm_state.stop_events_from_states, thread_sensitive=True)(node)
        await sync_to_async(alarm_state.clear_alarm_states, thread_sensitive=True)(node)
        screenUtil.remove_alarming(consumer._node_client__node_uuid)
        consumer._node_client__alarm = False


async def persist_alarm_status_changes(consumer):
    """把发生变化的告警通道状态写穿到数据库。

    内存 dict 仍是评估的唯一事实来源，这里只做变更检测与镜像落库，让节点
    重连或进程重启后能恢复进行中的告警。未运行过 load_alarm_setting 的
    调用方（无落库基线）直接跳过；数据库异常不允许中断遥测处理。
    变更同时派生 node.alarm / node.alarm_resolved 插件事件：**只在状态迁移
    （触发↔解除）时各发一条**——活动期内阶段值/通知标记的变化不作为事件
    广播，阈值附近的值抖动不会刷屏。
    """
    if not consumer._node_client__alarm:
        return
    node = consumer._node_client__node
    if node is None:
        return
    synced = consumer.__dict__.get("_node_client__alarm_synced")
    previous = dict(synced) if isinstance(synced, dict) else {}
    changed = alarm_state.changed_channels(consumer)
    if not changed:
        return
    try:
        await sync_to_async(alarm_state.upsert_alarm_states, thread_sensitive=True)(node, changed)
    except Exception as exc:
        Log.warning(f"告警状态持久化失败: {type(exc).__name__}: {exc}")
    for channel, entry in changed.items():
        previous_snapshot = previous.get(channel)
        previous_start = (
            previous_snapshot[2] if isinstance(previous_snapshot, tuple) and len(previous_snapshot) > 2 else None
        )
        current_start = entry.get("event_start_time")
        # 仅状态迁移派生事件：None→有值=触发，有值→None=解除。
        # 活动期内的 last_phase_value/alerted 变化（同事件持续告警）不广播。
        if current_start is not None and previous_start is not None:
            continue
        if current_start is None and previous_start is None:
            continue
        name = (
            channel.removeprefix(alarm_state._DISK_CHANNEL_PREFIX)
            if channel.startswith(alarm_state._DISK_CHANNEL_PREFIX)
            else channel
        )
        payload = {
            "node_uuid": str(consumer._node_client__node_uuid),
            "channel": name,
            "value": entry.get("last_phase_value"),
            "event_id": entry["event"].id if entry.get("event") is not None else None,
        }
        try:
            from src.apps.core.events.host_publish import host_publish_plugin_event

            host_publish_plugin_event(
                "node.alarm" if current_start is not None else "node.alarm_resolved",
                payload,
            )
        except Exception as exc:
            Log.warning(f"发布节点告警事件失败 channel={channel}: {exc}")


async def clean_all_activity_alarm_events(consumer):
    status = consumer._node_client__alarm_status
    if not status:
        return
    for item in (status.get("cpu"), status.get("memory")):
        if item and item.get("event"):
            await stopEvent(item["event"])
    network_status = status.get("network") or {}
    for item in (network_status.get("send"), network_status.get("recv")):
        if item and item.get("event"):
            await stopEvent(item["event"])
    for item in (status.get("disk") or {}).values():
        if item.get("event"):
            await stopEvent(item["event"])


async def handle_alarm_event(consumer, data):
    if not consumer._node_client__alarm:
        return
    cpu_data = data.get("cpu")
    memory_data = data.get("memory")
    disk_data = data.get("disk")
    network_data = data.get("network")
    setting = consumer._node_client__alarm_setting
    if setting.cpu.is_enable() and setting.cpu.threshold <= cpu_data.get("usage"):
        if not consumer._node_client__alarm_status["cpu"]["event_start_time"]:
            consumer._node_client__alarm_status["cpu"]["event_start_time"] = time.time()
        await general_send_alarm_event(consumer, "cpu", cpu_data.get("usage"))
    elif consumer._node_client__alarm_status["cpu"]["event_start_time"]:
        consumer._node_client__alarm_status["cpu"]["event_end_time"] = time.time()
        await general_send_alarm_event(consumer, "cpu", end=True)
    memory_usage = calculate_percentage(memory_data.get("used"), consumer._node_client__node_base_info.memory_total)
    if setting.memory.is_enable() and setting.memory.threshold <= memory_usage:
        if not consumer._node_client__alarm_status["memory"]["event_start_time"]:
            consumer._node_client__alarm_status["memory"]["event_start_time"] = time.time()
        await general_send_alarm_event(consumer, "memory", memory_usage)
    elif consumer._node_client__alarm_status["memory"]["event_start_time"]:
        consumer._node_client__alarm_status["memory"]["event_end_time"] = time.time()
        await general_send_alarm_event(consumer, "memory", end=True)
    # _all 是聚合伪接口；旧节点或裁剪过的 payload 可能没有，缺失时跳过网络
    # 告警而不是让 KeyError 中断整轮遥测处理。
    network_io_all = (network_data.get("io") or {}).get("_all") if isinstance(network_data.get("io"), dict) else None
    if network_io_all is None:
        send_bytes = recv_bytes = None
    else:
        send_bytes = network_io_all.get("bytes_sent")
        recv_bytes = network_io_all.get("bytes_recv")
    send_threshold_bytes = network_rate_to_bytes(setting.network.send_threshold, setting.network.send_threshold_unit)
    if (
        send_bytes is not None
        and setting.network.is_enable() and send_threshold_bytes <= send_bytes
    ):
        if not consumer._node_client__alarm_status["network"]["send"]["event_start_time"]:
            consumer._node_client__alarm_status["network"]["send"]["event_start_time"] = time.time()
        await network_send_alarm_event(consumer, "send", send_bytes)
    elif send_bytes is not None and consumer._node_client__alarm_status["network"]["send"]["event_start_time"]:
        consumer._node_client__alarm_status["network"]["send"]["event_end_time"] = time.time()
        await network_send_alarm_event(consumer, "send", end=True)
    recv_threshold_bytes = network_rate_to_bytes(setting.network.receive_threshold, setting.network.receive_threshold_unit)
    if (
        recv_bytes is not None
        and setting.network.is_enable() and recv_threshold_bytes <= recv_bytes
    ):
        if not consumer._node_client__alarm_status["network"]["recv"]["event_start_time"]:
            consumer._node_client__alarm_status["network"]["recv"]["event_start_time"] = time.time()
        await network_send_alarm_event(consumer, "recv", recv_bytes)
    elif recv_bytes is not None and consumer._node_client__alarm_status["network"]["recv"]["event_start_time"]:
        consumer._node_client__alarm_status["network"]["recv"]["event_end_time"] = time.time()
        await network_send_alarm_event(consumer, "recv", end=True)
    for disk_rule in setting.disk:
        if not disk_rule.is_enable():
            continue
        for disk in disk_data["partition_list"]:
            if disk["device"] != disk_rule.device:
                continue
            disk_usage = calculate_percentage(disk["used"], disk["total"])
            disk_status = consumer._node_client__alarm_status["disk"].setdefault(
                disk_rule.device,
                {"alerted": False, "event_start_time": None, "event_end_time": None, "event": None},
            )
            if disk_rule.threshold <= disk_usage:
                if not disk_status["event_start_time"]:
                    disk_status["event_start_time"] = time.time()
                await disk_send_alarm_event(consumer, disk_rule.device, disk_usage)
            elif disk_status["event_start_time"]:
                disk_status["event_end_time"] = time.time()
                await disk_send_alarm_event(consumer, disk_rule.device, disk_usage, end=True)
    screenUtil.new_alarming(consumer._node_client__node_uuid, consumer._node_client__alarm_status)
    # 评估全程在内存上完成；这里把发生变化的通道镜像落库，供重连后恢复。
    await persist_alarm_status_changes(consumer)


async def general_send_alarm_event(consumer, device, value: int = 0, end: bool = False):
    device_name_mapping = {"cpu": "cpu", "memory": "内存"}
    status = consumer._node_client__alarm_status[device]
    setting = consumer._node_client__alarm_setting
    # 从 NodeGroupMembership 获取主组
    from src.apps.group.manager.models import NodeGroupMembership
    node = consumer._node_client__node
    membership = await sync_to_async(
        lambda: NodeGroupMembership.objects.filter(node=node, primary=True).select_related("group").first()
    )()
    node_group = membership.group if membership else None
    if (
            status["event_start_time"] + setting.delay_seconds < time.time() and
            (status["event_end_time"] is None or status["event_end_time"] + setting.interval < time.time())
    ):
        if not status["event"]:
            status["event"] = await createEvent(
                consumer._node_client__node,
                f"{device_name_mapping.get(device, device)}占用率超过告警阈值",
                f"告警值{value}%",
                "Warning",
            )
        else:
            # 遥测每轮都会进入这里（默认 3 秒），值不变时写阶段只会刷屏，
            # 只有相对上次记录的值发生变化才值得追加一条阶段。
            if str(status.get("last_phase_value")) != str(value):
                await createPhase(status["event"], "占用率", f"{value}%")
                status["last_phase_value"] = str(value)
        if node_group and not status["alerted"]:
            start_time = datetime.fromtimestamp(status["event_start_time"], tz=timezone.get_current_timezone()).strftime("%Y-%m-%d %H:%M:%S")
            await sync_to_async(send_email)(MessageBody(
                title=f"节点：{consumer._node_client__node.name}告警触发！",
                content=f"节点：{consumer._node_client__node.name}<br>事件：{device_name_mapping.get(device, device)}占用率已达到设定阈值触发告警<br>触发时值: {value}%<br>触发时间: {start_time}",
                node_groups=node_group,
            ))
            status["alerted"] = True
    if status["event_start_time"] and end:
        # 事件关闭不得以"是否成功通知"为前提：无节点组的节点通知发不出去，
        # 但告警已经恢复，事件必须照常关闭，否则会永久停留在告警统计里。
        if status["event"]:
            await stopEvent(status["event"])
        if status["alerted"]:
            status["alerted"] = False
            if node_group:
                start_time = datetime.fromtimestamp(status["event_start_time"], tz=timezone.get_current_timezone()).strftime("%Y-%m-%d %H:%M:%S")
                end_time = datetime.fromtimestamp(status["event_end_time"], tz=timezone.get_current_timezone()).strftime("%Y-%m-%d %H:%M:%S")
                await sync_to_async(send_email)(MessageBody(
                    title=f"节点：{consumer._node_client__node.name}告警结束！",
                    content=f"节点：{consumer._node_client__node.name}<br>事件：{device_name_mapping.get(device, device)}占用率离开设定阈值触发告警区间<br>开始时间: {start_time}<br>结束时间: {end_time}",
                    node_groups=node_group,
                ))
            else:
                Log.warning(f"节点 {consumer._node_client__node.name} 未绑定节点组，告警恢复消息未发送")
        # 清空事件引用：保留 event_end_time 作为冷却基准，但下一次异常必须
        # 新建事件，否则 createPhase 会作用在已关闭的事件上被静默吞掉。
        status["event"] = None
        status["last_phase_value"] = None
        status["event_start_time"] = None


async def network_send_alarm_event(consumer, data_direction, value: int = 0, end: bool = False):
    data_direction_mapping = {"send": "发送", "recv": "接收"}
    status = consumer._node_client__alarm_status["network"][data_direction]
    setting = consumer._node_client__alarm_setting
    # 从 NodeGroupMembership 获取主组
    from src.apps.group.manager.models import NodeGroupMembership
    node = consumer._node_client__node
    membership = await sync_to_async(
        lambda: NodeGroupMembership.objects.filter(node=node, primary=True).select_related("group").first()
    )()
    node_group = membership.group if membership else None
    if data_direction not in data_direction_mapping:
        raise RuntimeError(f"Invalid data direction {data_direction}")
    if (
            status["event_start_time"] + setting.delay_seconds < time.time() and
            (status["event_end_time"] is None or status["event_end_time"] + setting.interval < time.time())
    ):
        if not status["event"]:
            status["event"] = await createEvent(
                consumer._node_client__node,
                f"{data_direction_mapping.get(data_direction)}数据量超过告警阈值",
                f"告警值{format_bytes(value)}",
                "Warning",
            )
        else:
            # 与 CPU/内存一致：值不变时不再重复写阶段，避免每轮遥测刷屏。
            if str(status.get("last_phase_value")) != str(value):
                await createPhase(status["event"], f"{data_direction_mapping.get(data_direction)}已超过阈值", format_bytes(value))
                status["last_phase_value"] = str(value)
        if node_group and not status["alerted"]:
            start_time = datetime.fromtimestamp(status["event_start_time"], tz=timezone.get_current_timezone()).strftime("%Y-%m-%d %H:%M:%S")
            await sync_to_async(send_email)(MessageBody(
                title=f"节点：{consumer._node_client__node.name}告警触发！",
                content=f"节点：{consumer._node_client__node.name}<br>事件：{data_direction_mapping.get(data_direction)}已达到设定阈值触发告警<br>触发时值: {format_bytes(value)}<br>触发时间: {start_time}",
                node_groups=node_group,
            ))
            status["alerted"] = True
    if status["event_start_time"] and end:
        # 同 CPU/内存：关闭事件不依赖是否成功通知。
        if status["event"]:
            await stopEvent(status["event"])
        if status["alerted"]:
            status["alerted"] = False
            if node_group:
                start_time = datetime.fromtimestamp(status["event_start_time"], tz=timezone.get_current_timezone()).strftime("%Y-%m-%d %H:%M:%S")
                end_time = datetime.fromtimestamp(status["event_end_time"], tz=timezone.get_current_timezone()).strftime("%Y-%m-%d %H:%M:%S")
                await sync_to_async(send_email)(MessageBody(
                    title=f"节点：{consumer._node_client__node.name}告警结束！",
                    content=f"节点：{consumer._node_client__node.name}<br>事件：{data_direction_mapping.get(data_direction)}离开设定阈值触发告警区间<br>开始时间: {start_time}<br>结束时间: {end_time}",
                    node_groups=node_group,
                ))
            else:
                Log.warning(f"节点 {consumer._node_client__node.name} 未绑定节点组，告警恢复消息未发送")
        status["event"] = None
        status["last_phase_value"] = None
        status["event_start_time"] = None


async def disk_send_alarm_event(consumer, disk, value: int = 0, end: bool = False):
    status = consumer._node_client__alarm_status["disk"][disk]
    setting = consumer._node_client__alarm_setting
    # 从 NodeGroupMembership 获取主组
    from src.apps.group.manager.models import NodeGroupMembership
    node = consumer._node_client__node
    membership = await sync_to_async(
        lambda: NodeGroupMembership.objects.filter(node=node, primary=True).select_related("group").first()
    )()
    node_group = membership.group if membership else None
    if (
            status["event_start_time"] + setting.delay_seconds < time.time() and
            (status["event_end_time"] is None or status["event_end_time"] + setting.interval < time.time())
    ):
        if not status["event"]:
            status["event"] = await createEvent(
                consumer._node_client__node,
                f"{disk}磁盘使用量超过告警阈值",
                f"当前值：{value}%",
                "Warning",
            )
        if node_group and not status["alerted"]:
            start_time = datetime.fromtimestamp(status["event_start_time"], tz=timezone.get_current_timezone()).strftime("%Y-%m-%d %H:%M:%S")
            await sync_to_async(send_email)(MessageBody(
                title=f"节点：{consumer._node_client__node.name}告警触发！",
                content=f"节点：{consumer._node_client__node.name}<br>事件：{disk}使用率已达到设定阈值触发告警<br>触发时: {value}%<br>触发时间: {start_time}",
                node_groups=node_group,
            ))
            status["alerted"] = True
    if status["event_start_time"] and end:
        # 同 CPU/内存：关闭事件不依赖是否成功通知。
        if status["event"]:
            await stopEvent(status["event"])
        if status["alerted"]:
            status["alerted"] = False
            if node_group:
                start_time = datetime.fromtimestamp(status["event_start_time"], tz=timezone.get_current_timezone()).strftime("%Y-%m-%d %H:%M:%S")
                end_time = datetime.fromtimestamp(status["event_end_time"], tz=timezone.get_current_timezone()).strftime("%Y-%m-%d %H:%M:%S")
                await sync_to_async(send_email)(MessageBody(
                    title=f"节点：{consumer._node_client__node.name}告警结束！",
                    content=f"节点：{consumer._node_client__node.name}<br>事件：{disk}使用率离开设定阈值触发告警区间<br>开始时间: {start_time}<br>结束时间: {end_time}",
                    node_groups=node_group,
                ))
            else:
                Log.warning(f"节点 {consumer._node_client__node.name} 未绑定节点组，告警恢复消息未发送")
        # 必须重置 event_start_time（与其他通道对齐）：这里原来清的是
        # event_end_time，导致开始时间残留，下次触发既没有延迟也没有冷却。
        status["event"] = None
        status["event_start_time"] = None


def _numeric_or_zero(value) -> int | float:
    return value if isinstance(value, (int, float)) else 0
