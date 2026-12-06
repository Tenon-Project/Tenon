"""节点阈值告警状态的数据库镜像与恢复。

内存 dict 是评估热路径的唯一事实来源；本模块负责把它按通道写穿到
``NodeAlarmState``，并在连接建立时反向恢复。字段一一对应：

* ``cpu`` / ``memory`` → 内存 dict 的同名键
* ``network:send`` / ``network:recv`` → ``status["network"][direction]``
* ``disk:<设备名>`` → ``status["disk"][设备名]``

条目结构统一为 ``{alerted, event, event_start_time, event_end_time,
last_phase_value}``，其中时间为 ``time.time()`` 纪元秒（与内存 dict 一致），
数据库列存储为带时区 datetime。
"""
from __future__ import annotations

from datetime import datetime, timezone as datetime_timezone

from django.db.models import Q
from django.utils import timezone as django_timezone

from src.apps.node_manager.models import Node, NodeAlarmState, Node_Event

# 本模块创建的告警事件类型后缀；用于识别部署前遗留的未跟踪事件。
_ALARM_EVENT_TYPE_SUFFIXES = ("占用率超过告警阈值", "数据量超过告警阈值", "磁盘使用量超过告警阈值")

_DISK_CHANNEL_PREFIX = "disk:"
_NETWORK_CHANNELS = {"send": "network:send", "recv": "network:recv"}


def _to_datetime(epoch: float | int | None) -> datetime | None:
    """纪元秒转带时区 datetime；空值透传。"""
    if epoch is None:
        return None
    return datetime.fromtimestamp(epoch, tz=datetime_timezone.utc)


def _to_epoch(value: datetime | None) -> float | None:
    """带时区 datetime 转纪元秒；空值透传。"""
    if value is None:
        return None
    return value.timestamp()


def flatten_status(status: dict) -> dict[str, dict]:
    """把嵌套的 consumer 告警状态 dict 展平为 ``{通道: 条目}``。"""
    flat: dict[str, dict] = {}
    for channel in ("cpu", "memory"):
        if isinstance(status.get(channel), dict):
            flat[channel] = status[channel]
    network = status.get("network") or {}
    for direction, channel in _NETWORK_CHANNELS.items():
        if isinstance(network.get(direction), dict):
            flat[channel] = network[direction]
    for device, entry in (status.get("disk") or {}).items():
        if isinstance(entry, dict):
            flat[f"{_DISK_CHANNEL_PREFIX}{device}"] = entry
    return flat


def status_snapshot(entry: dict) -> tuple:
    """条目的可比对快照，用于检测"是否真的发生了变化"。"""
    event = entry.get("event")
    return (
        bool(entry.get("alerted")),
        event.pk if event is not None else None,
        entry.get("event_start_time"),
        entry.get("event_end_time"),
        str(entry.get("last_phase_value") or ""),
    )


def fetch_persisted_entries(node) -> dict[str, dict]:
    """读取某节点全部持久化通道状态，恢复为内存条目结构。"""
    rows = NodeAlarmState.objects.select_related("event").filter(node=node)
    return {
        row.channel: {
            "alerted": row.alerted,
            "event": row.event,
            "event_start_time": _to_epoch(row.event_start_at),
            "event_end_time": _to_epoch(row.event_end_at),
            "last_phase_value": row.last_phase_value,
        }
        for row in rows
    }


def upsert_alarm_states(node, entries: dict[str, dict]) -> None:
    """把发生变化的通道条目写穿到数据库。"""
    for channel, entry in entries.items():
        event = entry.get("event")
        NodeAlarmState.objects.update_or_create(
            node=node, channel=channel,
            defaults={
                "alerted": bool(entry.get("alerted")),
                "event": event,
                "event_start_at": _to_datetime(entry.get("event_start_time")),
                "event_end_at": _to_datetime(entry.get("event_end_time")),
                "last_phase_value": str(entry.get("last_phase_value") or ""),
            },
        )


def stop_untracked_open_events(node, keep_event_ids: set) -> int:
    """关闭没有状态行指向的历史遗留告警事件。

    部署本镜像前的进行中告警没有任何状态行，重连后无法被恢复逻辑接管，
    会永久停留在打开状态。这里按事件类型后缀识别它们并补上结束时间；
    已被状态行引用的事件必须保留。
    """
    keep = {pk for pk in keep_event_ids if pk is not None}
    query = Q()
    for suffix in _ALARM_EVENT_TYPE_SUFFIXES:
        query |= Q(type__endswith=suffix)
    return (
        Node_Event.objects.filter(node=node, end_time__isnull=True)
        .exclude(pk__in=keep)
        .filter(query)
        .update(end_time=django_timezone.now())
    )


def stop_events_from_states(node) -> int:
    """关闭镜像行引用的、仍处于打开状态的告警事件。

    内存 dict 只在连接存活期间可信；Worker 重启或节点重连后，进行中事件的
    唯一线索是镜像行。告警关闭或阈值变更时必须沿这条线索把事件补上结束
    时间，否则它们会永久停留在活跃告警统计里。
    """
    event_ids = list(
        NodeAlarmState.objects.filter(node=node, event__isnull=False)
        .values_list("event_id", flat=True)
    )
    if not event_ids:
        return 0
    return (
        Node_Event.objects.filter(pk__in=event_ids, end_time__isnull=True)
        .update(end_time=django_timezone.now())
    )


def clear_alarm_states(node) -> None:
    """删除某节点全部镜像行；用于告警关闭或阈值变更后的全新开始。"""
    NodeAlarmState.objects.filter(node=node).delete()


def overlay_persisted_status(consumer, persisted: dict[str, dict]) -> None:
    """把恢复出的条目覆盖到 consumer 的新建状态 dict 上。"""
    status = consumer._node_client__alarm_status
    for channel, entry in persisted.items():
        if channel in ("cpu", "memory"):
            status[channel] = dict(entry)
        elif channel.startswith("network:"):
            direction = channel.removeprefix("network:")
            if direction in ("send", "recv"):
                status["network"][direction] = dict(entry)
        elif channel.startswith(_DISK_CHANNEL_PREFIX):
            device = channel.removeprefix(_DISK_CHANNEL_PREFIX)
            status["disk"][device] = dict(entry)


def sync_snapshot(consumer) -> dict[str, tuple]:
    """以当前内存状态为准重建变更检测基线。"""
    snapshot = {
        channel: status_snapshot(entry)
        for channel, entry in flatten_status(consumer._node_client__alarm_status).items()
    }
    consumer._node_client__alarm_synced = snapshot
    return snapshot


def changed_channels(consumer) -> dict[str, dict]:
    """返回自上次落库后发生变化的通道条目；无变化返回空 dict。"""
    status = consumer._node_client__alarm_status or {}
    synced = consumer.__dict__.get("_node_client__alarm_synced")
    if not isinstance(synced, dict):
        # load_alarm_setting 未运行过（如直接调用的测试替身），没有可镜像的基线。
        return {}
    changed: dict[str, dict] = {}
    for channel, entry in flatten_status(status).items():
        snapshot = status_snapshot(entry)
        if synced.get(channel) != snapshot:
            changed[channel] = entry
            synced[channel] = snapshot
    return changed