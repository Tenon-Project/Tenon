"""Go Gateway Redis Stream (``sm:gateway:events``) 消费者入口与装饰器注册表。"""
from __future__ import annotations

import json
import os
import socket
import threading
from collections.abc import Callable, Mapping
from types import MappingProxyType
from typing import Any

from django.db import DataError

from src.apps.node_manager.workers import gateway_presence_handlers as _handlers
from src.apps.node_manager.workers.gateway_async_handlers import dispatch_async_node_event
from src.util.cache_keys import CACHE_STREAM_GATEWAY_EVENTS, CACHE_STREAM_GATEWAY_FAILED
from src.util.logger import Log
from src.util.redis_client import get_redis_client

EventHandlerFn = Callable[[str, dict[str, Any]], None]
_EVENT_REGISTRY: dict[str, EventHandlerFn] = {}

CONSUMER_GROUP = "django-control-plane"
_QUARANTINE_FAILED_EVENT = """
local pending = redis.call('XPENDING', KEYS[1], ARGV[1], ARGV[2], ARGV[2], 1)
if #pending == 0 or pending[1][2] ~= ARGV[3] or pending[1][4] < 5 then return 0 end
local entry = redis.call('XRANGE', KEYS[1], ARGV[2], ARGV[2])
if #entry == 0 then return 0 end
redis.call('XADD', KEYS[2], 'MAXLEN', 1000, '*', 'source_id', ARGV[2],
           'failure', ARGV[4], 'deliveries', pending[1][4], unpack(entry[1][2]))
redis.call('EXPIRE', KEYS[2], 86400)
return redis.call('XACK', KEYS[1], ARGV[1], ARGV[2])
"""


def event_handler(event_type: str):
    """模块本地装饰器：将网关事件处理函数注册到不可变事件表。"""
    key = str(event_type or "").strip()
    if not key:
        raise ValueError("event_type 不能为空")

    def _decorator(fn: EventHandlerFn) -> EventHandlerFn:
        """将处理函数登记到事件表；键为空或重复注册时抛 ValueError。"""
        if key in _EVENT_REGISTRY:
            raise ValueError(f"重复注册网关事件处理器: {key}")
        _EVENT_REGISTRY[key] = fn
        return fn

    return _decorator


@event_handler("node.online")
def handle_node_online(node_uuid: str, payload: dict[str, Any]) -> None:
    """处理节点上线事件，委托给 presence 处理器。"""
    _handlers.handle_node_online(node_uuid, payload)


@event_handler("node.offline")
def handle_node_offline(node_uuid: str, payload: dict[str, Any]) -> None:
    """处理节点离线事件，委托给 presence 处理器。"""
    _handlers.handle_node_offline(node_uuid, payload)


@event_handler("node.inventory_reported")
def handle_node_inventory_reported(node_uuid: str, payload: dict[str, Any]) -> None:
    """处理节点资产上报事件，委托给 presence 处理器。"""
    _handlers.handle_node_inventory_reported(node_uuid, payload)


@event_handler("node.alarm.transition")
def handle_node_alarm_transition(node_uuid: str, payload: dict[str, Any]) -> None:
    """处理节点告警状态迁移事件，委托给 presence 处理器。"""
    _handlers.handle_node_alarm_transition(node_uuid, payload)


@event_handler("terminal.session_created")
def handle_terminal_session_created(node_uuid: str, payload: dict[str, Any]) -> None:
    """处理终端会话创建事件，委托给 presence 处理器。"""
    _handlers.handle_terminal_session_created(node_uuid, payload)


@event_handler("terminal.session_closed")
def handle_terminal_session_closed(node_uuid: str, payload: dict[str, Any]) -> None:
    """处理终端会话关闭事件，委托给 presence 处理器。"""
    _handlers.handle_terminal_session_closed(node_uuid, payload)


@event_handler("terminal.command_blocked")
def handle_terminal_command_blocked(node_uuid: str, payload: dict[str, Any]) -> None:
    """处理终端命令拦截事件，委托给 presence 处理器。"""
    _handlers.handle_terminal_command_blocked(node_uuid, payload)


@event_handler("node.async_event")
def handle_node_async_event(node_uuid: str, payload: dict[str, Any]) -> None:
    """处理节点异步事件：插件动作校验外层节点身份后派发，其余按解析 UUID 派发。"""
    outer_uuid = str(node_uuid or "").strip()
    if payload.get("payload_kind") == "plugin_node_action" or "plugin_node_action" in payload:
        if not outer_uuid or (payload.get("node_uuid") and str(payload.get("node_uuid")).casefold() != outer_uuid.casefold()):
            Log.warning("[GatewayAsync] rejected plugin event without verified outer node identity")
            return
        dispatch_async_node_event(outer_uuid, payload)
        return
    resolved_uuid = str(outer_uuid or payload.get("node_uuid") or "").strip()
    dispatch_async_node_event(resolved_uuid, payload)


GATEWAY_EVENT_HANDLERS: MappingProxyType[str, EventHandlerFn] = MappingProxyType(dict(_EVENT_REGISTRY))


def _decode_stream_fields(raw_fields: Mapping[Any, Any]) -> dict[str, str]:
    """将 Redis Stream 原始字段解码为 UTF-8 字符串字典。"""
    decoded: dict[str, str] = {}
    for k, v in raw_fields.items():
        ks = k.decode("utf-8", errors="replace") if isinstance(k, bytes) else str(k)
        vs = v.decode("utf-8", errors="replace") if isinstance(v, bytes) else str(v)
        decoded[ks] = vs
    return decoded


class GatewayEventsConsumer:
    """``sm:gateway:events`` Redis Stream Consumer Group 消费端。"""

    def __init__(
        self,
        *,
        stream_key: str = CACHE_STREAM_GATEWAY_EVENTS,
        group_name: str = CONSUMER_GROUP,
        consumer_name: str | None = None,
        redis_factory=None,
    ):
        """初始化 Stream 键、Consumer Group 名、消费者名与 Redis 工厂。"""
        self.stream_key = stream_key
        self.group_name = group_name
        self.consumer_name = consumer_name or f"{socket.gethostname()}-{os.getpid()}"
        self._redis_factory = redis_factory or (lambda: get_redis_client(write=True))
        self._group_ready = False
        self._stop_event = threading.Event()

    def stop(self) -> None:
        """置停止标志，通知消费循环退出。"""
        self._stop_event.set()

    def _ensure_group(self, client) -> None:
        """确保 Consumer Group 已创建（幂等，BUSYGROUP 视为已存在）。"""
        if self._group_ready:
            return
        try:
            client.xgroup_create(self.stream_key, self.group_name, id="0", mkstream=True)
        except Exception as exc:
            if "BUSYGROUP" not in str(exc):
                raise
        self._group_ready = True

    def process_entry(self, entry_id: Any, raw_fields: Mapping[Any, Any], client=None) -> bool:
        """处理单条 Stream 事件并在成功后 ``XACK``；返回是否已消费确认。"""
        fields = _decode_stream_fields(raw_fields)
        event_type = str(fields.get("event_type") or "").strip()
        node_uuid = str(fields.get("node_uuid") or "").strip()
        raw_payload = fields.get("payload") or "{}"
        try:
            payload = json.loads(raw_payload)
            if not isinstance(payload, dict):
                payload = {"value": payload}
        except (TypeError, ValueError) as exc:
            Log.warning(f"[GatewayEvents] 丢弃畸形 JSON 消息 id={entry_id}: {exc}")
            if client is not None:
                client.xack(self.stream_key, self.group_name, entry_id)
            return True

        if event_type == "node.inventory_reported":
            # JSON 载荷不能声明宿主流编号或外层网关。
            payload["_gateway_stream_id"] = entry_id.decode("ascii") if isinstance(entry_id,bytes) else str(entry_id)
            payload["_gateway_stream_gateway_id"] = fields.get("gateway_id")
        handler = GATEWAY_EVENT_HANDLERS.get(event_type)
        if handler is not None:
            handler(node_uuid, payload)
        else:
            Log.debug(f"[GatewayEvents] 忽略未注册事件类型 type={event_type!r} id={entry_id}")

        if client is not None:
            client.xack(self.stream_key, self.group_name, entry_id)
        return True

    def _reclaim_stale(self, client, *, count: int) -> int:
        """认领崩溃消费者遗留的 pending 消息并重放，避免事件永久卡住。"""
        try:
            result = client.xautoclaim(
                self.stream_key,
                self.group_name,
                self.consumer_name,
                min_idle_time=60_000,
                start_id="0-0",
                count=int(count),
            )
        except AttributeError:
            return 0
        except Exception as exc:
            Log.warning(f"[GatewayEvents] 认领 pending 消息失败，本轮跳过: {exc}")
            return 0
        if not isinstance(result, (tuple, list)) or len(result) < 2:
            return 0
        entries = result[1]
        if not isinstance(entries, (tuple, list)):
            return 0
        processed = 0
        for entry in entries:
            if not isinstance(entry, (tuple, list)) or len(entry) < 2:
                continue
            entry_id, raw_fields = entry[0], entry[1]
            try:
                self.process_entry(entry_id, raw_fields, client=client)
                processed += 1
            except Exception as exc:
                if isinstance(exc, (DataError, ValueError, TypeError, KeyError)):
                    try:
                        moved = client.eval(
                            _QUARANTINE_FAILED_EVENT, 2, self.stream_key, CACHE_STREAM_GATEWAY_FAILED,
                            self.group_name, entry_id, self.consumer_name, type(exc).__name__,
                        )
                        if moved == 1:
                            Log.error(f"[GatewayEvents] 事件连续处理失败，已转入死信流 id={entry_id} error={type(exc).__name__}")
                            continue
                    except Exception as retry_error:
                        Log.warning(f"[GatewayEvents] 死信转存失败 id={entry_id} error={type(retry_error).__name__}")
                Log.error(f"[GatewayEvents] 重放 pending 消息失败 id={entry_id} error={type(exc).__name__}")
        return processed

    def run_once(self, *, count: int = 100, block_ms: int = 1000) -> int:
        """认领遗留 pending 消息并读取一批新事件处理，返回本轮处理数。"""
        client = self._redis_factory()
        self._ensure_group(client)
        processed = self._reclaim_stale(client, count=count)
        batches = client.xreadgroup(
            self.group_name,
            self.consumer_name,
            {self.stream_key: ">"},
            count=int(count),
            block=int(block_ms),
        )
        if not batches:
            return processed
        for _stream, entries in batches:
            for entry_id, raw_fields in entries:
                try:
                    self.process_entry(entry_id, raw_fields, client=client)
                    processed += 1
                except Exception as exc:
                    Log.error(f"[GatewayEvents] 处理消息失败 id={entry_id} (暂不 ACK 待重试): {type(exc).__name__}")
        return processed

    def run(self, stop_event: threading.Event | None = None) -> None:
        """循环消费直到停止标志置位，异常时按退避重试。"""
        stop_flag = stop_event or self._stop_event
        backoff = 1.0
        Log.info(f"[GatewayEvents] Stream 消费者启动 stream={self.stream_key} consumer={self.consumer_name}")
        while not stop_flag.is_set():
            try:
                self.run_once(count=100, block_ms=1000)
                backoff = 1.0
            except Exception as exc:
                Log.warning(f"[GatewayEvents] 读取 Redis Stream 异常，{backoff:.1f}s 后重试: {exc}")
                stop_flag.wait(backoff)
                backoff = min(backoff * 2, 15.0)
        Log.info("[GatewayEvents] Stream 消费者已停止")
