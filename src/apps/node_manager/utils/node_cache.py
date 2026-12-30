"""Go Gateway 与 Django 共享的 Redis / 缓存读写与配置同步工具。

Go 网关直接通过原生 Redis 客户端写入原生 JSON（不带 Django 缓存前缀与 pickle）：
- ``NodeUsageData_<node_uuid>``：节点最新实时遥测 JSON（TTL 300s）
- ``sm:gw:route:<node_uuid>``：节点当前所在 Go 网关实例 Hash（含 ``internal_grpc_addr``）
- ``sm:node:alarm_rule:<node_uuid>``：节点告警规则 JSON（供 Go 网关边沿判定）
- ``sm:gw:init_config:<node_uuid>``：节点初始化配置 JSON（心跳/遥测间隔、命令策略、定时任务）
- ``sm:gw:config_stale:<node_uuid>``：配置过期标志（置为 ``"1"`` 后网关在下次心跳响应中通知节点拉取）

所有读取均优先走原生 Redis，同时保留对 ``django.core.cache`` 的回退兼容，确保在
单元测试使用 ``LocMemCache`` 或无真实 Redis 的环境中仍可稳定运行。
"""
from __future__ import annotations

import json
from typing import Any
from uuid import UUID

from asgiref.sync import async_to_sync
from django.apps import apps
from django.core.cache import cache

from src.util.cache_keys import (
    CACHE_KEY_NODE_USAGE,
    CACHE_PREFIX_CONFIG_STALE,
    CACHE_PREFIX_INIT_CONFIG,
    CACHE_PREFIX_NODE_ALARM_RULE,
    CACHE_PREFIX_NODE_ROUTE,
    CACHE_TTL_CONFIG_STALE,
    CACHE_TTL_INIT_CONFIG,
    CACHE_TTL_NODE_ALARM_RULE,
)
from src.util.logger import Log
from src.util.redis_client import get_redis_client


def _raw_redis():
    """获取原生 Redis 客户端；若当前后端为 LocMemCache 等非 Redis 后端则返回 None。"""
    try:
        return get_redis_client(write=True)
    except Exception:
        return None


def _decode_redis_value(raw: Any) -> Any:
    """把 Redis 返回的 bytes 解码为 str，其余类型原样返回。"""
    if isinstance(raw, bytes):
        return raw.decode("utf-8", errors="replace")
    return raw


def _parse_json_dict(raw: Any) -> dict[str, Any] | None:
    """把 bytes/str/dict 解析为 JSON 字典；非法输入返回 None。"""
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, (bytes, bytearray)):
        raw = raw.decode("utf-8", errors="replace")
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            return None
        try:
            parsed = json.loads(text)
        except (TypeError, ValueError):
            return None
        return parsed if isinstance(parsed, dict) else None
    return None


def get_node_usage(node_uuid: str) -> dict[str, Any] | None:
    """读取节点最新遥测快照（兼容 Go 原生 Redis JSON 与 Django cache）。"""
    normalized = str(node_uuid or "").strip()
    if not normalized:
        return None
    candidates = [f"{CACHE_KEY_NODE_USAGE}_{normalized}"]
    lower_key = f"{CACHE_KEY_NODE_USAGE}_{normalized.lower()}"
    if lower_key not in candidates:
        candidates.append(lower_key)

    client = _raw_redis()
    if client is not None:
        for key in candidates:
            try:
                raw = client.get(key)
            except Exception:
                raw = None
            parsed = _parse_json_dict(raw)
            if parsed is not None:
                return parsed

    for key in candidates:
        try:
            cached = cache.get(key)
        except Exception:
            cached = None
        parsed = _parse_json_dict(cached)
        if parsed is not None:
            return parsed
    return None


def get_node_usage_many(node_uuids) -> dict[str, dict[str, Any]]:
    candidates = {}
    for value in node_uuids:
        key = str(value or "").strip()
        if key:
            candidates[key] = tuple(dict.fromkeys((
                f"{CACHE_KEY_NODE_USAGE}_{key}", f"{CACHE_KEY_NODE_USAGE}_{key.lower()}",
            )))
    result = {}
    client = _raw_redis() if candidates else None
    ids = tuple(candidates)
    for offset in range(0, len(ids), 200):
        missing = ids[offset:offset + 200]
        for raw in (True, False):
            if not missing or (raw and client is None):
                continue
            keys = list(dict.fromkeys(k for node in missing for k in candidates[node]))
            try:
                values = dict(zip(keys, client.mget(keys))) if raw else cache.get_many(keys)
            except Exception:
                continue
            for node in missing:
                for key in candidates[node]:
                    parsed = _parse_json_dict(values.get(key))
                    if parsed is not None:
                        result[node] = parsed
                        break
            missing = tuple(node for node in missing if node not in result)
    return result


def delete_node_usage(node_uuid: str) -> None:
    """清理节点实时遥测缓存（原生 Redis + Django cache 双删）。"""
    normalized = str(node_uuid or "").strip()
    if not normalized:
        return
    keys = list(dict.fromkeys([
        f"{CACHE_KEY_NODE_USAGE}_{normalized}",
        f"{CACHE_KEY_NODE_USAGE}_{normalized.lower()}",
    ]))
    client = _raw_redis()
    if client is not None:
        try:
            client.delete(*keys)
        except Exception:
            pass
    for key in keys:
        try:
            cache.delete(key)
        except Exception:
            pass


def get_node_gateway_route(node_uuid: str) -> dict[str, str] | None:
    """从 Redis Hash ``sm:gw:route:<node_uuid>`` 读取目标节点路由信息。"""
    normalized = str(node_uuid or "").strip().lower()
    if not normalized:
        return None
    route_key = f"{CACHE_PREFIX_NODE_ROUTE}{normalized}"

    client = _raw_redis()
    if client is not None:
        try:
            raw_hash = client.hgetall(route_key)
        except Exception:
            raw_hash = None
        if isinstance(raw_hash, dict) and raw_hash:
            return {
                str(_decode_redis_value(k)): str(_decode_redis_value(v))
                for k, v in raw_hash.items()
            }

    try:
        cached = cache.get(route_key)
    except Exception:
        cached = None
    if isinstance(cached, dict) and cached:
        return {str(k): str(v) for k, v in cached.items()}
    return None


def is_node_gateway_online(node_uuid: str, *, persisted_online: bool | None = None) -> bool:
    """结合网关路由 Hash 与持久化在线状态判断节点是否在线。"""
    normalized = str(node_uuid or "").strip()
    if not normalized:
        return False
    try:
        UUID(normalized)
    except ValueError:
        return False
    route = get_node_gateway_route(normalized)
    if route and route.get("internal_grpc_addr"):
        return True
    if persisted_online is not None:
        return bool(persisted_online)
    from src.apps.node_manager.models import Node_BaseInfo

    return Node_BaseInfo.objects.filter(node__uuid=normalized, online=True).exists()


def build_alarm_rule_snapshot(node_uuid: str) -> dict[str, Any]:
    """根据 DB 中的告警规则与内存总量构造 Go 网关兼容的 ``AlarmRule`` JSON。"""
    from src.apps.node_manager.entity.alarm_setting import NETWORK_RATE_UNIT_DEFAULT
    from src.apps.node_manager.models import Node, Node_AlarmSetting, Node_BaseInfo

    node = Node.objects.filter(uuid=node_uuid).first()
    if node is None:
        return {
            "enable": False,
            "delay_seconds": 60,
            "consecutive_threshold": 1,
            "interval": 60,
            "cpu": {"enable": False, "threshold": 0},
            "memory": {"enable": False, "threshold": 0, "memory_total": 0},
            "network": {
                "enable": False,
                "send_threshold": 0,
                "send_threshold_unit": NETWORK_RATE_UNIT_DEFAULT,
                "receive_threshold": 0,
                "receive_threshold_unit": NETWORK_RATE_UNIT_DEFAULT,
            },
            "disk": [],
        }

    base_info = Node_BaseInfo.objects.filter(node=node).first()
    memory_total = int(base_info.memory_total or 0) if base_info and base_info.memory_total else 0
    alarm_setting = (
        Node_AlarmSetting.objects
        .select_related("network_rule")
        .prefetch_related("general_rules", "disk_used_rules__device")
        .filter(node=node)
        .first()
    )
    if alarm_setting is None:
        return {
            "enable": False,
            "delay_seconds": 60,
            "consecutive_threshold": 1,
            "interval": 60,
            "cpu": {"enable": False, "threshold": 0},
            "memory": {"enable": False, "threshold": 0, "memory_total": memory_total},
            "network": {
                "enable": False,
                "send_threshold": 0,
                "send_threshold_unit": NETWORK_RATE_UNIT_DEFAULT,
                "receive_threshold": 0,
                "receive_threshold_unit": NETWORK_RATE_UNIT_DEFAULT,
            },
            "disk": [],
        }

    general_rules = {rule.module: rule for rule in alarm_setting.general_rules.all()}
    cpu_rule = general_rules.get("CPU")
    memory_rule = general_rules.get("Memory")
    network_rule = alarm_setting.network_rule
    disk_rules = list(alarm_setting.disk_used_rules.all())
    return {
        "enable": bool(alarm_setting.enable),
        "delay_seconds": int(alarm_setting.delay_seconds or 0),
        "consecutive_threshold": 1,
        "interval": int(alarm_setting.interval or 60),
        "cpu": {
            "enable": bool(cpu_rule and cpu_rule.enable),
            "threshold": float(cpu_rule.threshold or 0) if cpu_rule and cpu_rule.threshold is not None else 0.0,
        },
        "memory": {
            "enable": bool(memory_rule and memory_rule.enable),
            "threshold": float(memory_rule.threshold or 0) if memory_rule and memory_rule.threshold is not None else 0.0,
            "memory_total": memory_total,
        },
        "network": {
            "enable": bool(network_rule and network_rule.enable),
            "send_threshold": float(network_rule.send_threshold or 0) if network_rule and network_rule.send_threshold is not None else 0.0,
            "send_threshold_unit": str(network_rule.send_threshold_unit or NETWORK_RATE_UNIT_DEFAULT) if network_rule else NETWORK_RATE_UNIT_DEFAULT,
            "receive_threshold": float(network_rule.receive_threshold or 0) if network_rule and network_rule.receive_threshold is not None else 0.0,
            "receive_threshold_unit": str(network_rule.receive_threshold_unit or NETWORK_RATE_UNIT_DEFAULT) if network_rule else NETWORK_RATE_UNIT_DEFAULT,
        },
        "disk": [
            {
                "device": str(item.device.device),
                "enable": bool(item.enable),
                "threshold": float(item.threshold or 0) if item.threshold is not None else 0.0,
            }
            for item in disk_rules
            if item.device_id and item.device
        ],
    }


def sync_node_alarm_rule_cache(node_uuid: str) -> dict[str, Any]:
    """刷新 ``sm:node:alarm_rule:<node_uuid>`` 供 Go 网关读取。"""
    normalized = str(node_uuid or "").strip().lower()
    snapshot = build_alarm_rule_snapshot(normalized)
    key = f"{CACHE_PREFIX_NODE_ALARM_RULE}{normalized}"
    serialized = json.dumps(snapshot, ensure_ascii=False, separators=(",", ":"))
    client = _raw_redis()
    if client is not None:
        try:
            client.set(key, serialized, ex=CACHE_TTL_NODE_ALARM_RULE)
            return snapshot
        except Exception as exc:
            Log.warning(f"写入告警规则原生 Redis 缓存失败 node={normalized}: {exc}")
    cache.set(key, serialized, timeout=CACHE_TTL_NODE_ALARM_RULE)
    return snapshot


def build_node_init_config_dict(node_uuid: str) -> dict[str, Any]:
    """构造 ``sm:gw:init_config:<node_uuid>`` 对应的节点初始化配置字典。"""
    from src.apps.group.group_task.api.group_task import by_node_uuid_get_task

    cfg = apps.get_app_config("setting").get_config()
    raw_tasks = async_to_sync(by_node_uuid_get_task)(node_uuid=str(node_uuid))
    tasks: list[dict[str, Any]] = []
    for task in raw_tasks or []:
        if not isinstance(task, dict):
            continue
        week = task.get("week") or []
        tasks.append({
            "uuid": str(task.get("uuid") or ""),
            "name": str(task.get("name") or ""),
            "type": str(task.get("type") or ""),
            "exec_path": str(task.get("exec_path") or ""),
            "shell": str(task.get("shell") or ""),
            "time": int(task.get("time") or 0),
            "week": [int(w) for w in week] if isinstance(week, (list, tuple)) else [],
            "exec_count": int(task.get("exec_count") or 0),
            "count": int(task.get("count") or 0),
        })

    return {
        "heartbeat_time": int(getattr(cfg.node, "heartbeat_time", 3000) or 3000),
        "upload_data_interval": int(getattr(cfg.node_usage, "upload_data_interval", 3) or 3),
        "command_policy": {
            "disable_command_list": str(getattr(cfg.terminal_audit, "disable_command_list", "") or ""),
            "warn_command_list": str(getattr(cfg.terminal_audit, "warn_command_list", "") or ""),
            "strict": False,
        },
        "tasks": tasks,
    }


def sync_node_init_config_cache(
    node_uuid: str,
    *,
    mark_stale: bool = True,
    push_rpc: bool = False,
) -> dict[str, Any]:
    """刷新 ``sm:gw:init_config:<node_uuid>``，并按需置 ``sm:gw:config_stale:<node_uuid>=1``。"""
    normalized = str(node_uuid or "").strip().lower()
    payload = build_node_init_config_dict(normalized)
    cfg_key = f"{CACHE_PREFIX_INIT_CONFIG}{normalized}"
    stale_key = f"{CACHE_PREFIX_CONFIG_STALE}{normalized}"
    serialized = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))

    client = _raw_redis()
    if client is not None:
        try:
            pipe = client.pipeline()
            pipe.set(cfg_key, serialized, ex=CACHE_TTL_INIT_CONFIG)
            if mark_stale:
                pipe.set(stale_key, "1", ex=CACHE_TTL_CONFIG_STALE)
            pipe.execute()
        except Exception as exc:
            Log.warning(f"写入节点 init_config 原生 Redis 缓存失败 node={normalized}: {exc}")
            cache.set(cfg_key, serialized, timeout=CACHE_TTL_INIT_CONFIG)
            if mark_stale:
                cache.set(stale_key, "1", timeout=CACHE_TTL_CONFIG_STALE)
    else:
        cache.set(cfg_key, serialized, timeout=CACHE_TTL_INIT_CONFIG)
        if mark_stale:
            cache.set(stale_key, "1", timeout=CACHE_TTL_CONFIG_STALE)

    if push_rpc:
        try:
            from src.apps.node_manager.rpc import default_lifecycle_control_rpc

            default_lifecycle_control_rpc.push_init_config(normalized, payload)
        except Exception as exc:
            Log.debug(f"主动推送 init_config 到节点跳过/失败 node={normalized}: {exc}")

    return payload


def sync_all_nodes_init_config(*, mark_stale: bool = True, push_rpc: bool = False) -> int:
    """刷新全部在线节点（及有路由的节点）的 init_config 缓存。"""
    from src.apps.node_manager.models import Node_BaseInfo

    uuids = [
        str(uid)
        for uid in Node_BaseInfo.objects.filter(online=True).values_list("node_id", flat=True)
    ]
    count = 0
    for uid in uuids:
        try:
            sync_node_init_config_cache(uid, mark_stale=mark_stale, push_rpc=push_rpc)
            count += 1
        except Exception as exc:
            Log.warning(f"刷新节点 {uid} init_config 失败: {exc}")
    return count


__all__ = [
    "build_alarm_rule_snapshot",
    "build_node_init_config_dict",
    "delete_node_usage",
    "get_node_gateway_route",
    "get_node_usage",
    "is_node_gateway_online",
    "sync_all_nodes_init_config",
    "sync_node_alarm_rule_cache",
    "sync_node_init_config_cache",
]
