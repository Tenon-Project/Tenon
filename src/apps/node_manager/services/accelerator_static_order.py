"""按受信网关流条目和当前连接校验静态加速器清单。"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from uuid import UUID

from django.db import transaction

from src.util.cache_keys import CACHE_PREFIX_NODE_ROUTE
from src.util.redis_client import get_redis_client

_STREAM_ID=re.compile(r"(0|[1-9][0-9]{0,19})-(0|[1-9][0-9]{0,19})")
_HEX_SHA=re.compile(r"[0-9a-f]{64}")
_MAX_EVENT_AGE_MS=300_000
_WATERMARK_TTL=7*24*3600
_WATERMARK_PREFIX="sm:gw:accelerator-static-watermark:"


def stream_order(value):
    match=_STREAM_ID.fullmatch(value) if type(value) is str else None
    if not match:
        raise ValueError("静态加速器事件流编号无效")
    return tuple(int(part) for part in match.groups())


def static_task_payload(node_uuid, accelerators, payload):
    """仅由网关流消费者注入的外层编号用于任务幂等。"""
    stream_id=payload.get("_gateway_stream_id")
    outer_gateway=payload.get("_gateway_stream_gateway_id")
    stream_order(stream_id)
    if type(outer_gateway) is not str or not 0<len(outer_gateway)<=256:
        raise ValueError("静态加速器事件网关无效")
    result={"node_uuid":node_uuid,"accelerators":accelerators,"stream_id":stream_id,
            "stream_gateway_id":outer_gateway}
    proof={key:payload[key] for key in ("gateway_id","conn_epoch","owner_token_sha256") if key in payload}
    if proof:
        if (set(proof)!={"gateway_id","conn_epoch","owner_token_sha256"} or proof["gateway_id"]!=outer_gateway
                or type(proof["conn_epoch"]) is not str or not 0<len(proof["conn_epoch"])<=256
                or type(proof["owner_token_sha256"]) is not str or not _HEX_SHA.fullmatch(proof["owner_token_sha256"])):
            raise ValueError("静态加速器事件连接证明无效")
        result["proof"]=proof
    digest=hashlib.sha256(json.dumps(accelerators,ensure_ascii=True,sort_keys=True,
                                     separators=(",",":")).encode()).hexdigest()
    return result,f"node-accelerator-inventory:{node_uuid}:{stream_id}:{digest}"


def _current_mode(redis,node_uuid,payload):
    """读取当前 route，缺连接代的旧网关仅可发布安全增量。"""
    route_key=CACHE_PREFIX_NODE_ROUTE+node_uuid
    clock,route,ttl=redis.eval("""
      return {redis.call('TIME'),redis.call('HMGET',KEYS[1],'gateway_id','conn_epoch','owner_token','connected_at','last_heartbeat_ms'),redis.call('PTTL',KEYS[1])}
    """,1,route_key)
    if ttl<=0 or len(route)!=5 or not all(route):
        return None
    gateway,epoch,owner,connected,heartbeat=(v.decode() if isinstance(v,bytes) else v for v in route)
    now=int(clock[0])*1000+int(clock[1])//1000
    event=stream_order(payload["stream_id"])[0]
    connected,heartbeat=int(connected),int(heartbeat)
    if (gateway!=payload["stream_gateway_id"] or not connected<=event<=now+5000
            or now-event>_MAX_EVENT_AGE_MS or not connected<=heartbeat<=now+5000 or now-heartbeat>120000):
        return None
    if "proof" not in payload:
        return "legacy_partial"
    proof=payload["proof"]
    if (type(proof) is not dict or proof.get("gateway_id")!=gateway or proof.get("conn_epoch")!=epoch
            or type(proof.get("owner_token_sha256")) is not str):
        return None
    if not hmac.compare_digest(proof["owner_token_sha256"],hashlib.sha256(owner.encode()).hexdigest()):
        return None
    return "current_partial"


def publish_ordered_static_inventory(payload):
    """串行处理同节点流事件。失败不前移水位；旧流不得覆盖已消费新流。"""
    node_uuid=payload.get("node_uuid")
    accelerators=payload.get("accelerators")
    try:
        if type(node_uuid) is not str or str(UUID(node_uuid))!=node_uuid or type(accelerators) is not list:
            raise ValueError
        order=stream_order(payload.get("stream_id"))
    except (ValueError,TypeError):
        return {"published":False,"reason":"missing_or_invalid_stream"}
    from src.apps.node_manager.models import Node,Node_BaseInfo
    from src.apps.plugin.core.event_bus import EventBus
    redis=get_redis_client(write=True)
    watermark=_WATERMARK_PREFIX+node_uuid
    with transaction.atomic():
        node=Node.objects.select_for_update().filter(uuid=node_uuid).first()
        if node is None or not Node_BaseInfo.objects.filter(node_id=node_uuid,online=True).exists():
            return {"published":False,"reason":"unknown_or_offline"}
        previous=redis.get(watermark)
        if previous is not None:
            previous=previous.decode() if isinstance(previous,bytes) else previous
            if order<=stream_order(previous):
                return {"published":False,"reason":"duplicate_or_older"}
        mode=_current_mode(redis,node_uuid,payload)
        if mode is None:
            return {"published":False,"reason":"stale_or_replaced_connection"}
        bus=EventBus()
        if not bus.get_subscribers("node.accelerator_inventory.updated"):
            raise RuntimeError("静态加速器清单订阅者未就绪")
        # 外层 PG 事务只有节点行锁，无业务写入。同步订阅者在独立
        # PG 连接提交库存后，才前移 Redis 水位；发布失败不前移。
        bus.publish_sync_strict("node.accelerator_inventory.updated",
            {"node_uuid":node_uuid,"accelerators":accelerators,"static_mode":mode})
        redis.set(watermark,payload["stream_id"],ex=_WATERMARK_TTL)
    return {"published":True,"node_uuid":node_uuid,"accelerator_count":len(accelerators),"mode":mode}
