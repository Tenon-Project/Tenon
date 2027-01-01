"""从网关当前连接代中原子读取限量加速器观测，不读取历史时序库。"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import unicodedata
from datetime import datetime, timedelta, timezone
from uuid import UUID

from django.core.exceptions import ImproperlyConfigured
from redis.exceptions import RedisError

from src.plugin_sdk.system.nodes import (
    NodeAcceleratorInventoryResponse, NodeAcceleratorInventorySnapshot, NodeAcceleratorObservation,
)
from src.util.cache_keys import CACHE_KEY_NODE_USAGE, CACHE_PREFIX_NODE_ROUTE
from src.util.redis_client import get_redis_client

MAX_BATCH_NODES = 64
MAX_SNAPSHOT_BYTES = 256 * 1024
MAX_BATCH_BYTES = 4 * 1024 * 1024
MAX_PROOF_BYTES = 1024
MAX_DEVICES = 128
_ROUTE_MAX_AGE = timedelta(seconds=120)
_SAMPLE_MAX_AGE = timedelta(seconds=300)
_FUTURE_TOLERANCE = timedelta(seconds=5)
_PROOF_PREFIX = "sm:gw:usage-generation:"
_NVIDIA_UUID = re.compile(r"GPU-[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
_HEX_DIGEST = re.compile(r"[0-9a-f]{64}")

# 每个节点的 route、raw、proof 在同一次 Lua 中取值。原始快照摘要和
# owner SHA256 由宿主在原子返回值上校验，Redis Lua 没有内置 SHA256。
_READ_SNAPSHOT = """
local now = redis.call('TIME')
local rows = {}
local total = 0
for i=1,#KEYS,3 do
  local route=redis.pcall('HMGET',KEYS[i],'gateway_id','conn_epoch','owner_token','connected_at','last_heartbeat_ms')
  local rttl=redis.call('PTTL',KEYS[i])
  local rawttl=redis.call('PTTL',KEYS[i+1])
  local proofttl=redis.call('PTTL',KEYS[i+2])
  local rawlen=redis.pcall('STRLEN',KEYS[i+1])
  local prooflen=redis.pcall('STRLEN',KEYS[i+2])
  local row={}
  if type(route)=='table' and not route.err and route[1] and route[2] and route[3]
     and route[4] and route[5] and rttl>0 and rawttl>0 and rawttl==proofttl
     and type(rawlen)=='number' and rawlen>0 and rawlen<=tonumber(ARGV[1])
     and type(prooflen)=='number' and prooflen>0 and prooflen<=tonumber(ARGV[3])
     and total+rawlen+prooflen<=tonumber(ARGV[2])
  then
    local proof=redis.call('GET',KEYS[i+2])
    local ok,decoded=pcall(cjson.decode,proof)
    if ok and type(decoded)=='table'
       and decoded.gateway_id==route[1] and decoded.conn_epoch==route[2] then
      local raw=redis.call('GET',KEYS[i+1])
      if raw then
        total=total+rawlen+prooflen
        row={route[1],route[2],route[3],route[4],route[5],proof,raw}
      end
    end
  end
  rows[#rows+1]=row
end
return {now,rows}
"""


def _unknown(node_id):
    return NodeAcceleratorInventorySnapshot(node_id=node_id, status="unknown", observed_at="", devices=())


def _bounded_text(value, *, maximum, allow_empty=False):
    if type(value) is not str or len(value) > maximum or value != value.strip():
        raise ValueError("invalid accelerator text")
    if not value and not allow_empty:
        raise ValueError("empty accelerator text")
    if any(unicodedata.category(ch).startswith("C") for ch in value):
        raise ValueError("invalid accelerator text")
    value.encode("utf-8")
    return value


def _bytes_value(value):
    if isinstance(value, bytes):
        return value
    if isinstance(value, str):
        return value.encode("utf-8")
    raise ValueError("invalid gateway snapshot bytes")


def _parse_ms(value):
    return datetime.fromtimestamp(int(value) / 1000, tz=timezone.utc)


def _parse_snapshot(node_id, row, now):
    if type(row) not in (list, tuple) or len(row) != 7:
        return _unknown(node_id)
    try:
        gateway_id, epoch, owner = (value.decode("utf-8") if isinstance(value, bytes) else value for value in row[:3])
        if not all(type(value) is str and 0 < len(value) <= 256 for value in (gateway_id, epoch, owner)):
            return _unknown(node_id)
        connected, heartbeat = _parse_ms(row[3]), _parse_ms(row[4])
        if heartbeat < connected or heartbeat > now + _FUTURE_TOLERANCE or now-heartbeat > _ROUTE_MAX_AGE:
            return _unknown(node_id)
        proof_bytes, raw = _bytes_value(row[5]), _bytes_value(row[6])
        if len(proof_bytes)>MAX_PROOF_BYTES or len(raw)>MAX_SNAPSHOT_BYTES:
            return _unknown(node_id)
        proof=json.loads(proof_bytes)
        if type(proof) is not dict or set(proof)!={"gateway_id","conn_epoch","owner_token_sha256","snapshot_sha256"}:
            return _unknown(node_id)
        if proof["gateway_id"] != gateway_id or proof["conn_epoch"] != epoch:
            return _unknown(node_id)
        for field, exact in (("owner_token_sha256",owner.encode()),("snapshot_sha256",raw)):
            digest=proof[field]
            if type(digest) is not str or not _HEX_DIGEST.fullmatch(digest):
                return _unknown(node_id)
            if not hmac.compare_digest(digest,hashlib.sha256(exact).hexdigest()):
                return _unknown(node_id)
        parsed=json.loads(raw)
        if type(parsed) is not dict:
            return _unknown(node_id)
        stamp=parsed.get("timestamp")
        if type(stamp) is not str or len(stamp)>64:
            return _unknown(node_id)
        observed=datetime.fromisoformat(stamp.replace("Z","+00:00"))
        if observed.tzinfo is None or not max(connected,now-_SAMPLE_MAX_AGE)<=observed<=now+_FUTURE_TOLERANCE:
            return _unknown(node_id)
        accelerators=parsed.get("accelerators")
        # 遥测没有完整性标记，空列表不能解释为无加速器。
        if type(accelerators) is not list or not 0<len(accelerators)<=MAX_DEVICES:
            return _unknown(node_id)
        devices=[]
        ids=set()
        slots=set()
        for item in accelerators:
            if type(item) is not dict:
                return _unknown(node_id)
            accelerator_id=_bounded_text(item.get("id"),maximum=128)
            kind=_bounded_text(item.get("type"),maximum=32)
            vendor=_bounded_text(item.get("vendor"),maximum=32)
            if kind not in {"GPU","NPU","DCU","MPS"}:
                return _unknown(node_id)
            model=_bounded_text(item.get("name",""),maximum=128,allow_empty=True) or None
            index=item.get("index")
            if index is not None and (type(index) is not int or not 0<=index<=65_535):
                return _unknown(node_id)
            if accelerator_id.casefold() in ids:
                return _unknown(node_id)
            ids.add(accelerator_id.casefold())
            if index is not None:
                slot=(vendor.casefold(),kind,index)
                if slot in slots:
                    return _unknown(node_id)
                slots.add(slot)
            memory=item.get("memory")
            if memory is not None and type(memory) is not dict:
                return _unknown(node_id)
            total=(memory or {}).get("total")
            if total is not None and (type(total) is not int or not 0<=total<=2**63-1):
                return _unknown(node_id)
            identity_kind = (
                "uuid" if vendor.casefold()=="nvidia" and _NVIDIA_UUID.fullmatch(accelerator_id)
                else "index_alias" if index is not None and accelerator_id==f"{vendor}_{kind}_{index}"
                else "reported_id"
            )
            devices.append(NodeAcceleratorObservation(
                accelerator_id,identity_kind,kind,vendor,model,index,total or None,
            ))
        return NodeAcceleratorInventorySnapshot(node_id,"observed_partial",observed.isoformat(),tuple(devices))
    except (ValueError,TypeError,KeyError,OverflowError,OSError,UnicodeError,RecursionError):
        return _unknown(node_id)


def read_realtime_accelerators(node_ids: tuple[str,...]) -> NodeAcceleratorInventoryResponse:
    """仅读取请求集合中已确认在线节点；未知证据不推断离线。"""
    if type(node_ids) is not tuple or not 1<=len(node_ids)<=MAX_BATCH_NODES:
        raise ValueError("实时加速器清单仅接受1至64个节点")
    if any(type(node_id) is not str or str(UUID(node_id)) != node_id for node_id in node_ids):
        raise ValueError("节点UUID无效")
    if len(set(node_ids))!=len(node_ids):
        raise ValueError("节点UUID重复")
    from src.apps.node_manager.models import Node_BaseInfo
    online=set(str(value) for value in Node_BaseInfo.objects.filter(
        node_id__in=node_ids,online=True).values_list("node_id",flat=True))
    targets=[node_id for node_id in node_ids if node_id in online]
    result={}
    if targets:
        keys=[key for node_id in targets for key in (
            CACHE_PREFIX_NODE_ROUTE+node_id,f"{CACHE_KEY_NODE_USAGE}_{node_id}",_PROOF_PREFIX+node_id)]
        try:
            redis=get_redis_client(write=True)
            clock,rows=redis.eval(_READ_SNAPSHOT,len(keys),*keys,MAX_SNAPSHOT_BYTES,MAX_BATCH_BYTES,MAX_PROOF_BYTES)
            now=datetime.fromtimestamp(int(clock[0])+int(clock[1])/1_000_000,tz=timezone.utc)
            if type(rows) in (list,tuple) and len(rows)==len(targets):
                result={node_id:_parse_snapshot(node_id,row,now) for node_id,row in zip(targets,rows)}
        except (RedisError,ImproperlyConfigured,ValueError,TypeError,OverflowError,OSError):
            pass
    return NodeAcceleratorInventoryResponse(tuple(result.get(node_id,_unknown(node_id)) for node_id in node_ids))
