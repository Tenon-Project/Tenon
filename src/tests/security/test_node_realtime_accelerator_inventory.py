"""真实 PostgreSQL/Redis 下的受权实时加速器读取以及静态流排序。"""
import hashlib
import json
import time
from dataclasses import replace
from datetime import datetime, timezone, timedelta
from uuid import uuid4

import pytest

from src.apps.core.plugin_services.contracts import PluginInvocationIdentity, SystemOperationGrant
from src.apps.core.plugin_services.dispatcher import SystemServiceDispatcher
from src.apps.core.plugin_services.registry import SystemServiceRegistry
from src.apps.node_manager.models import Node,Node_BaseInfo
from src.apps.node_manager.plugin_services import NODES_PLUGIN_SERVICE
from src.apps.node_manager.services.accelerator_realtime import read_realtime_accelerators
from src.plugin_sdk.errors import PluginPermissionError
from src.plugin_sdk.system.nodes import NodeAcceleratorInventoryRequest
from src.util.cache_keys import CACHE_PREFIX_NODE_ROUTE,CACHE_KEY_NODE_USAGE
from src.util.redis_client import get_redis_client

pytestmark=[pytest.mark.security,pytest.mark.django_db(transaction=True)]
GPU="GPU-8fa1da64-201d-62cb-2dc5-cd1d5ceca4e8"


def make_node(i):
    node=Node.objects.create(name=f"realtime-{i}",token_hash=str(uuid4()),token_salt=str(uuid4()))
    Node_BaseInfo.objects.create(node=node,online=True)
    return str(node.uuid)


def seed(redis,uid,*,mode="normal"):
    now=datetime.now(timezone.utc)
    epoch="new" if mode=="old_epoch" else "epoch"
    owner="changed" if mode=="old_owner" else "owner"
    route=CACHE_PREFIX_NODE_ROUTE+uid
    key=f"{CACHE_KEY_NODE_USAGE}_{uid}"
    proof="sm:gw:usage-generation:"+uid
    redis.hset(route,mapping={"gateway_id":"gateway","conn_epoch":epoch,"owner_token":owner,
        "connected_at":int((now-timedelta(seconds=120)).timestamp()*1000),
        "last_heartbeat_ms":int(now.timestamp()*1000)})
    redis.expire(route,300)
    raw=json.dumps({"timestamp":(now-timedelta(seconds=400) if mode=="stale" else now).isoformat(),
        "accelerators":[] if mode=="empty" else [
            {"id":GPU,"type":"GPU","vendor":"NVIDIA","name":"Tesla P4","index":0,"memory":{"total":8*1024**3}},
            {"id":"amd-unique","type":"GPU","vendor":"AMD","name":"AMD","index":0,"memory":{"total":0}}],
        "other_hardware":{"serial":"do not expose"}})
    signed=json.dumps({"gateway_id":"gateway","conn_epoch":"epoch","owner_token_sha256":hashlib.sha256(b"owner").hexdigest(),
         "snapshot_sha256":hashlib.sha256(raw.encode()).hexdigest()})
    if mode=="raw_tampered": raw=raw.replace("Tesla P4","Tampered")
    if mode=="oversize": raw="x"*(256*1024+1)
    pipe=redis.pipeline(transaction=True)
    pipe.set(key,raw,px=300000)
    if mode!="missing_proof": pipe.set(proof,signed,px=300000)
    pipe.execute()


@pytest.fixture
def fixture():
    redis=get_redis_client(write=True)
    assert redis.info("server")["redis_version"].startswith("7.2.")
    node=make_node(uuid4());seed(redis,node)
    return redis,node


def test_authorized_exact_snapshot(fixture):
    redis,uid=fixture
    dispatcher=SystemServiceDispatcher(SystemServiceRegistry((NODES_PLUGIN_SERVICE,)))
    identity=PluginInvocationIdentity("training-core",None,(),"realtime-inventory","worker")
    grants=(SystemOperationGrant("nodes","inventory.accelerators.read","trusted realtime"),)
    def call(who=identity,permit=grants):
        return dispatcher.dispatch(who,permit,"nodes","inventory.accelerators.read",NodeAcceleratorInventoryRequest((uid,)))
    row=call().nodes[0]
    assert row.status=="observed_partial" and row.devices[0].accelerator_id==GPU
    assert row.devices[1].total_memory_bytes is None
    assert "owner_token" not in repr(row) and "other_hardware" not in repr(row)
    for who,permit in [(identity,()),(replace(identity,source="http"),grants),(replace(identity,final_user_id=1),grants)]:
        with pytest.raises(PluginPermissionError):call(who,permit)


@pytest.mark.parametrize("mode",["missing_proof","old_epoch","old_owner","raw_tampered","stale","empty","oversize","offline"])
def test_unknown_never_is_empty_inventory(fixture,mode):
    redis,uid=fixture
    redis.delete("sm:gw:usage-generation:"+uid)
    seed(redis,uid,mode=mode)
    if mode=="offline":Node_BaseInfo.objects.filter(node_id=uid).update(online=False)
    row=read_realtime_accelerators((uid,)).nodes[0]
    assert row.status=="unknown" and not row.devices and not row.observed_at


def test_300_nodes_5_real_redis_batches(fixture):
    redis,_=fixture
    nodes=tuple(make_node(i) for i in range(300))
    for uid in nodes:seed(redis,uid)
    elapsed=[]
    for _ in range(5):
        t=time.perf_counter()
        result=tuple(row for start in range(0,len(nodes),64) for row in read_realtime_accelerators(nodes[start:start+64]).nodes)
        elapsed.append(1000*(time.perf_counter()-t))
        assert tuple(row.node_id for row in result)==nodes
        assert all(row.status=="observed_partial" and len(row.devices)==2 for row in result)
    print("300-node host read milliseconds:",sorted(round(v,2) for v in elapsed))
    for batch in ((nodes[0],nodes[0]),nodes[:65],("not-uuid",)):
        with pytest.raises(ValueError):read_realtime_accelerators(batch)


def test_ordered_static_proof_and_legacy(fixture,monkeypatch):
    from src.apps.node_manager.services.accelerator_static_order import static_task_payload,publish_ordered_static_inventory
    from src.apps.plugin.core.event_bus import EventBus
    redis,uid=fixture;events=[]
    monkeypatch.setattr(EventBus,"get_subscribers",lambda *_:[{}])
    monkeypatch.setattr(EventBus,"publish_sync_strict",lambda *args:events.append(args[2]))
    now=int(time.time()*1000)-10
    stream_data={"_gateway_stream_gateway_id":"gateway","gateway_id":"gateway","conn_epoch":"epoch",
        "owner_token_sha256":hashlib.sha256(b"owner").hexdigest()}
    def task(seq,content,proof=True):
        source=stream_data if proof else {"_gateway_stream_gateway_id":"gateway"}
        return static_task_payload(uid,[{"name":content}],{**source,"_gateway_stream_id":f"{now}-{seq}"})
    a,ka=task(1,"A");b,kb=task(2,"B");a2,ka2=task(3,"A")
    assert len({ka,kb,ka2})==3
    assert publish_ordered_static_inventory(a)["published"]
    assert publish_ordered_static_inventory(b)["published"]
    assert publish_ordered_static_inventory(a2)["published"]
    assert not publish_ordered_static_inventory(b)["published"]
    assert [event["accelerators"][0]["name"] for event in events]==["A","B","A"]
    assert all(event["static_mode"]=="current_partial" for event in events)
    old,_=task(4,"old");redis.hset(CACHE_PREFIX_NODE_ROUTE+uid,"conn_epoch","replacement")
    assert not publish_ordered_static_inventory(old)["published"]
    legacy,_=task(5,"legacy",proof=False)
    assert publish_ordered_static_inventory(legacy)["mode"]=="legacy_partial"
    assert events[-1]["static_mode"]=="legacy_partial"
