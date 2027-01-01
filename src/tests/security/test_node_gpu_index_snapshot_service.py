"""受权节点 GPU 索引服务的真实 host dispatcher 与数据库范围回归。"""
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest

from src.apps.core.plugin_services.contracts import PluginInvocationIdentity, SystemOperationGrant
from src.apps.core.plugin_services.dispatcher import SystemServiceDispatcher
from src.apps.core.plugin_services.registry import SystemServiceRegistry
from src.apps.node_manager.models import Node, Node_BaseInfo, NodeGpuHealthSnapshot
from src.apps.node_manager.plugin_services import NODES_PLUGIN_SERVICE
from src.plugin_sdk.errors import PluginPermissionError
from src.plugin_sdk.system.nodes import NodeGpuIndexRequest

pytestmark = [pytest.mark.security, pytest.mark.django_db]
GPU_A = "GPU-8fa1da64-201d-62cb-2dc5-cd1d5ceca4e8"
GPU_B = "GPU-42ca1d1b-a063-f498-b334-3ed8b138d4ce"


@pytest.fixture
def fixture(monkeypatch):
    from src.apps.node_manager.utils import node_cache
    now = datetime.now(timezone.utc)
    node = Node.objects.create(
        name="gpu-index-fixture", token_hash=str(uuid4()), token_salt=str(uuid4()),
        protocol_version=26, capabilities=["gpu_health_collect"], safe_flags={"gpu_health_collect":True},
    )
    Node_BaseInfo.objects.create(node=node, online=True, boot_time=now-timedelta(hours=1))
    route = {"internal_grpc_addr": "test", "gateway_id":"gw", "conn_epoch":"epoch", "owner_token":"owner",
             "connected_at": str(int((now-timedelta(minutes=2)).timestamp()*1000)),
             "last_heartbeat_ms":str(int(now.timestamp()*1000))}
    usage = {"timestamp":now.isoformat(), "accelerators":[
        {"id":GPU_A,"vendor":"NVIDIA","type":"GPU","index":0},
        {"id":GPU_B,"vendor":"NVIDIA","type":"GPU","index":2},
    ]}
    monkeypatch.setattr(node_cache,"get_node_gateway_route",lambda uid: route if uid==str(node.uuid) else None)
    monkeypatch.setattr(node_cache,"get_node_usage",lambda uid: usage if uid==str(node.uuid) else None)
    dispatcher=SystemServiceDispatcher(SystemServiceRegistry((NODES_PLUGIN_SERVICE,)))
    identity=PluginInvocationIdentity("training-core",None,(),"gpu-index","worker")
    grant=(SystemOperationGrant("nodes","inventory.gpu_indices.read","trusted index"),)
    return node, now, route, usage, dispatcher, identity, grant


def dispatch(f, identity=None, grants=None, node=None):
    original, _, _, _, dispatcher, trusted, approved = f
    return dispatcher.dispatch(identity or trusted, approved if grants is None else grants,
                               "nodes","inventory.gpu_indices.read",NodeGpuIndexRequest(str(node or original.uuid)))


def add_health(node, *, other_index=2):
    return NodeGpuHealthSnapshot.objects.create(
        node=node, request_id=uuid4(), content_sha256="a"*64,
        report={"supported":True,"source":"nvidia-smi","devices":[
            {"gpu_uuid":GPU_A,"gpu_index":0}, {"gpu_uuid":GPU_B,"gpu_index":other_index},
        ]})


def test_read_only_current_node_gpu_index_snapshot(fixture):
    add_health(fixture[0])
    result=dispatch(fixture)
    assert result.node_id==str(fixture[0].uuid)
    assert [(item.accelerator_id,item.index) for item in result.devices]==[(GPU_A,0),(GPU_B,2)]


@pytest.mark.parametrize("mode",["missing_grant","http","user","event"])
def test_reject_unapproved_or_non_background_identity(fixture,mode):
    from dataclasses import replace
    identity=fixture[5]
    grants=fixture[6]
    if mode=="missing_grant":
        grants=()
    elif mode=="http":
        identity=replace(identity,source="http")
    elif mode=="user":
        identity=replace(identity,final_user_id=999)
    else:
        identity=replace(identity,source="event")
    with pytest.raises(PluginPermissionError):
        dispatch(fixture,identity,grants)


@pytest.mark.parametrize("mode",["stale","future","before_connection","duplicate_id","duplicate_index","bad_index","offline","missing_route","wrong_node","before_boot","route_changed","old_heartbeat","owner_changed","health_flag_disabled","no_health_capability"])
def test_reject_inconsistent_or_stale_gpu_snapshot(fixture,monkeypatch,mode):
    from src.apps.node_manager.utils import node_cache
    node,now,route,usage,*_=fixture
    if mode not in {"stale","future","before_connection"}:
        add_health(node)
    if mode=="stale":
        usage["timestamp"]=(now-timedelta(minutes=6)).isoformat()
    elif mode=="future":
        usage["timestamp"]=(now+timedelta(minutes=1)).isoformat()
    elif mode=="before_connection":
        usage["timestamp"]=(now-timedelta(minutes=3)).isoformat()
    elif mode=="duplicate_id":
        usage["accelerators"][1]["id"]=GPU_A
    elif mode=="duplicate_index":
        usage["accelerators"][1]["index"]=0
    elif mode=="bad_index":
        usage["accelerators"][1]["index"]=True
    elif mode=="offline":
        Node_BaseInfo.objects.filter(node=node).update(online=False)
    elif mode=="missing_route":
        route.clear()
    elif mode=="wrong_node":
        assert not dispatch(fixture,node=uuid4()).devices
        return
    elif mode=="before_boot":
        Node_BaseInfo.objects.filter(node=node).update(boot_time=now+timedelta(seconds=1))
    elif mode=="route_changed":
        calls=iter((route,{**route,"conn_epoch":"replacement"}))
        monkeypatch.setattr(node_cache,"get_node_gateway_route",lambda _uid: next(calls))
    elif mode=="old_heartbeat":
        route["last_heartbeat_ms"]=str(int((now-timedelta(minutes=2)).timestamp()*1000))
    elif mode=="owner_changed":
        calls=iter((route,{**route,"owner_token":"replacement"}))
        monkeypatch.setattr(node_cache,"get_node_gateway_route",lambda _uid: next(calls))
    elif mode=="health_flag_disabled":
        Node.objects.filter(uuid=node.uuid).update(safe_flags={"gpu_health_collect": False})
    elif mode=="no_health_capability":
        Node.objects.filter(uuid=node.uuid).update(capabilities=[])
    assert not dispatch(fixture).devices


def test_mig_and_non_nvidia_never_returned(fixture):
    add_health(fixture[0])
    usage=fixture[3]
    usage["accelerators"].extend([
        {"id":"MIG-7e645b","vendor":"NVIDIA","type":"GPU","index":5},
        {"id":GPU_A,"vendor":"AMD","type":"GPU","index":7},
    ])
    assert [(item.accelerator_id,item.index) for item in dispatch(fixture).devices]==[(GPU_A,0),(GPU_B,2)]


def test_current_typed_health_snapshot_is_independent_fallback(fixture):
    node,_,_,usage,*_=fixture
    usage.clear()
    NodeGpuHealthSnapshot.objects.create(node=node,request_id=uuid4(),content_sha256="a"*64,
        report={"supported":True,"source":"nvidia-smi","devices":[{"gpu_uuid":GPU_A,"gpu_index":0}]})
    assert [(item.accelerator_id,item.index) for item in dispatch(fixture).devices]==[(GPU_A,0)]
    # 健康数据必须属于当前连接代，陈旧健康数据也不接受。
    NodeGpuHealthSnapshot.objects.filter(node=node).update(collected_at=fixture[1]-timedelta(minutes=3))
    assert not dispatch(fixture).devices


def test_unbound_redis_sample_must_be_corroborated_by_current_typed_health(fixture):
    assert not dispatch(fixture).devices
    add_health(fixture[0], other_index=3)
    assert not dispatch(fixture).devices
    NodeGpuHealthSnapshot.objects.filter(node=fixture[0]).update(
        report={"supported":True,"source":"nvidia-smi","devices":[
            {"gpu_uuid":GPU_A,"gpu_index":0},{"gpu_uuid":GPU_B,"gpu_index":2}]})
    assert len(dispatch(fixture).devices)==2


def test_real_capability_gateway_enforces_exact_grant_and_trusted_actor(fixture,monkeypatch):
    from types import SimpleNamespace
    from src.apps.core.modules import registry as module_registry
    from src.apps.plugin.core.invocation import create_invocation_context, InvocationContextManager
    from src.apps.plugin.core.sdk_adapter import PluginCapabilityGateway
    add_health(fixture[0])
    registry=SystemServiceRegistry((NODES_PLUGIN_SERVICE,))
    monkeypatch.setattr(module_registry,"default_module_registry",SimpleNamespace(plugin_service_registry=lambda:registry))
    capability=SimpleNamespace(system_operations=fixture[6])
    gateway=PluginCapabilityGateway(SimpleNamespace(plugin_id="training-core",context=SimpleNamespace(capability_set=capability)),{"api_version":2})
    request=NodeGpuIndexRequest(str(fixture[0].uuid))
    worker=create_invocation_context(caller_plugin_id="system",target_plugin_id="training-core",
        capability="plugin.worker",callable_name="test",actor_user_id=None)
    with InvocationContextManager(worker):
        assert len(gateway.call_system("nodes","inventory.gpu_indices.read",request).devices)==2
        capability.system_operations=()
        with pytest.raises(PluginPermissionError):
            gateway.call_system("nodes","inventory.gpu_indices.read",request)
    capability.system_operations=fixture[6]
    user=create_invocation_context(caller_plugin_id="system",target_plugin_id="training-core",
        capability="plugin.route",callable_name="test",actor_user_id=999)
    with InvocationContextManager(user), pytest.raises(PluginPermissionError):
        gateway.call_system("nodes","inventory.gpu_indices.read",request)


def _approve_collect():
    from src.apps.plugin.models import Plugin
    return Plugin.objects.create(name="training-core", status="enabled", api_version=1, validation_status="valid",
        manifest={"api_version":2,"system_services":{"nodes":[{"operation":"inventory.gpu_indices.collect","purpose":"test"}]}},
        approved_permissions=["system:nodes:inventory.gpu_indices.collect"])


def _collect_dispatch(f, *, grants=None, identity=None):
    from src.apps.core.plugin_services.contracts import SystemOperationGrant
    return f[4].dispatch(identity or f[5], (SystemOperationGrant("nodes","inventory.gpu_indices.collect","test"),)
        if grants is None else grants, "nodes","inventory.gpu_indices.collect",NodeGpuIndexRequest(str(f[0].uuid)))


def _valid_response(request_id):
    return {"request_id":request_id,"ok":True,"result":{
        "supported":True,"source":"nvidia-smi","driver_version":"580.126.09","topology":None,
        "devices":[{"gpu_uuid":GPU_A,"gpu_index":0,"name":"Tesla P4"},
                   {"gpu_uuid":GPU_B,"gpu_index":2,"name":"Tesla V100"}]}}


@pytest.mark.parametrize("mode",["ok","bad_request_id","malformed","wrong_epoch","revoked","duplicate","expired","missing_lease"])
def test_collect_background_worker_is_scoped_and_cached(fixture,monkeypatch,mode):
    from django.core.cache import cache
    from src.apps.workers.task_queue import TaskQueue, get_handler
    from src.apps.node_manager.rpc.diagnostics import default_diagnostics_rpc
    from src.plugin_sdk.errors import PluginConflictError
    from src.util.cache_keys import CACHE_PREFIX_NODE_GPU_INDEX_PENDING
    cache.clear()
    plugin=_approve_collect()
    enqueued=[]
    calls=[]
    monkeypatch.setattr(TaskQueue,"enqueue",lambda **kwargs:enqueued.append(kwargs) or "queued")
    def rpc(node_id,*,request_id):
        assert node_id==str(fixture[0].uuid)
        calls.append(request_id)
        response=_valid_response(request_id)
        if mode=="bad_request_id":
            response["request_id"]=str(uuid4())
        elif mode=="malformed":
            response["result"]["devices"][1]["gpu_index"]=0
        elif mode=="wrong_epoch":
            fixture[2]["conn_epoch"]="new-route"
        return response
    monkeypatch.setattr(default_diagnostics_rpc,"collect_gpu_health",rpc)
    with pytest.raises(PluginPermissionError):
        _collect_dispatch(fixture,grants=())
    result=_collect_dispatch(fixture)
    assert result.node_id==str(fixture[0].uuid) and len(enqueued)==1 and not calls
    with pytest.raises(PluginConflictError):
        _collect_dispatch(fixture)
    assert len(enqueued)==1
    task=enqueued[0]
    assert task["queue"]=="command_dispatch" and task["task_type"]=="node.gpu_index.collect"
    payload=task["payload"]
    assert payload["request_id"]==result.request_id
    if mode=="revoked":
        plugin.approved_permissions=[]
        plugin.save(update_fields=["approved_permissions"])
    elif mode=="expired":
        payload["queued_at"]=(fixture[1]-timedelta(minutes=2)).isoformat()
    elif mode=="missing_lease":
        from src.util.redis_client import get_redis_client
        get_redis_client(write=True).delete(CACHE_PREFIX_NODE_GPU_INDEX_PENDING+str(fixture[0].uuid))
    handler=get_handler(task["task_type"])
    assert handler is not None
    outcome=handler(payload)
    if mode in {"ok","duplicate"}:
        assert outcome=={"status":"ready","devices":2}
        assert calls==[result.request_id]
        snapshot=dispatch(fixture)
        assert [(item.accelerator_id,item.index) for item in snapshot.devices]==[(GPU_A,0),(GPU_B,2)]
        if mode=="duplicate":
            assert handler(payload)["status"] in {"duplicate","denied"}
            assert len(calls)==1
        fixture[2]["conn_epoch"]="new-route"
        assert not dispatch(fixture).devices
    else:
        assert outcome["status"] in {"invalid_response","stale","denied","expired"}
        assert not dispatch(fixture).devices
        assert len(calls)==(0 if mode in {"revoked","expired","missing_lease"} else 1)


def test_global_collection_budget_bounds_distinct_nodes(monkeypatch,fixture):
    from django.core.cache import cache
    from src.apps.workers.task_queue import TaskQueue
    from src.apps.node_manager.utils import node_cache
    from src.plugin_sdk.errors import PluginUnavailableError
    cache.clear()
    _approve_collect()
    enqueued=[]
    monkeypatch.setattr(TaskQueue,"enqueue",lambda **kwargs:enqueued.append(kwargs) or "queued")
    monkeypatch.setattr(node_cache,"get_node_gateway_route",lambda _node:fixture[2])
    monkeypatch.setattr(node_cache,"get_node_usage",lambda _node:None)
    for i in range(5):
        node=Node.objects.create(name=f"gpu-collect-{i}",token_hash=str(uuid4()),token_salt=str(uuid4()),
            protocol_version=26,capabilities=["gpu_health_collect"],safe_flags={"gpu_health_collect":True})
        Node_BaseInfo.objects.create(node=node,online=True,boot_time=fixture[1]-timedelta(hours=1))
        f=(node,*fixture[1:])
        if i<4:
            _collect_dispatch(f)
        else:
            with pytest.raises(PluginUnavailableError):
                _collect_dispatch(f)
    assert len(enqueued)==4
    # Busy nodes do not retain their pending lease; freed slot is reusable immediately.
    from src.apps.node_manager.rpc.diagnostics import default_diagnostics_rpc
    from src.apps.workers.task_queue import get_handler
    monkeypatch.setattr(default_diagnostics_rpc,"collect_gpu_health",lambda _node,request_id:_valid_response(request_id))
    assert get_handler(enqueued[0]["task_type"])(enqueued[0]["payload"])["status"]=="ready"
    _collect_dispatch(f)
    assert len(enqueued)==5


def test_real_redis_worker_delivery_and_acknowledgement(fixture,monkeypatch):
    from django.core.cache import cache
    from src.apps.workers.task_queue import TaskQueue,get_handler
    from src.apps.node_manager.rpc.diagnostics import default_diagnostics_rpc
    cache.clear()
    _approve_collect()
    calls=[]
    def rpc(node_id,*,request_id):
        calls.append((node_id,request_id))
        return _valid_response(request_id)
    monkeypatch.setattr(default_diagnostics_rpc,"collect_gpu_health",rpc)
    result=_collect_dispatch(fixture)
    delivery=TaskQueue.claim("command_dispatch",timeout=1)
    assert delivery is not None and delivery.task["task_type"]=="node.gpu_index.collect"
    assert not calls
    outcome=get_handler(delivery.task["task_type"])(delivery.task["payload"])
    assert outcome=={"status":"ready","devices":2}
    TaskQueue.acknowledge(delivery)
    assert TaskQueue.claim("command_dispatch",timeout=1) is None
    assert calls==[(str(fixture[0].uuid),result.request_id)]
    assert len(dispatch(fixture).devices)==2


def test_distributed_lease_singleflight_and_compare_delete(fixture):
    from concurrent.futures import ThreadPoolExecutor
    from src.apps.node_manager.plugin_services import _gpu_index_take_lease,_gpu_index_release_lease,_gpu_index_lease_owned
    from src.util.cache_keys import CACHE_PREFIX_NODE_GPU_INDEX_PENDING
    key=CACHE_PREFIX_NODE_GPU_INDEX_PENDING+str(fixture[0].uuid)
    tokens=[str(uuid4()) for _ in range(16)]
    with ThreadPoolExecutor(max_workers=8) as pool:
        winners=[token for token,won in zip(tokens,pool.map(lambda token:_gpu_index_take_lease(key,token,60),tokens)) if won]
    assert len(winners)==1
    winner=winners[0]
    outsider=next(token for token in tokens if token!=winner)
    _gpu_index_release_lease(key,outsider)
    assert _gpu_index_lease_owned(key,winner)
    _gpu_index_release_lease(key,winner)
    assert _gpu_index_take_lease(key,outsider,60)
    _gpu_index_release_lease(key,winner)
    assert _gpu_index_lease_owned(key,outsider)
    _gpu_index_release_lease(key,outsider)


def test_failed_node_cooldown_does_not_block_other_nodes(fixture,monkeypatch):
    from django.core.cache import cache
    from src.apps.workers.task_queue import TaskQueue,get_handler
    from src.apps.node_manager.rpc.diagnostics import default_diagnostics_rpc
    from src.apps.node_manager.utils import node_cache
    from src.plugin_sdk.errors import PluginUnavailableError
    cache.clear()
    _approve_collect()
    enqueued=[]
    monkeypatch.setattr(TaskQueue,"enqueue",lambda **kwargs:enqueued.append(kwargs) or "queued")
    monkeypatch.setattr(node_cache,"get_node_gateway_route",lambda _node:fixture[2])
    monkeypatch.setattr(node_cache,"get_node_usage",lambda _node:None)
    monkeypatch.setattr(default_diagnostics_rpc,"collect_gpu_health",lambda _node,request_id:{"request_id":request_id,"ok":False})
    _collect_dispatch(fixture)
    task=enqueued[0]
    assert get_handler(task["task_type"])(task["payload"])["status"]=="invalid_response"
    with pytest.raises(PluginUnavailableError, match="等待下一轮"):
        _collect_dispatch(fixture)
    assert len(enqueued)==1
    other=Node.objects.create(name="gpu-index-other",token_hash=str(uuid4()),token_salt=str(uuid4()),
        protocol_version=26,capabilities=["gpu_health_collect"],safe_flags={"gpu_health_collect":True})
    Node_BaseInfo.objects.create(node=other,online=True,boot_time=fixture[1]-timedelta(hours=1))
    _collect_dispatch((other,*fixture[1:]))
    assert len(enqueued)==2


@pytest.mark.parametrize("db_version,manifest_version,enabled,valid,declared,approved,allowed", [
    (1,2,True,True,True,True,True),
    (2,2,True,True,True,True,True),
    (2,1,True,True,True,True,False),
    (2,"2",True,True,True,True,False),
    (2,None,True,True,True,True,False),
    (1,2,False,True,True,True,False),
    (1,2,True,False,True,True,False),
    (1,2,True,True,False,True,False),
    (1,2,True,True,True,False,False),
])
def test_worker_rechecks_authoritative_manifest_api_version_not_stale_column(
    db_version,manifest_version,enabled,valid,declared,approved,allowed,
):
    from src.apps.plugin.models import Plugin
    from src.apps.node_manager.plugin_services import _gpu_index_collect_authorized
    Plugin.objects.create(
        name="training-core", status="enabled" if enabled else "disabled",
        api_version=db_version, validation_status="valid" if valid else "invalid",
        manifest={"api_version":manifest_version,"system_services":{"nodes":[
            {"operation":"inventory.gpu_indices.collect","purpose":"test"}
        ] if declared else []}},
        approved_permissions=["system:nodes:inventory.gpu_indices.collect"] if approved else [],
    )
    assert _gpu_index_collect_authorized("training-core") is allowed
