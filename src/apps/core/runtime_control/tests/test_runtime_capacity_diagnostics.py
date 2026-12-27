"""Runtime 容量诊断测试：池/宿主容量不足的失败码、维度与脱敏行为。"""

from __future__ import annotations

import uuid
from concurrent.futures import ThreadPoolExecutor

import pytest
from django.db import close_old_connections

from src.apps.core.runtime_control.models import RuntimePoolHostMembership, RuntimePlacement
from src.apps.core.runtime_control.services import LeaseResourceReservation, RuntimeLeaseService, LeaseCapacityUnavailable
from src.apps.core.runtime_control.tests.test_runtime_contracts import IMAGE_DIGEST, RESOURCE_ID, _create_pool, _create_inventory_host
from src.apps.plugin.tests.ports.test_runtime_control_port import _gateway

GIB = 1024**3


def _choice(pool, **changes):
    """构造放置选择请求载荷（可覆盖默认字段）。"""
    return {"pool_id": str(pool.id), "storage_mode": "node_local", "cpu_millicores": 1000,
            "memory_bytes": 4*GIB, "disk_bytes": 20*GIB, "candidates": [{"architecture": "x86_64", "image_digest": IMAGE_DIGEST}], **changes}


@pytest.mark.django_db(transaction=True)
def test_real_pool_capacity_failure_stays_healthy_and_recovers_after_exact_lease_release():
    """验证池容量不足时保持 healthy，精确释放租约后恢复可调度，且诊断不泄漏内部 ID。"""
    pool = _create_pool(cpu_capacity_millicores=4000, memory_capacity_bytes=4*GIB, disk_capacity_bytes=50*GIB)
    host = _create_inventory_host(labels={"resource": "enabled"})
    RuntimePoolHostMembership.objects.create(pool=pool, host=host)
    placement = RuntimePlacement.objects.create(resource_id=RESOURCE_ID, owner_plugin_id="sample-plugin", pool=pool, host=host,
        target_kind=pool.target_kind, host_instance_id=host.host_instance_id, architecture=host.architecture,
        storage_mode=pool.storage_mode, storage_location_ref=f"resource-volume://{RESOURCE_ID}", image_digest=IMAGE_DIGEST,
        security_profile_version=pool.security_profile_version, proxy_endpoint_ref=f"runtime-endpoint://{host.id}/{RESOURCE_ID}", version=1, is_current=True)
    def occupy():
        """占满池容量：获取并激活一份租约。"""
        close_old_connections()
        try:
            leases = RuntimeLeaseService()
            held = leases.acquire(resource_id=RESOURCE_ID, placement_id=str(placement.id), holder_gateway_id='capacity-gateway',
                idempotency_key='isolated-capacity-occupied', spec_sha256='7'*64,
                reservation=LeaseResourceReservation(cpu_millicores=1000,memory_bytes=4*GIB,disk_bytes=20*GIB)).lease
            return leases.activate(lease_id=str(held.id), fencing_epoch=held.fencing_epoch, placement_version=held.placement_version,
                runtime_id='capacity-runtime')
        finally:
            close_old_connections()
    with ThreadPoolExecutor(max_workers=1) as executor:
        lease = executor.submit(occupy).result(timeout=15)
    gateway = _gateway({'runtime.control','runtime.read'})
    pools = gateway.call('runtime.pools.list', {'user_id':7,'username':'user-7','is_superuser':False})
    actual = next(item for item in pools if item['id'] == str(pool.id))
    assert actual['health'] == 'healthy' and not actual['draining'] and not actual['available']
    req = _choice(pool)
    assert gateway.call('runtime.placement.choose', req) == {'architecture':None, 'image_digest':None}
    failure = gateway.call('runtime.placement.choose', {**req,'diagnose':True})
    assert failure == {'architecture':None, 'image_digest':None, 'failure': {
        'code':'runtime_pool_capacity_unavailable','details': {'requested': {'cpu_millicores':1000,'memory_bytes':4*GIB,'disk_bytes':20*GIB},
        'available':{'cpu_millicores':3000,'memory_bytes':0,'disk_bytes':30*GIB,'running_slots':7,'starting_slots':4},
        'scope':'pool','dimensions':['memory']}}}
    assert str(host.id) not in str(failure) and str(lease.id) not in str(failure)
    with pytest.raises(PermissionError):
        _gateway({'runtime.read'}).call('runtime.placement.choose', {**req,'diagnose':True})
    with pytest.raises(ValueError):
        gateway.call('runtime.placement.choose', {**req,'diagnose':True,'owner_plugin_id':'foreign'})
    second_id = str(uuid.uuid4())
    second = RuntimePlacement.objects.create(resource_id=second_id, owner_plugin_id='sample-plugin', pool=pool, host=host,
        target_kind=pool.target_kind, host_instance_id=host.host_instance_id, architecture=host.architecture,
        storage_mode=pool.storage_mode, storage_location_ref=f'resource-volume://{second_id}',image_digest=IMAGE_DIGEST,
        security_profile_version=pool.security_profile_version, proxy_endpoint_ref=f'runtime-endpoint://{host.id}/{second_id}',version=1,is_current=True)
    with pytest.raises(LeaseCapacityUnavailable):
        RuntimeLeaseService().acquire(resource_id=second_id,placement_id=str(second.id),holder_gateway_id='capacity-gateway',
            idempotency_key='isolated-capacity-second',spec_sha256='8'*64,
            reservation=LeaseResourceReservation(cpu_millicores=1000,memory_bytes=4*GIB,disk_bytes=20*GIB))
    host.refresh_from_db()
    assert host.allocated_memory_bytes == 4*GIB and host.running_count == 1
    leases = RuntimeLeaseService()
    leases.begin_revoke(lease_id=str(lease.id),fencing_epoch=lease.fencing_epoch,placement_version=lease.placement_version,reason='user_requested')
    leases.release(lease_id=str(lease.id),fencing_epoch=lease.fencing_epoch,placement_version=lease.placement_version,reason='user_requested')
    assert gateway.call('runtime.placement.choose', {**req,'diagnose':True}) == {'architecture':'x86_64','image_digest':IMAGE_DIGEST}


@pytest.mark.django_db
@pytest.mark.parametrize(('field','amount','dimension'), [('cpu_millicores',9000,'cpu'),('memory_bytes',20*GIB,'memory'),('disk_bytes',110*GIB,'disk')])
def test_host_capacity_diagnostic_uses_eligible_aggregate(field, amount, dimension):
    """验证宿主容量诊断按合格宿主聚合报告不足维度。"""
    pool = _create_pool()
    host = _create_inventory_host(labels={'resource':'enabled'})
    RuntimePoolHostMembership.objects.create(pool=pool,host=host)
    gateway = _gateway({'runtime.control'})
    result = gateway.call('runtime.placement.choose', {**_choice(pool,**{field:amount}),'diagnose':True})['failure']
    assert result['code'] == 'runtime_pool_capacity_unavailable' and result['details']['scope'] == 'eligible_hosts'
    assert result['details']['dimensions'] == [dimension]


@pytest.mark.django_db
@pytest.mark.parametrize(('updates','expected'), [({'enabled':False},'runtime_pool_missing'),({'draining':True},'runtime_pool_draining'),({'health':'unavailable'},'runtime_pool_down')])
def test_pool_status_errors_do_not_leak_capacity(updates,expected):
    """验证池状态异常（禁用/排空/不可用）时不泄漏容量明细。"""
    pool = _create_pool()
    for k,v in updates.items(): setattr(pool,k,v)
    pool.save(update_fields=list(updates))
    result = _gateway({'runtime.control'}).call('runtime.placement.choose', {**_choice(pool),'diagnose':True})['failure']
    assert result['code'] == expected and set(result['details']) == {'requested'}


@pytest.mark.django_db
def test_incompatible_image_and_slot_exhaustion_are_separate():
    """验证镜像不兼容与槽位耗尽是两种不同的失败码。"""
    pool = _create_pool(max_running=1,max_starting=1)
    host = _create_inventory_host(labels={'resource':'enabled'},running_count=0,starting_count=1)
    RuntimePoolHostMembership.objects.create(pool=pool,host=host)
    gateway = _gateway({'runtime.control'})
    slot = gateway.call('runtime.placement.choose', {**_choice(pool),'diagnose':True})['failure']
    assert slot['code'] == 'runtime_pool_capacity_unavailable'
    assert slot['details']['dimensions'] == ['running_slots','starting_slots']
    denied = gateway.call('runtime.placement.choose', {**_choice(pool,candidates=[{'architecture':'x86_64','image_digest':'sha256:'+'f'*64}]),'diagnose':True})['failure']
    assert denied['code'] == 'runtime_pool_placement_unavailable' and set(denied['details']) == {'requested'}


@pytest.mark.django_db
def test_fragmented_hosts_do_not_claim_aggregate_as_schedulable():
    """验证碎片化宿主不得把聚合容量当作可调度容量。"""
    pool = _create_pool()
    a = _create_inventory_host(labels={'resource':'enabled'}, allocated_cpu_millicores=7500)
    b = _create_inventory_host(labels={'resource':'enabled'}, allocated_memory_bytes=14*GIB)
    for host in (a,b): RuntimePoolHostMembership.objects.create(pool=pool,host=host)
    failure = _gateway({'runtime.control'}).call('runtime.placement.choose',{**_choice(pool),'diagnose':True})['failure']
    assert failure['code']=='runtime_pool_placement_unavailable' and set(failure['details'])=={'requested'}


@pytest.mark.django_db(transaction=True)
def test_opt_in_prepare_returns_typed_atomic_capacity_failure_without_new_reservation(monkeypatch):
    """验证 opt-in prepare 返回类型化原子容量失败且不产生新预留。"""
    from src.apps.core.runtime_control.control_plane import RuntimeControlService
    from src.apps.core.runtime_control.models import RuntimeLease, RuntimeStartFence
    from src.apps.core.runtime_control.tests.test_runtime_contracts import runtime_spec_payload
    from src.apps.plugin.core.runtime_control_adapter import RuntimeControlPortAdapter
    pool=_create_pool(max_running=1,max_starting=4)
    host=_create_inventory_host(labels={'resource':'enabled'},starting_count=1)
    RuntimePoolHostMembership.objects.create(pool=pool,host=host)
    # 旧的 advisory 探测分别检查 starting 与 running；原子预留仍必须强制执行合并槽位。
    gateway=_gateway({'runtime.control'})
    assert gateway.call('runtime.placement.choose', {**_choice(pool),'diagnose':True})['architecture']=='x86_64'
    control=RuntimeControlService(gateway_client=object())
    monkeypatch.setattr(RuntimeControlPortAdapter,'_default_control_service',staticmethod(lambda:control))
    value={'pool_id':str(pool.id),'request_id':str(uuid.uuid4()),'idempotency_key':'isolated-capacity-prepare-slot-001',
        'spec':runtime_spec_payload()}
    response=gateway.call('runtime.control.prepare',{**value,'diagnose':True})
    failure=response['failure']
    assert failure['code']=='runtime_pool_capacity_unavailable' and failure['details']['dimensions']==['running_slots']
    assert failure['details']['available']['running_slots']==0
    assert RuntimeLease.objects.count()==0 and RuntimeStartFence.objects.count()==0
    host.refresh_from_db();assert host.starting_count==1 and host.allocated_cpu_millicores==0
    with pytest.raises(LeaseCapacityUnavailable):
        gateway.call('runtime.control.prepare',value)
