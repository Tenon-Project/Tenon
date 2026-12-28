"""Runtime 镜像预热测试：租约前的镜像准备、未准入摘要与关闭预热的旧路径、取消后不获取租约。"""
from __future__ import annotations
import uuid
import pytest
from src.apps.core.runtime_control.control_plane import RuntimeControlService, RuntimeImagePreparationPending, RuntimeControlError
from src.apps.core.runtime_control.models import RuntimeLease, RuntimePlacement
from src.apps.core.runtime_control.tests.test_runtime_control_plane import FakeGateway,_runtime_inventory
from src.apps.core.runtime_control.tests.support import runtime_spec_payload
from src.apps.core.runtime_control.registry import NoEligibleRuntimeHost,RuntimePoolUnavailable

class WarmGateway(FakeGateway):
    """记录镜像准备请求的假 Gateway，可配置准备状态与准备后回调。"""

    def __init__(self):
        """初始化准备记录、默认 pulling 状态与准备后回调。"""
        super().__init__();self.preparations=[];self.state='pulling';self.callback=None
    def prepare_image(self,payload):
        """断言不存在真实租约（预热必须先于租约），记录请求并返回当前准备状态。"""
        assert not RuntimeLease.objects.exists(), 'prewarm must occur before a real runtime lease'
        self.preparations.append(dict(payload))
        if self.callback:self.callback()
        return {'status':'image_preparation',**payload,'state':self.state,'error_code':None}


def args(pool):
    """构造 prepare/start 通用请求参数（含随机 request_id 与幂等键）。"""
    return dict(owner_plugin_id='consumer-plugin',pool_id=str(pool.id),request_id=str(uuid.uuid4()),idempotency_key='prewarm:'+str(uuid.uuid4()),spec_value=runtime_spec_payload(secret_files=[]))

@pytest.mark.django_db(transaction=True)
def test_prepare_waits_for_exact_admitted_image_before_lease_and_preserves_request():
    """验证 prepare 在镜像 ready 前挂起且不产生租约，ready 后保留请求并完成启动。"""
    pool,host=_runtime_inventory();assert pool.pre_pull_images
    gateway=WarmGateway();service=RuntimeControlService(gateway_client=gateway,image_preparation_enabled=True)
    request=args(pool)
    with pytest.raises(RuntimeImagePreparationPending):service.prepare(**request)
    assert not RuntimeLease.objects.exists() and not gateway.starts
    assert RuntimePlacement.objects.filter(resource_id=request['spec_value']['resource_id'],is_current=True).exists()
    payload=gateway.preparations[-1]
    assert payload['host_id']==str(host.id) and payload['host_instance_id']==str(host.host_instance_id)
    assert payload['image_digest']==request['spec_value']['image_digest'] and payload['architecture']=='x86_64'
    gateway.state='ready';prepared=service.prepare(**request)
    assert prepared.state=='acquiring' and RuntimeLease.objects.count()==1 and len(gateway.preparations)==2
    result=service.start(**request,resolve_secret=lambda _:pytest.fail('unexpected secret'))
    assert result.state=='active' and gateway.starts[0]['command']['require_cached_image'] is True
    assert RuntimeLease.objects.count()==1 and len(gateway.preparations)==2

@pytest.mark.django_db(transaction=True)
def test_unadmitted_digest_does_not_reach_prewarm_and_opt_out_keeps_legacy():
    """验证未准入摘要不触发预热，关闭 pre_pull_images 后保持旧启动路径。"""
    pool,_=_runtime_inventory();gateway=WarmGateway();service=RuntimeControlService(gateway_client=gateway,image_preparation_enabled=True)
    request=args(pool);request['spec_value']['image_digest']='sha256:'+'f'*64
    with pytest.raises((NoEligibleRuntimeHost,RuntimePoolUnavailable)):service.prepare(**request)
    assert not gateway.preparations and not RuntimeLease.objects.exists()
    pool.pre_pull_images=False;pool.save(update_fields=['pre_pull_images'])
    request=args(pool);result=service.start(**request,resolve_secret=lambda _:pytest.fail('unexpected secret'))
    assert result.state=='active' and not gateway.preparations and 'require_cached_image' not in gateway.starts[0]['command']

@pytest.mark.django_db(transaction=True)
def test_cancellation_after_cache_query_does_not_acquire_lease():
    """验证镜像查询后发生取消时不获取租约、不启动进程。"""
    pool,_=_runtime_inventory();gateway=WarmGateway();gateway.state='ready'
    service=RuntimeControlService(gateway_client=gateway,image_preparation_enabled=True);request=args(pool)
    def cancel():
        """镜像查询回调中立即取消启动。"""
        service.cancel_start(owner_plugin_id=request['owner_plugin_id'],resource_id=request['spec_value']['resource_id'],request_id=request['request_id'],idempotency_key=request['idempotency_key'])
    gateway.callback=cancel
    with pytest.raises(RuntimeControlError):service.prepare(**request)
    assert len(gateway.preparations)==1 and not RuntimeLease.objects.exists() and not gateway.starts
