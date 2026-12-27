"""运行时启动取消流程测试：取消时机、容量释放、围栏竞态与审计回滚。"""

from datetime import timedelta
from uuid import uuid4

import pytest

from .test_runtime_control_plane import FakeGateway, _runtime_inventory
from .support import runtime_spec_payload


@pytest.fixture
def cancellation_audits(monkeypatch):
    """拦截审计写入并记录全部调用参数，供取消流程断言审计行为。"""
    from src.apps.core.audit.actions import write_registered_audit

    calls = []

    def write(**kwargs):
        """记录调用后转发给真实审计写入函数。"""
        calls.append(kwargs)
        return write_registered_audit(**kwargs)

    monkeypatch.setattr('src.apps.core.audit.actions.write_registered_audit', write)
    return calls


def request():
    """构造一次启动取消请求的基础字段（owner、资源、请求与幂等标识）。"""
    return {'owner_plugin_id': 'consumer-plugin', 'resource_id': str(uuid4()),
        'request_id': str(uuid4()), 'idempotency_key': f'start:{uuid4()}'}


def spec_for(value):
    """基于请求字段生成运行时规格载荷并绑定资源卷引用。"""
    spec = runtime_spec_payload(secret_files=[])
    spec['resource_id'] = value['resource_id']
    spec['volume']['volume_ref'] = f"resource-volume://{value['resource_id']}"
    return spec


@pytest.mark.django_db(transaction=True)
def test_cancel_before_prepare_prevents_late_allocation(cancellation_audits):
    """prepare 前取消：立围栏阻断后续分配，容量与网关调用均为零。"""
    from src.apps.core.runtime_control.control_plane import RuntimeControlError, RuntimeControlService
    from src.apps.core.runtime_control.models import RuntimeLease, RuntimeStartFence

    pool, host = _runtime_inventory()
    gateway, value = FakeGateway(), request()
    service = RuntimeControlService(gateway_client=gateway)
    assert service.cancel_start(**value)['state'] == 'cancelled'
    assert service.cancel_start(**value)['state'] == 'cancelled'
    with pytest.raises(RuntimeControlError, match='cancelled'):
        service.prepare(owner_plugin_id=value['owner_plugin_id'], pool_id=str(pool.id),
            request_id=value['request_id'], idempotency_key=value['idempotency_key'], spec_value=spec_for(value))
    assert not RuntimeLease.objects.exists()
    assert RuntimeStartFence.objects.get().cancelled
    host.refresh_from_db()
    assert host.starting_count == host.running_count == 0
    assert len(cancellation_audits) == 1
    from src.apps.audit.models import Audit
    assert Audit.objects.filter(action_id='runtime.start.cancelled').count() == 1
    assert not gateway.starts and not gateway.stops


@pytest.mark.django_db(transaction=True)
def test_cancel_prepared_but_undispatched_start_releases_capacity(cancellation_audits):
    """已 prepare 未派发时取消：租约释放且主机容量全部归还。"""
    from src.apps.core.runtime_control.control_plane import RuntimeControlService
    from src.apps.core.runtime_control.models import RuntimeLease

    pool, host = _runtime_inventory()
    gateway, value = FakeGateway(), request()
    service = RuntimeControlService(gateway_client=gateway)
    prepared = service.prepare(owner_plugin_id=value['owner_plugin_id'], pool_id=str(pool.id),
        request_id=value['request_id'], idempotency_key=value['idempotency_key'], spec_value=spec_for(value))
    result = service.cancel_start(**value)
    assert result['lease_id'] == prepared.lease_id
    assert result['state'] == 'cancelled'
    assert RuntimeLease.objects.get().state == 'released'
    host.refresh_from_db()
    assert host.starting_count == host.allocated_memory_bytes == 0
    assert not gateway.stops


@pytest.mark.django_db(transaction=True)
def test_cross_owner_or_resource_cannot_cancel_an_existing_start(cancellation_audits):
    """跨 owner、跨资源或换 request_id 均不能取消他人的启动。"""
    from src.apps.core.runtime_control.control_plane import RuntimeControlError, RuntimeControlService
    from src.apps.core.runtime_control.models import RuntimeLease, RuntimeStartFence

    pool, _ = _runtime_inventory()
    value = request()
    service = RuntimeControlService(gateway_client=FakeGateway())
    service.prepare(owner_plugin_id=value['owner_plugin_id'], pool_id=str(pool.id),
        request_id=value['request_id'], idempotency_key=value['idempotency_key'], spec_value=spec_for(value))
    for changed in ({'owner_plugin_id': 'other-plugin'}, {'resource_id': str(uuid4())}, {'request_id': str(uuid4())}):
        with pytest.raises(RuntimeControlError):
            service.cancel_start(**{**value, **changed})
    assert RuntimeLease.objects.get().state == 'acquiring'
    assert not RuntimeStartFence.objects.get(owner_plugin_id='consumer-plugin').cancelled
    assert not cancellation_audits


@pytest.mark.django_db(transaction=True)
def test_cancel_active_start_stops_only_its_captured_lease(cancellation_audits):
    """取消活跃启动只停止自己捕获的那条租约，重复取消幂等。"""
    from src.apps.core.runtime_control.control_plane import RuntimeControlService

    pool, host = _runtime_inventory()
    gateway, value = FakeGateway(), request()
    service = RuntimeControlService(gateway_client=gateway)
    service.start(owner_plugin_id=value['owner_plugin_id'], pool_id=str(pool.id), request_id=value['request_id'],
        idempotency_key=value['idempotency_key'], spec_value=spec_for(value), resolve_secret=lambda _ref: b'')
    assert service.cancel_start(**value)['state'] == 'cancelled'
    assert service.cancel_start(**value)['state'] == 'cancelled'
    assert len(gateway.stops) == 1
    host.refresh_from_db()
    assert host.running_count == host.allocated_memory_bytes == 0


@pytest.mark.django_db(transaction=True)
def test_dispatched_failure_remains_pending_until_expiry_absence_proof(cancellation_audits):
    """派发后传输失败时取消保持 pending，租约过期且证明缺失后才强制完成。"""
    from django.utils import timezone
    from src.apps.core.runtime_control.control_plane import RuntimeControlService
    from src.apps.core.runtime_control.models import RuntimeLease
    from src.apps.core.runtime_control.reconcile import RuntimeReconcileService
    from .test_runtime_reconcile import AbsenceGateway

    now = [timezone.now()]
    pool, host = _runtime_inventory()
    gateway, value = FakeGateway(), request()
    gateway.start_error = RuntimeError('ambiguous transport failure')
    service = RuntimeControlService(gateway_client=gateway, clock=lambda: now[0])
    with pytest.raises(RuntimeError, match='ambiguous'):
        service.start(owner_plugin_id=value['owner_plugin_id'], pool_id=str(pool.id), request_id=value['request_id'],
            idempotency_key=value['idempotency_key'], spec_value=spec_for(value), resolve_secret=lambda _ref: b'')
    assert service.cancel_start(**value)['state'] == 'pending'
    host.refresh_from_db()
    assert host.starting_count == 1 and host.allocated_memory_bytes > 0
    now[0] = RuntimeLease.objects.get().expires_at + timedelta(seconds=1)
    absence = AbsenceGateway()
    RuntimeReconcileService(gateway_factory=lambda: absence, clock=lambda: now[0]).run()
    completed = service.cancel_start(**value)
    assert completed['state'] == 'cancelled'
    assert completed['forced_with_unsaved_risk'] is True
    host.refresh_from_db()
    assert host.starting_count == host.allocated_memory_bytes == 0


@pytest.mark.django_db(transaction=True)
def test_historical_acquiring_lease_without_a_fence_is_not_assumed_undispatched():
    """历史租约缺少围栏时保留容量，不能将未知派发史当作未启动。"""
    from src.apps.core.runtime_control.control_plane import RuntimeControlService
    from src.apps.core.runtime_control.models import RuntimeLease, RuntimeStartFence

    pool, host = _runtime_inventory()
    gateway, value = FakeGateway(), request()
    service = RuntimeControlService(gateway_client=gateway)
    service.prepare(owner_plugin_id=value['owner_plugin_id'], pool_id=str(pool.id), request_id=value['request_id'],
        idempotency_key=value['idempotency_key'], spec_value=spec_for(value))
    RuntimeStartFence.objects.all().delete()
    result = service.cancel_start(**value)
    assert result['state'] == 'pending'
    assert RuntimeLease.objects.get().state == 'acquiring'
    assert RuntimeStartFence.objects.get().start_dispatched is True
    host.refresh_from_db()
    assert host.starting_count == 1 and host.allocated_memory_bytes > 0
    assert not gateway.stops


@pytest.mark.django_db(transaction=True)
def test_audit_failure_rolls_back_cancellation_and_capacity_release(monkeypatch):
    """审计写入失败时整体回滚：围栏、租约状态与容量均保持取消前原样。"""
    from src.apps.audit.models import Audit
    from src.apps.audit.repositories.audit_repository import AuditRepository
    from src.apps.core.runtime_control.control_plane import RuntimeControlService
    from src.apps.core.runtime_control.models import RuntimeLease, RuntimeStartFence

    pool, host = _runtime_inventory()
    value = request()
    service = RuntimeControlService(gateway_client=FakeGateway())
    service.prepare(owner_plugin_id=value['owner_plugin_id'], pool_id=str(pool.id), request_id=value['request_id'],
        idempotency_key=value['idempotency_key'], spec_value=spec_for(value))

    original = AuditRepository.create_operation

    def unavailable(record):
        """先写入真实审计再抛错，模拟审计存储不可用。"""
        original(record)
        raise RuntimeError('audit unavailable')

    monkeypatch.setattr(AuditRepository, 'create_operation', unavailable)
    with pytest.raises(RuntimeError, match='audit unavailable'):
        service.cancel_start(**value)
    assert not RuntimeStartFence.objects.get().cancelled
    assert RuntimeLease.objects.get().state == 'acquiring'
    host.refresh_from_db()
    assert host.starting_count == 1
    assert not Audit.objects.filter(action_id='runtime.start.cancelled').exists()


@pytest.mark.django_db(transaction=True)
def test_activation_keeps_the_original_start_fence_in_the_same_transaction(monkeypatch):
    """最终围栏检查与激活共用事务，不留下取消后激活的提交窗口。"""
    from django.db import connection
    from src.apps.core.runtime_control.control_plane import RuntimeControlService
    from src.apps.core.runtime_control.models import RuntimeStartFence

    pool, _ = _runtime_inventory()
    value = request()
    service = RuntimeControlService(gateway_client=FakeGateway())
    original = service._leases.activate
    calls = []

    def activate(**kwargs):
        """替身激活：断言处于事务内且围栏未取消后再调用真实实现。"""
        assert connection.in_atomic_block
        assert not RuntimeStartFence.objects.get(owner_plugin_id=value['owner_plugin_id'], request_id=value['request_id']).cancelled
        calls.append(kwargs)
        return original(**kwargs)

    monkeypatch.setattr(service._leases, 'activate', activate)
    service.start(owner_plugin_id=value['owner_plugin_id'], pool_id=str(pool.id), request_id=value['request_id'],
        idempotency_key=value['idempotency_key'], spec_value=spec_for(value), resolve_secret=lambda _ref: b'')
    assert len(calls) == 1


@pytest.mark.django_db(transaction=True)
def test_cancellation_during_gateway_completion_cannot_activate_the_lease():
    """已派发启动的取消在 Gateway 返回后仍阻止租约激活。"""
    from src.apps.core.runtime_control.control_plane import RuntimeControlError, RuntimeControlService
    from src.apps.core.runtime_control.models import RuntimeLease

    pool, host = _runtime_inventory()
    value, cancelled = request(), []

    class CancellingGateway(FakeGateway):
        """在 start 返回前注入取消动作的网关替身。"""

        def start(self, payload):
            """先执行正常启动，再在同一调用内发起取消。"""
            super().start(payload)
            cancelled.append(service.cancel_start(**value))

    service = RuntimeControlService(gateway_client=CancellingGateway())
    with pytest.raises(RuntimeControlError, match='cancelled'):
        service.start(owner_plugin_id=value['owner_plugin_id'], pool_id=str(pool.id), request_id=value['request_id'],
            idempotency_key=value['idempotency_key'], spec_value=spec_for(value), resolve_secret=lambda _ref: b'')
    assert cancelled[0]['state'] == 'pending'
    assert RuntimeLease.objects.get().state == 'acquiring'
    host.refresh_from_db()
    assert host.starting_count == 1 and host.running_count == 0


def test_cancel_audit_action_is_registered():
    """取消审计动作已注册：不要求操作者且消息参数齐备。"""
    from src.apps.core.runtime_control.manifest import MODULE_MANIFEST

    action = next(item for item in MODULE_MANIFEST.audit_actions if item.id == 'runtime.start.cancelled')
    assert not action.requires_actor
    assert action.message_params_schema == ('owner_plugin_id', 'resource_id', 'request_id')


def test_cancel_audit_copy_has_complete_locales_and_matching_placeholders():
    """新审计动作与动态消息的语言和占位符保持一致。"""
    import re
    from src.apps.audit.i18n import AUDIT_I18N_CATALOG, localize_value

    for key in ('audit.action.runtimeStartCancelled', 'runtime.start.cancelled'):
        entries = AUDIT_I18N_CATALOG[key]
        assert set(entries) == {'zh-CN', 'zh-TW', 'en', 'ja'}
        placeholders = set(re.findall(r'\{([^{}]+)\}', entries['zh-CN']))
        for value in entries.values():
            assert value.strip()
            assert set(re.findall(r'\{([^{}]+)\}', value)) == placeholders
    text, _ = localize_value('', 'runtime.start.cancelled',
        {'owner_plugin_id': 'sample-plugin', 'resource_id': 'resource', 'request_id': 'request'}, 'en', 'content')
    assert text == 'Plugin sample-plugin cancelled start request request for resource resource'
