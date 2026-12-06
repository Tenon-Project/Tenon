from __future__ import annotations

import secrets
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import FrozenInstanceError
from types import SimpleNamespace

import pytest
from django.db import IntegrityError

from src.apps.plugin.core.port_adapters import NotificationPortAdapter
from src.apps.plugin.ports.notifications import NotificationSendRequest, NotificationSendResult
from src.plugin_sdk.context import PluginContext
from src.plugin_sdk.errors import PluginConflictError


class _RecordingGateway:
    def __init__(self):
        self.calls = []
        # 与真实网关契约一致：SdkPluginContext 直接读取该属性。
        self.plugin_dir = ""

    def call(self, operation, *args, **kwargs):
        self.calls.append((operation, args, kwargs))
        return {'operation': operation, 'args': args, 'kwargs': kwargs}


def test_notification_request_rejects_invalid_inputs():
    with pytest.raises(ValueError):
        NotificationSendRequest(plugin_id='', user_ids=[1], title='t', content='c')
    with pytest.raises(ValueError):
        NotificationSendRequest(plugin_id='p', user_ids=[], title='t', content='c')
    with pytest.raises(ValueError):
        NotificationSendRequest(plugin_id='p', user_ids=[1], title='', content='c')
    with pytest.raises(ValueError):
        NotificationSendRequest(plugin_id='p', user_ids=[1], title='t', content='c', level='debug')
    with pytest.raises(ValueError):
        NotificationSendRequest(plugin_id='p', user_ids=[True], title='t', content='c')
    with pytest.raises(ValueError):
        NotificationSendRequest(plugin_id='p', user_ids=[1] * 101, title='t', content='c')
    with pytest.raises(ValueError):
        NotificationSendRequest(
            plugin_id='p',
            user_ids=[1],
            title='t',
            content='c',
            idempotency_key='bad key',
        )

    request = NotificationSendRequest(
        plugin_id='p',
        user_ids=[1],
        title='private-title-value',
        content='private-content-value',
        metadata={
            'source': 'private-metadata-value',
            'nested': {'labels': ['private-label-value']},
        },
        idempotency_key='notification:private-key',
    )
    with pytest.raises(FrozenInstanceError):
        request.title = 'changed'
    with pytest.raises(TypeError):
        request.metadata['source'] = 'changed'
    with pytest.raises(TypeError):
        request.metadata['nested']['source'] = 'changed'
    with pytest.raises(TypeError):
        request.metadata['nested']['labels'][0] = 'changed'
    representation = repr(request)
    for sensitive_value in (
        'private-title-value',
        'private-content-value',
        'private-metadata-value',
        'private-label-value',
        'notification:private-key',
    ):
        assert sensitive_value not in representation


@pytest.mark.parametrize(
    'link_url',
    [
        'https://evil.example.com/x',
        '//evil.example.com/x',
        '/\\evil.example.com',
        'javascript:alert(1)',
        'plugins/sample-plugin/jobs/abc',
        '/plugins/sample-plugin/jobs/abc\r\nX-Injected: 1',
        # 相对段与百分号编码必须拒绝，否则可逃逸出站内路由
        '/../etc/passwd',
        '/a/../b',
        '/plugins/./jobs',
        '/%2e%2e/admin',
        '/x%0d%0aSet-Cookie',
    ],
)
def test_notification_request_rejects_non_site_link(link_url):
    with pytest.raises(ValueError, match='link_url'):
        NotificationSendRequest(
            plugin_id='p',
            user_ids=[1],
            title='t',
            content='c',
            link_url=link_url,
        )


def test_notification_request_accepts_site_link_and_label():
    request = NotificationSendRequest(
        plugin_id='p',
        user_ids=[1],
        title='t',
        content='c',
        link_url='/plugins/sample-plugin/jobs/abc?tab=logs',
        link_label='查看任务',
    )
    assert request.link_url == '/plugins/sample-plugin/jobs/abc?tab=logs'
    assert request.link_label == '查看任务'


def test_notification_request_rejects_overlong_link_label():
    with pytest.raises(ValueError, match='link_label'):
        NotificationSendRequest(
            plugin_id='p',
            user_ids=[1],
            title='t',
            content='c',
            link_url='/nodes/abc',
            link_label='x' * 101,
        )


@pytest.mark.django_db(transaction=True)
def test_notification_port_sends_site_messages_and_skips_disabled_users():
    from src.apps.message.models import UserMessage
    from src.apps.plugin.models import Plugin
    from src.apps.user_manager.models import User

    Plugin.objects.create(
        name='sample-plugin',
        version='1.0.0',
        manifest={},
        directory_name='sample-plugin',
        permissions=['notification.send'],
        approved_permissions=['notification.send'],
    )

    active = User.objects.create(
        userName=f'notify-active-{secrets.token_hex(4)}',
        password='x',
        passwordSalt=secrets.token_hex(16),
        disable=False,
    )
    disabled = User.objects.create(
        userName=f'notify-disabled-{secrets.token_hex(4)}',
        password='x',
        passwordSalt=secrets.token_hex(16),
        disable=True,
    )

    result = NotificationPortAdapter().send(NotificationSendRequest(
        plugin_id='sample-plugin',
        user_ids=[active.id, disabled.id, active.id],
        title='插件任务失败',
        content='任务 job-1 失败',
        level='error',
    ))

    assert isinstance(result, NotificationSendResult)
    assert result.delivered_count == 1
    assert result.skipped_count == 1
    assert result.replayed is False
    assert UserMessage.objects.filter(user_id=active.id).count() == 1
    assert UserMessage.objects.filter(user_id=disabled.id).count() == 0


@pytest.mark.django_db(transaction=True)
def test_notification_port_persists_exact_idempotency_fact_and_rejects_changed_replay():
    from src.apps.audit.models import Audit
    from src.apps.message.models import UserMessage
    from src.apps.plugin.core.invocation import InvocationContextManager, create_invocation_context
    from src.apps.plugin.models import Plugin, PluginNotificationDelivery
    from src.apps.user_manager.models import User

    plugin_id = f'notify-plugin-{secrets.token_hex(4)}'
    Plugin.objects.create(
        name=plugin_id,
        version='1.0.0',
        manifest={},
        directory_name=plugin_id,
        permissions=['notification.send'],
        approved_permissions=['notification.send'],
    )
    active = User.objects.create(
        userName=f'notify-idempotent-{secrets.token_hex(4)}',
        password='x',
        passwordSalt=secrets.token_hex(16),
        disable=False,
    )
    request = NotificationSendRequest(
        plugin_id=plugin_id,
        user_ids=[active.id],
        title='幂等通知',
        content='只应出现一次',
        level='warning',
        metadata={'event': 'job.failed'},
        idempotency_key='job.failed:job-1:user-1',
    )
    adapter = NotificationPortAdapter()

    invocation = create_invocation_context(
        caller_plugin_id='system',
        target_plugin_id=plugin_id,
        capability='plugin.worker',
        callable_name='notification-test',
        actor_user_id=active.id,
        project_ids=('project-a',),
        request_id='notification-invocation-1',
    )
    with InvocationContextManager(invocation):
        first = adapter.send(request)
        replay = adapter.send(request)

    assert (first.delivered_count, first.skipped_count, first.replayed) == (1, 0, False)
    assert (replay.delivered_count, replay.skipped_count, replay.replayed) == (1, 0, True)
    assert UserMessage.objects.filter(user_id=active.id).count() == 1
    delivery = PluginNotificationDelivery.objects.get(plugin__name=plugin_id)
    assert delivery.final_user_id == active.id
    assert delivery.project_ids == ['project-a']
    assert delivery.invocation_id == 'notification-invocation-1'
    assert delivery.source == 'worker'
    audits = list(Audit.objects.filter(action_id='plugin.notification.send').order_by('id'))
    assert len(audits) == 2
    assert [audit.extension.payload['replayed'] for audit in audits] == [False, True]
    for audit in audits:
        assert audit.user_id == active.id
        assert audit.extension.payload == {
            'caller_plugin_id': plugin_id,
            'final_user_id': active.id,
            'project_ids': ['project-a'],
            'invocation_id': 'notification-invocation-1',
            'source': 'worker',
            'recipient_count': 1,
            'delivered_count': 1,
            'skipped_count': 0,
            'replayed': audit.extension.payload['replayed'],
            'result': 'succeeded',
        }
        assert request.title not in audit.content
        assert request.content not in audit.content
        assert request.idempotency_key not in audit.content

    with pytest.raises(PluginConflictError, match='不同投递事实'):
        adapter.send(NotificationSendRequest(
            plugin_id=plugin_id,
            user_ids=[active.id],
            title=request.title,
            content='changed replay',
            level=request.level,
            metadata=dict(request.metadata),
            idempotency_key=request.idempotency_key,
        ))

    assert UserMessage.objects.filter(user_id=active.id).count() == 1


@pytest.mark.django_db(transaction=True)
def test_notification_replay_accepts_pre_link_digest_rows():
    """升级前落库的旧摘要事实，同 key 重放必须按重放处理而不是伪冲突。"""
    from src.apps.message.models import UserMessage
    from src.apps.plugin.core.invocation import InvocationContextManager, create_invocation_context
    from src.apps.plugin.models import Plugin, PluginNotificationDelivery
    from src.apps.user_manager.models import User

    plugin_id = f'notify-legacy-{secrets.token_hex(4)}'
    plugin = Plugin.objects.create(
        name=plugin_id,
        version='1.0.0',
        manifest={},
        directory_name=plugin_id,
        permissions=['notification.send'],
        approved_permissions=['notification.send'],
    )
    active = User.objects.create(
        userName=f'notify-legacy-{secrets.token_hex(4)}',
        password='x',
        passwordSalt=secrets.token_hex(16),
        disable=False,
    )
    request = NotificationSendRequest(
        plugin_id=plugin_id,
        user_ids=[active.id],
        title='旧摘要兼容',
        content='升级后重放',
        level='info',
        metadata={'event': 'job.failed'},
        idempotency_key='legacy-replay:job-1',
    )
    adapter = NotificationPortAdapter()
    legacy_digest = adapter._legacy_payload_digest(request)
    PluginNotificationDelivery.objects.create(
        plugin=plugin,
        idempotency_key=request.idempotency_key,
        payload_digest=legacy_digest,
        delivered_count=1,
        skipped_count=0,
        final_user_id=active.id,
        project_ids=[],
        invocation_id='legacy-invocation',
        source='event',
    )

    invocation = create_invocation_context(
        caller_plugin_id='system',
        target_plugin_id=plugin_id,
        capability='plugin.worker',
        callable_name='notification-test',
        actor_user_id=active.id,
        project_ids=(),
        request_id='notification-legacy-1',
    )
    with InvocationContextManager(invocation):
        result = adapter.send(request)

    assert result.replayed is True
    # 旧事实已投递过，不能重复给用户发一条
    assert UserMessage.objects.filter(user_id=active.id).count() == 0


@pytest.mark.django_db(transaction=True)
def test_notification_port_persists_site_link_to_message():
    """插件通知的跳转地址必须真实落到 Message 表，而不是仅存在于请求对象。"""
    from src.apps.message.models import Message, UserMessage
    from src.apps.plugin.core.invocation import InvocationContextManager, create_invocation_context
    from src.apps.plugin.models import Plugin
    from src.apps.user_manager.models import User

    plugin_id = f'notify-link-{secrets.token_hex(4)}'
    Plugin.objects.create(
        name=plugin_id,
        version='1.0.0',
        manifest={},
        directory_name=plugin_id,
        permissions=['notification.send'],
        approved_permissions=['notification.send'],
    )
    active = User.objects.create(
        userName=f'notify-link-{secrets.token_hex(4)}',
        password='x',
        passwordSalt=secrets.token_hex(16),
        disable=False,
    )
    request = NotificationSendRequest(
        plugin_id=plugin_id,
        user_ids=[active.id],
        title='任务失败',
        content='训练任务 abc 运行失败',
        level='error',
        link_url='/plugins/sample-plugin/jobs/abc',
        link_label='查看任务',
        idempotency_key='link-delivery:job-abc',
    )
    invocation = create_invocation_context(
        caller_plugin_id='system',
        target_plugin_id=plugin_id,
        capability='plugin.worker',
        callable_name='notification-test',
        actor_user_id=active.id,
        project_ids=(),
        request_id='notification-link-1',
    )
    with InvocationContextManager(invocation):
        result = NotificationPortAdapter().send(request)

    assert result.delivered_count == 1
    user_message = UserMessage.objects.select_related('message').get(user_id=active.id)
    assert user_message.message.link_url == '/plugins/sample-plugin/jobs/abc'
    assert user_message.message.link_label == '查看任务'
    assert Message.objects.filter(link_url='/plugins/sample-plugin/jobs/abc').count() == 1


@pytest.mark.django_db(transaction=True)
def test_notification_idempotency_binds_canonical_trusted_project_scope():
    from src.apps.message.models import UserMessage
    from src.apps.plugin.core.invocation import InvocationContextManager, create_invocation_context
    from src.apps.plugin.models import Plugin, PluginNotificationDelivery
    from src.apps.user_manager.models import User

    plugin_id = f'notify-project-scope-{secrets.token_hex(4)}'
    Plugin.objects.create(
        name=plugin_id,
        version='1.0.0',
        manifest={},
        directory_name=plugin_id,
        permissions=['notification.send'],
        approved_permissions=['notification.send'],
    )
    recipient = User.objects.create(
        userName=f'notify-project-scope-user-{secrets.token_hex(4)}',
        password='x',
        passwordSalt=secrets.token_hex(16),
        disable=False,
    )
    other_actor = User.objects.create(
        userName=f'notify-project-scope-other-{secrets.token_hex(4)}',
        password='x',
        passwordSalt=secrets.token_hex(16),
        disable=False,
    )
    request = NotificationSendRequest(
        plugin_id=plugin_id,
        user_ids=[recipient.id],
        title='project scoped notification',
        content='one delivery fact',
        idempotency_key='project-scope-delivery-1',
    )
    adapter = NotificationPortAdapter()

    def send_in_scope(
        project_ids,
        *,
        capability,
        request_id,
        actor_user_id=recipient.id,
    ):
        invocation = create_invocation_context(
            caller_plugin_id='system',
            target_plugin_id=plugin_id,
            capability=capability,
            callable_name='notification-project-scope-test',
            actor_user_id=actor_user_id,
            project_ids=project_ids,
            request_id=request_id,
        )
        with InvocationContextManager(invocation):
            return adapter.send(request)

    first = send_in_scope(
        ('project-b', 'project-a'),
        capability='plugin.worker',
        request_id='notification-project-scope-worker',
    )
    replay = send_in_scope(
        ('project-a', 'project-b'),
        capability='plugin.api',
        request_id='notification-project-scope-api',
    )

    assert first.replayed is False
    assert replay.replayed is True
    for index, project_ids in enumerate(((), ('project-a',), ('project-c',))):
        with pytest.raises(PluginConflictError, match='不同项目范围'):
            send_in_scope(
                project_ids,
                capability='plugin.worker',
                request_id=f'notification-project-scope-conflict-{index}',
            )
    with pytest.raises(PluginConflictError, match='最终用户'):
        send_in_scope(
            ('project-a', 'project-b'),
            capability='plugin.worker',
            request_id='notification-project-scope-other-user',
            actor_user_id=other_actor.id,
        )

    delivery = PluginNotificationDelivery.objects.get(plugin__name=plugin_id)
    assert delivery.project_ids == ['project-a', 'project-b']
    assert delivery.invocation_id == 'notification-project-scope-worker'
    assert delivery.source == 'worker'
    assert UserMessage.objects.filter(user_id=recipient.id).count() == 1
    PluginNotificationDelivery.objects.filter(pk=delivery.pk).update(
        project_ids=['project-b', 'project-a', 'project-a'],
    )
    with pytest.raises(PluginConflictError, match='项目范围事实无效'):
        send_in_scope(
            ('project-a', 'project-b'),
            capability='plugin.worker',
            request_id='notification-project-scope-corrupt-fact',
        )


@pytest.mark.django_db(transaction=True)
def test_notification_port_preserves_unrelated_integrity_error(monkeypatch):
    from src.apps.message.services.notification_service import NotificationService
    from src.apps.plugin.models import Plugin, PluginNotificationDelivery
    from src.apps.user_manager.models import User

    plugin_id = f'notify-integrity-{secrets.token_hex(4)}'
    Plugin.objects.create(
        name=plugin_id,
        version='1.0.0',
        manifest={},
        directory_name=plugin_id,
        permissions=['notification.send'],
        approved_permissions=['notification.send'],
    )
    recipient = User.objects.create(
        userName=f'notify-integrity-user-{secrets.token_hex(4)}',
        password='x',
        passwordSalt=secrets.token_hex(16),
        disable=False,
    )

    def fail_delivery(**_kwargs):
        raise IntegrityError('unrelated message constraint')

    monkeypatch.setattr(NotificationService, 'send_messages_bulk', fail_delivery)
    with pytest.raises(IntegrityError, match='unrelated message constraint'):
        NotificationPortAdapter().send(NotificationSendRequest(
            plugin_id=plugin_id,
            user_ids=[recipient.id],
            title='integrity',
            content='must preserve original failure',
            idempotency_key='integrity-1',
        ))

    assert PluginNotificationDelivery.objects.filter(plugin__name=plugin_id).count() == 0


@pytest.mark.django_db(transaction=True)
def test_notification_audit_failure_rolls_back_user_visible_message(monkeypatch):
    from src.apps.audit.repositories.audit_repository import AuditRepository
    from src.apps.message.models import Message, UserMessage
    from src.apps.plugin.models import Plugin
    from src.apps.user_manager.models import User

    plugin_id = f'notify-audit-rollback-{secrets.token_hex(4)}'
    Plugin.objects.create(
        name=plugin_id,
        version='1.0.0',
        manifest={},
        directory_name=plugin_id,
        permissions=['notification.send'],
        approved_permissions=['notification.send'],
    )
    recipient = User.objects.create(
        userName=f'notify-audit-rollback-user-{secrets.token_hex(4)}',
        password='x',
        passwordSalt=secrets.token_hex(16),
        disable=False,
    )

    def fail_audit(_record):
        raise RuntimeError('audit persistence unavailable')

    monkeypatch.setattr(AuditRepository, 'create_operation', fail_audit)
    with pytest.raises(RuntimeError, match='audit persistence unavailable'):
        NotificationPortAdapter().send(NotificationSendRequest(
            plugin_id=plugin_id,
            user_ids=[recipient.id],
            title='atomic audit',
            content='must roll back',
        ))

    assert UserMessage.objects.filter(user_id=recipient.id).count() == 0
    assert Message.objects.filter(title='atomic audit').count() == 0


@pytest.mark.django_db(transaction=True)
def test_notification_gateway_rate_limits_every_site_delivery_attempt(monkeypatch):
    from src.apps.audit.models import Audit
    from src.apps.plugin.core.invocation import InvocationContextManager, create_invocation_context
    from src.apps.plugin.core.sdk_adapter import PluginCapabilityGateway

    calls = []

    def send(_adapter, request, **_kwargs):
        calls.append(request)
        return NotificationSendResult(delivered_count=1, skipped_count=0, replayed=False)

    monkeypatch.setattr(NotificationPortAdapter, 'send', send)
    plugin_id = 'notification-rate-plugin'
    context = SimpleNamespace(
        permissions=['notification.send'],
        has_permission=lambda permission: permission == 'notification.send',
        capability_set=SimpleNamespace(system_operations=(), plugin_models=()),
    )
    gateway = PluginCapabilityGateway(
        SimpleNamespace(plugin_id=plugin_id, context=context),
        {'api_version': 2},
    )
    invocation = create_invocation_context(
        caller_plugin_id='system',
        target_plugin_id=plugin_id,
        capability='plugin.worker',
        callable_name='notification-rate-test',
        request_id='notification-rate-1',
    )
    payload = {
        'user_ids': [1],
        'title': 'rate',
        'content': 'bounded',
        'level': 'info',
    }

    with InvocationContextManager(invocation):
        for _index in range(20):
            assert gateway.call('messages.send', payload) == {
                'delivered_count': 1,
                'skipped_count': 0,
                'replayed': False,
            }
        with pytest.raises(PermissionError, match='速率限制'):
            gateway.call('messages.send', payload)

    assert len(calls) == 20
    audit = Audit.objects.get(action_id='plugin.notification.send')
    assert audit.extension.payload['result'] == 'failed'
    assert audit.extension.payload['failure_type'] == 'PermissionError'
    assert audit.extension.payload['recipient_count'] == 1
    assert 'bounded' not in audit.content


@pytest.mark.django_db(transaction=True)
def test_notification_gateway_bounds_unauthorized_attempts_and_failure_audits():
    from src.apps.audit.models import Audit
    from src.apps.plugin.core.invocation import InvocationContextManager, create_invocation_context
    from src.apps.plugin.core.sdk_adapter import PluginCapabilityGateway

    plugin_id = 'notification-unauthorized-rate-plugin'
    context = SimpleNamespace(
        permissions=[],
        has_permission=lambda _permission: False,
        capability_set=SimpleNamespace(system_operations=(), plugin_models=()),
    )
    gateway = PluginCapabilityGateway(
        SimpleNamespace(plugin_id=plugin_id, context=context),
        {'api_version': 2},
    )
    invocation = create_invocation_context(
        caller_plugin_id='system',
        target_plugin_id=plugin_id,
        capability='plugin.worker',
        callable_name='notification-unauthorized-rate-test',
        request_id='notification-unauthorized-rate-1',
    )
    payload = {
        'user_ids': [1],
        'title': 'unauthorized title',
        'content': 'unauthorized secret content',
        'level': 'info',
    }

    with InvocationContextManager(invocation):
        for _index in range(25):
            with pytest.raises(PermissionError):
                gateway.call('messages.send', payload)

    audits = list(Audit.objects.filter(action_id='plugin.notification.send'))
    assert len(audits) == 21
    assert all(audit.extension.payload['result'] == 'failed' for audit in audits)
    assert all(audit.extension.payload['failure_type'] == 'PermissionError' for audit in audits)
    assert all('unauthorized title' not in audit.content for audit in audits)
    assert all('unauthorized secret content' not in audit.content for audit in audits)


def test_notification_attempt_gate_is_atomic_under_concurrent_calls():
    from src.apps.plugin.core.sdk_adapter import PluginCapabilityGateway

    plugin_id = 'notification-rate-concurrency-plugin'
    gateway = PluginCapabilityGateway(
        SimpleNamespace(
            plugin_id=plugin_id,
            context=SimpleNamespace(
                permissions=['notification.send'],
                has_permission=lambda permission: permission == 'notification.send',
                capability_set=SimpleNamespace(system_operations=(), plugin_models=()),
            ),
        ),
        {'api_version': 2},
    )
    worker_count = 48
    barrier = threading.Barrier(worker_count)

    def attempt():
        barrier.wait()
        try:
            permit = gateway._check_notification_attempt_rate()
        except PermissionError as exc:
            return (False, exc.audit_event)
        NotificationPortAdapter._discard_attempt_permit(permit)
        return (True, False)

    with ThreadPoolExecutor(max_workers=worker_count) as executor:
        outcomes = list(executor.map(lambda _index: attempt(), range(worker_count)))

    assert sum(allowed for allowed, _audit_event in outcomes) == 20
    assert sum(audit_event for _allowed, audit_event in outcomes) == 1


@pytest.mark.django_db(transaction=True)
def test_notification_attempt_permit_is_one_shot_unforgeable_and_consumed_atomically(
    monkeypatch,
):
    from src.apps.plugin.core.port_adapters import _NotificationAttemptPermit

    plugin_id = f'notification-permit-{secrets.token_hex(4)}'
    calls = []

    def deliver(_adapter, request, _identity, *, payload_digest):
        calls.append((request.plugin_id, payload_digest))
        return NotificationSendResult(delivered_count=1, skipped_count=0, replayed=False)

    monkeypatch.setattr(NotificationPortAdapter, '_deliver', deliver)
    monkeypatch.setattr(
        NotificationPortAdapter,
        '_audit_failure',
        staticmethod(lambda *_args, **_kwargs: None),
    )
    request = NotificationSendRequest(
        plugin_id=plugin_id,
        user_ids=[1],
        title='permit',
        content='one shot',
    )
    permit = NotificationPortAdapter._begin_attempt(plugin_id)
    assert NotificationPortAdapter().send(
        request,
        _attempt_permit=permit,
    ).delivered_count == 1
    with pytest.raises(PermissionError, match='凭据'):
        NotificationPortAdapter().send(request, _attempt_permit=permit)
    with pytest.raises(PermissionError, match='凭据'):
        NotificationPortAdapter().send(
            request,
            _attempt_permit=_NotificationAttemptPermit(plugin_id),
        )

    other_plugin_id = f'{plugin_id}-other'
    cross_permit = NotificationPortAdapter._begin_attempt(other_plugin_id)
    with pytest.raises(PermissionError, match='凭据'):
        NotificationPortAdapter().send(request, _attempt_permit=cross_permit)
    with pytest.raises(PermissionError, match='凭据'):
        NotificationPortAdapter().send(
            NotificationSendRequest(
                plugin_id=other_plugin_id,
                user_ids=[1],
                title='permit',
                content='cross plugin permit already consumed',
            ),
            _attempt_permit=cross_permit,
        )

    concurrent_permit = NotificationPortAdapter._begin_attempt(plugin_id)
    worker_count = 24
    barrier = threading.Barrier(worker_count)

    def consume_once():
        barrier.wait()
        try:
            NotificationPortAdapter().send(
                request,
                _attempt_permit=concurrent_permit,
            )
        except PermissionError:
            return False
        return True

    with ThreadPoolExecutor(max_workers=worker_count) as executor:
        outcomes = list(executor.map(lambda _index: consume_once(), range(worker_count)))

    assert sum(outcomes) == 1
    assert len(calls) == 2


def test_notification_attempt_permit_uses_registry_plugin_and_expires(monkeypatch):
    from src.apps.plugin.core import port_adapters as module

    clock = {'now': 100.0}
    monkeypatch.setattr(module.time, 'monotonic', lambda: clock['now'])
    source_plugin = f'notification-permit-source-{secrets.token_hex(4)}'
    forged_plugin = f'notification-permit-forged-{secrets.token_hex(4)}'

    permit = NotificationPortAdapter._begin_attempt(source_plugin)
    object.__setattr__(permit, 'plugin_id', forged_plugin)
    assert NotificationPortAdapter._consume_attempt_permit(permit) == source_plugin
    assert len(NotificationPortAdapter._rate_windows[source_plugin]) == 1
    assert forged_plugin not in NotificationPortAdapter._rate_windows

    expired = NotificationPortAdapter._begin_attempt(source_plugin)
    clock['now'] = 111.0
    with pytest.raises(PermissionError, match='凭据'):
        NotificationPortAdapter._consume_attempt_permit(expired)
    assert expired not in NotificationPortAdapter._issued_attempt_permits


def test_notification_stale_audit_failure_cannot_release_new_window_claim(monkeypatch):
    from src.apps.plugin.core import port_adapters as module
    from src.apps.plugin.core.port_adapters import _NotificationPortRateLimitError

    clock = {'now': 200.0}
    monkeypatch.setattr(module.time, 'monotonic', lambda: clock['now'])
    plugin_id = f'notification-audit-generation-{secrets.token_hex(4)}'

    for _index in range(20):
        NotificationPortAdapter._check_attempt_rate(plugin_id)
    with pytest.raises(_NotificationPortRateLimitError) as old_error:
        NotificationPortAdapter._check_attempt_rate(plugin_id)
    assert old_error.value.audit_event is True

    clock['now'] = 211.0
    NotificationPortAdapter._check_attempt_rate(plugin_id)
    for _index in range(19):
        NotificationPortAdapter._check_attempt_rate(plugin_id)
    with pytest.raises(_NotificationPortRateLimitError) as new_error:
        NotificationPortAdapter._check_attempt_rate(plugin_id)
    assert new_error.value.audit_event is True
    assert new_error.value.audit_claim is not old_error.value.audit_claim

    NotificationPortAdapter._release_rate_limit_audit_claim(
        plugin_id,
        old_error.value.audit_claim,
    )
    with pytest.raises(_NotificationPortRateLimitError) as still_reported:
        NotificationPortAdapter._check_attempt_rate(plugin_id)
    assert still_reported.value.audit_event is False

    NotificationPortAdapter._release_rate_limit_audit_claim(
        plugin_id,
        new_error.value.audit_claim,
    )
    with pytest.raises(_NotificationPortRateLimitError) as retryable:
        NotificationPortAdapter._check_attempt_rate(plugin_id)
    assert retryable.value.audit_event is True


@pytest.mark.django_db(transaction=True)
def test_notification_rate_limit_retries_audit_claim_after_persistence_failure(monkeypatch):
    plugin_id = f'notification-audit-claim-{secrets.token_hex(4)}'
    request = NotificationSendRequest(
        plugin_id=plugin_id,
        user_ids=[1],
        title='rate audit',
        content='retry audit persistence',
    )
    monkeypatch.setattr(
        NotificationPortAdapter,
        '_deliver',
        lambda *_args, **_kwargs: NotificationSendResult(1, 0, False),
    )
    for _index in range(20):
        NotificationPortAdapter().send(request)

    audit_attempts = []

    def persist_audit(*_args, **_kwargs):
        audit_attempts.append('attempt')
        if len(audit_attempts) == 1:
            raise RuntimeError('audit unavailable')

    monkeypatch.setattr(
        NotificationPortAdapter,
        '_audit_failure',
        staticmethod(persist_audit),
    )
    with pytest.raises(PermissionError, match='速率限制'):
        NotificationPortAdapter().send(request)
    with pytest.raises(PermissionError, match='速率限制'):
        NotificationPortAdapter().send(request)

    assert audit_attempts == ['attempt', 'attempt']


def test_notification_gateway_retries_rate_audit_claim_after_persistence_failure(monkeypatch):
    from src.apps.plugin.core.sdk_adapter import PluginCapabilityGateway

    plugin_id = f'notification-gateway-audit-claim-{secrets.token_hex(4)}'
    request = NotificationSendRequest(
        plugin_id=plugin_id,
        user_ids=[1],
        title='gateway rate audit',
        content='retry gateway audit persistence',
    )
    monkeypatch.setattr(
        NotificationPortAdapter,
        '_deliver',
        lambda *_args, **_kwargs: NotificationSendResult(1, 0, False),
    )
    for _index in range(20):
        NotificationPortAdapter().send(request)

    gateway = PluginCapabilityGateway(
        SimpleNamespace(
            plugin_id=plugin_id,
            context=SimpleNamespace(
                permissions=['notification.send'],
                has_permission=lambda permission: permission == 'notification.send',
                capability_set=SimpleNamespace(system_operations=(), plugin_models=()),
            ),
        ),
        {'api_version': 2},
    )
    audit_attempts = []

    def persist_audit(_gateway, _payload, _exc):
        audit_attempts.append('attempt')
        if len(audit_attempts) == 1:
            raise RuntimeError('gateway audit unavailable')

    monkeypatch.setattr(
        PluginCapabilityGateway,
        '_audit_notification_failure',
        persist_audit,
    )
    payload = {
        'user_ids': [1],
        'title': 'gateway rate audit',
        'content': 'retry gateway audit persistence',
    }
    with pytest.raises(PermissionError, match='速率限制'):
        gateway.call('messages.send', payload)
    with pytest.raises(PermissionError, match='速率限制'):
        gateway.call('messages.send', payload)

    assert audit_attempts == ['attempt', 'attempt']


@pytest.mark.django_db(transaction=True)
def test_notification_port_rate_limit_is_shared_across_adapter_instances(monkeypatch):
    from src.apps.audit.models import Audit

    calls = []

    def deliver(_adapter, request, _identity, *, payload_digest):
        calls.append((request.plugin_id, payload_digest))
        return NotificationSendResult(delivered_count=1, skipped_count=0, replayed=False)

    monkeypatch.setattr(NotificationPortAdapter, '_deliver', deliver)
    plugin_id = f'notification-port-rate-{secrets.token_hex(4)}'
    request = NotificationSendRequest(
        plugin_id=plugin_id,
        user_ids=[1],
        title='rate',
        content='shared port gate',
    )

    for _index in range(20):
        assert NotificationPortAdapter().send(request).delivered_count == 1
    with pytest.raises(PermissionError, match='速率限制'):
        NotificationPortAdapter().send(request)
    with pytest.raises(PermissionError, match='速率限制'):
        NotificationPortAdapter().send(request)

    assert len(calls) == 20
    audit = Audit.objects.get(action_id='plugin.notification.send')
    assert audit.extension.payload['failure_type'] == 'PermissionError'
    assert audit.extension.payload['result'] == 'failed'
    assert 'shared port gate' not in audit.content


@pytest.mark.django_db(transaction=True)
def test_notification_rate_limit_is_shared_across_adapter_and_gateway(monkeypatch):
    from src.apps.audit.models import Audit
    from src.apps.plugin.core.invocation import InvocationContextManager, create_invocation_context
    from src.apps.plugin.core.sdk_adapter import PluginCapabilityGateway

    calls = []

    def deliver(_adapter, request, _identity, *, payload_digest):
        calls.append((request.plugin_id, payload_digest))
        return NotificationSendResult(delivered_count=1, skipped_count=0, replayed=False)

    monkeypatch.setattr(NotificationPortAdapter, '_deliver', deliver)
    plugin_id = f'notification-mixed-rate-{secrets.token_hex(4)}'
    request = NotificationSendRequest(
        plugin_id=plugin_id,
        user_ids=[1],
        title='rate',
        content='shared gateway and adapter gate',
    )
    for _index in range(20):
        assert NotificationPortAdapter().send(request).delivered_count == 1

    context = SimpleNamespace(
        permissions=['notification.send'],
        has_permission=lambda permission: permission == 'notification.send',
        capability_set=SimpleNamespace(system_operations=(), plugin_models=()),
    )
    gateway = PluginCapabilityGateway(
        SimpleNamespace(plugin_id=plugin_id, context=context),
        {'api_version': 2},
    )
    invocation = create_invocation_context(
        caller_plugin_id='system',
        target_plugin_id=plugin_id,
        capability='plugin.worker',
        callable_name='notification-mixed-rate-test',
        request_id='notification-mixed-rate-1',
    )
    payload = {
        'user_ids': [1],
        'title': 'rate',
        'content': 'shared gateway and adapter gate',
        'level': 'info',
    }
    with InvocationContextManager(invocation):
        for _index in range(21):
            with pytest.raises(PermissionError, match='速率限制'):
                gateway.call('messages.send', payload)

    audits = list(Audit.objects.filter(action_id='plugin.notification.send'))
    assert len(calls) == 20
    assert len(audits) == 1
    assert audits[0].extension.payload['failure_type'] == 'PermissionError'
    assert audits[0].extension.payload['result'] == 'failed'


def test_sdk_context_exposes_message_host_capability():
    gateway = _RecordingGateway()
    ctx = PluginContext('sample-plugin', gateway)

    result = ctx.messages.send({
        'user_ids': [1],
        'title': 'hello',
        'content': 'world',
        'level': 'info',
    })

    assert result['operation'] == 'messages.send'
    assert gateway.calls == [
        (
            'messages.send',
            ({'user_ids': [1], 'title': 'hello', 'content': 'world', 'level': 'info'},),
            {},
        ),
    ]
