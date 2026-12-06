from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from .test_deploy_key_control_plane import (
    CONSUMER_ID,
    KNOWN_HOSTS,
    PROJECT_ID,
    PUBLIC_KEY,
    PUBLIC_KEY_2,
    REPOSITORY_ID,
    _payload,
    _service,
)


def _expiry(**changes):
    return {
        'id': 'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee',
        'owner_plugin_id': 'training-workspace',
        'project_id': PROJECT_ID,
        'code_repository_id': REPOSITORY_ID,
        'consumer_resource_id': CONSUMER_ID,
        'purpose': 'code_snapshot',
        'gitea_repository_id': 900,
        'organization_name': 'sm-p-test',
        'repository_name': 'demo',
        'key_id': None,
        'operation': 'expire',
        'title': f'training-workspace-code_snapshot-{CONSUMER_ID[:8]}',
        'public_key': PUBLIC_KEY,
        'read_only': True,
        'attempts': 1,
        **changes,
    }


class KeyClient:
    def __init__(self, keys):
        self.keys = keys
        self.calls = []

    def request(self, method, path, *, params=None, json=None):
        self.calls.append((method, path, params))
        if method == 'GET':
            start = (params['page'] - 1) * params['limit']
            return [dict(row) for row in self.keys[start:start + params['limit']]]
        if method == 'DELETE':
            native_id = int(path.rsplit('/', 1)[1])
            self.keys = [row for row in self.keys if row['id'] != native_id]
            return None
        raise AssertionError(method)


def _run_expiry(client, *, binding=None, item=None):
    from backend.services.deploy_key import DeployKeyOutboxWorker, DeployKeyService

    completed = []
    failed = []
    revoked = []
    store = SimpleNamespace(
        claim_deploy_key_operation=lambda _now: item or _expiry(),
        get_deploy_key_binding=lambda **_identity: binding,
        mark_deploy_key_revoked=lambda **identity: revoked.append(identity),
        complete_deploy_key_operation=lambda *args: completed.append(args),
        fail_deploy_key_operation=lambda *args: failed.append(args),
    )
    result = DeployKeyOutboxWorker(
        store=store, deploy_key_service=DeployKeyService(client=client, store=store),
    ).process_one()
    return result, completed, failed, revoked


def test_snapshot_key_expiry_is_persisted_before_native_creation():
    service, client, _, queued, _ = _service()
    original = client.request

    def request(method, path, **kwargs):
        assert len(queued) == 1
        return original(method, path, **kwargs)

    client.request = request
    expires = int(datetime.now(timezone.utc).timestamp()) + 300
    service.ensure(_payload(purpose='code_snapshot', access='read', expires_at=expires))
    assert queued[0]['operation'] == 'expire'
    assert queued[0]['key_id'] is None
    assert queued[0]['public_key'] == PUBLIC_KEY
    assert queued[0]['available_at'] == datetime.fromtimestamp(expires, timezone.utc)
    assert queued[0]['read_only'] is True


def test_expiry_identity_fits_the_store_and_replay_keeps_the_deadline():
    service, _, _, queued, _ = _service()
    expires = int(datetime.now(timezone.utc).timestamp()) + 300
    request = _payload(purpose='code_snapshot', access='read', expires_at=expires, idempotency_key='x' * 160)
    service.ensure(request)
    service.ensure(request)
    assert queued[0] == queued[1]
    assert len(queued[0]['idempotency_key']) <= 160


def test_expiry_persistence_failure_does_not_create_a_native_key():
    service, client, _, _, _ = _service()

    def reject(**_kwargs):
        raise RuntimeError('storage unavailable')

    service._enqueue_revoke = reject
    with pytest.raises(RuntimeError, match='storage'):
        service.ensure(_payload(
            purpose='code_snapshot', access='read',
            expires_at=int(datetime.now(timezone.utc).timestamp()) + 300,
        ))
    assert client.calls == []


def test_native_creation_without_a_saved_binding_retains_its_expiry_intent():
    service, client, store, queued, _ = _service()

    def reject(_record):
        raise RuntimeError('binding storage unavailable')

    store.save_deploy_key_binding = reject
    with pytest.raises(RuntimeError, match='binding storage'):
        service.ensure(_payload(
            purpose='code_snapshot', access='read',
            expires_at=int(datetime.now(timezone.utc).timestamp()) + 300,
        ))
    assert len(client.keys) == len(queued) == 1
    native = KeyClient(client.keys)
    result, _, failed, revoked = _run_expiry(native, item={**_expiry(), **queued[0]})
    assert result['status'] == 'completed'
    assert native.keys == []
    assert failed == revoked == []


@pytest.mark.parametrize('expires', [None, True, 0, '300', -1, 9999999999])
def test_snapshot_key_rejects_missing_or_invalid_expiry(expires):
    service, client, _, queued, _ = _service()
    with pytest.raises(ValueError):
        service.ensure(_payload(purpose='code_snapshot', access='read', expires_at=expires))
    assert client.calls == []
    assert queued == []


def test_expiring_key_cannot_grant_write_access():
    service, client, _, queued, _ = _service()
    with pytest.raises(ValueError):
        service.ensure(_payload(expires_at=int(datetime.now(timezone.utc).timestamp()) + 300))
    assert client.calls == []
    assert queued == []


def test_policy_returns_only_owned_repository_public_connection_data():
    service, client, _, queued, audits = _service()
    request = {key: _payload()[key] for key in ('actor', 'project_id', 'code_repository_id')}
    assert service.policy(request) == {
        'project_id': PROJECT_ID,
        'code_repository_id': REPOSITORY_ID,
        'ssh_clone_url': 'ssh://git@git.panel.example.test:2222/sm-p-test/demo.git',
        'ssh_known_hosts': KNOWN_HOSTS + '\n',
    }
    assert client.calls == []
    assert queued == []
    assert audits[0][1] == 'scm.gitea.deploy_key.status'
    with pytest.raises(ValueError, match='unknown'):
        service.policy({**request, 'private_key': PUBLIC_KEY})


@pytest.mark.parametrize('field,value', [
    ('owner_plugin_id', 'other-plugin'),
    ('project_id', CONSUMER_ID),
])
def test_policy_rejects_foreign_repository_before_native_io(field, value):
    service, client, store, _, _ = _service()
    store.repository[field] = value
    with pytest.raises(PermissionError):
        service.policy({key: _payload()[key] for key in ('actor', 'project_id', 'code_repository_id')})
    assert client.calls == []


@pytest.mark.parametrize('context', ['actor', 'project'])
def test_policy_rejects_an_invocation_outside_its_trusted_scope(monkeypatch, context):
    from backend.services import deploy_key_control_plane

    if context == 'actor':
        monkeypatch.setattr(deploy_key_control_plane, 'get_actor_user_id', lambda _default: 99)
    else:
        monkeypatch.setattr(deploy_key_control_plane, 'get_invocation_project_ids', lambda: (CONSUMER_ID,))
    service, client, _, _, _ = _service()
    with pytest.raises(PermissionError):
        service.policy({key: _payload()[key] for key in ('actor', 'project_id', 'code_repository_id')})
    assert client.calls == []


def test_archived_repository_allows_key_cleanup_but_not_new_key():
    service, _, store, queued, _ = _service()
    service.ensure(_payload())
    store.repository['state'] = 'archived'
    request = {key: _payload()[key] for key in ('actor', 'project_id', 'code_repository_id', 'consumer_resource_id', 'purpose')}
    assert service.status(request)['state'] == 'active'
    assert service.revoke({**request, 'reason': 'snapshot ended', 'idempotency_key': 'cleanup-archived'})['state'] == 'revoking'
    assert queued[-1]['operation'] == 'revoke'
    with pytest.raises(LookupError):
        service.ensure(_payload())


def test_expiry_finds_orphan_by_exact_title_and_public_key_on_later_page():
    item = _expiry()
    client = KeyClient([
        *({'id': index, 'title': 'foreign', 'key': PUBLIC_KEY_2} for index in range(1, 101)),
        {'id': 101, 'title': item['title'], 'key': PUBLIC_KEY},
        {'id': 102, 'title': item['title'], 'key': PUBLIC_KEY_2},
        {'id': 103, 'title': 'other-title', 'key': PUBLIC_KEY},
    ])
    result, completed, failed, revoked = _run_expiry(client)
    assert result['status'] == 'completed'
    assert len(completed) == 1
    assert failed == []
    assert revoked == []
    assert {row['id'] for row in client.keys} == set(range(1, 104)) - {101}
    assert [call[2]['page'] for call in client.calls if call[0] == 'GET'] == [1, 2, 1, 2]


def test_expiry_known_native_id_is_revoked_even_when_title_lookup_finds_nothing():
    from backend.services.deploy_key import DeployKeyService

    item = _expiry()
    binding = {
        'project_id': PROJECT_ID, 'key_id': 77, 'title': item['title'],
        'key_fingerprint': DeployKeyService.fingerprint(PUBLIC_KEY),
    }
    client = KeyClient([])
    result, _, failed, revoked = _run_expiry(client, binding=binding)
    assert result['status'] == 'completed'
    assert failed == []
    assert revoked[0]['expected_key_id'] == 77
    assert [call[1] for call in client.calls if call[0] == 'DELETE'] == ['/repos/sm-p-test/demo/keys/77']


def test_expiry_does_not_mark_a_rotated_binding_revoked():
    from backend.services.deploy_key import DeployKeyService

    item = _expiry()
    client = KeyClient([{'id': 77, 'title': item['title'], 'key': PUBLIC_KEY}])
    binding = {
        'project_id': PROJECT_ID, 'key_id': 78, 'title': item['title'],
        'key_fingerprint': DeployKeyService.fingerprint(PUBLIC_KEY_2),
    }
    result, _, failed, revoked = _run_expiry(client, binding=binding)
    assert result['status'] == 'completed'
    assert failed == []
    assert revoked == []
    assert client.keys == []


def test_unstable_key_listing_retries_without_deleting():
    item = _expiry()
    client = KeyClient([{'id': 77, 'title': item['title'], 'key': PUBLIC_KEY}])
    request = client.request

    def change_on_second_read(method, path, **kwargs):
        if method == 'GET' and client.calls:
            client.keys = []
        return request(method, path, **kwargs)

    client.request = change_on_second_read
    result, completed, failed, revoked = _run_expiry(client)
    assert result['status'] == 'retry'
    assert len(failed) == 1
    assert completed == revoked == []
    assert all(call[0] == 'GET' for call in client.calls)


def test_expiry_upstream_failure_cannot_be_reported_as_absence():
    from backend.client import GiteaApiError

    client = KeyClient([])

    def reject(*_args, **_kwargs):
        raise GiteaApiError('unavailable', status_code=503)

    client.request = reject
    result, completed, failed, revoked = _run_expiry(client)
    assert result['status'] == 'retry'
    assert len(failed) == 1
    assert completed == revoked == []


def test_expiry_worker_revisits_completed_intents_before_draining(monkeypatch):
    import backend

    calls = []
    store = SimpleNamespace(
        requeue_deploy_key_expiry_checks=lambda now, **kwargs: calls.append(('revisit', now, kwargs)),
        claim_deploy_key_operation=lambda now: calls.append(('claim', now)) or None,
    )
    monkeypatch.setattr(backend, '_plugin_instance', SimpleNamespace(
        _data_repository=lambda: store, build_client=lambda: KeyClient([]),
    ))
    assert backend._deploy_key_worker({'batch_size': 7}) == {'completed': 0, 'retried': 0}
    assert [call[0] for call in calls] == ['revisit', 'claim']
    assert calls[0][2] == {'limit': 7}


@pytest.mark.parametrize('state,expected', [('pending', 'revoking'), ('processing', 'revoking'), ('completed', 'revoked')])
def test_orphan_status_reports_the_actual_expiry_operation_result(state, expected):
    service, client, store, _, _ = _service()
    item = _expiry(state=state)
    store.get_deploy_key_expiry = lambda **_identity: item
    status = service.status({key: _payload(purpose='code_snapshot')[key]
        for key in ('actor', 'project_id', 'code_repository_id', 'consumer_resource_id', 'purpose')})
    assert status['state'] == expected
    assert status['grant_id'] == item['id']
    assert client.calls == []


def test_completed_expiry_rechecks_are_bounded_and_exclude_other_operations():
    from backend.repositories import ScmDataRepository
    from src.plugin_sdk.runtime import bind_context
    from .test_v3_data_repository import _deploy_key_binding_host

    now = datetime.now(timezone.utc)
    host = _deploy_key_binding_host()
    host.gateway.fixed_time = int(now.timestamp())
    with bind_context(host.context()):
        store = ScmDataRepository()
        for index in range(3):
            item = _expiry()
            item.pop('id')
            item.update(available_at=now - timedelta(seconds=1), idempotency_key=f'expiry-{index}')
            created = store.enqueue_deploy_key_operation(item)
            store.complete_deploy_key_operation(created['id'], now)
        other = _expiry(operation='create')
        other.pop('id')
        other.update(available_at=now, idempotency_key='create-completed')
        created = store.enqueue_deploy_key_operation(other)
        store.complete_deploy_key_operation(created['id'], now)
        assert store.requeue_deploy_key_expiry_checks(now) == 0
        later = now + timedelta(minutes=31)
        assert store.requeue_deploy_key_expiry_checks(later, limit=2) == 2
        assert store.requeue_deploy_key_expiry_checks(later, limit=2) == 1
        assert store.requeue_deploy_key_expiry_checks(later, limit=2) == 0


def test_expiry_before_its_deadline_cannot_be_claimed():
    from backend.repositories import ScmDataRepository
    from src.plugin_sdk.runtime import bind_context
    from .test_v3_data_repository import _deploy_key_binding_host

    now = datetime.now(timezone.utc)
    with bind_context(_deploy_key_binding_host().context()):
        store = ScmDataRepository()
        item = _expiry()
        item.pop('id')
        item.update(available_at=now + timedelta(minutes=5), idempotency_key='future-expiry')
        created = store.enqueue_deploy_key_operation(item)
        assert store.claim_deploy_key_operation(now) is None
        assert store.claim_deploy_key_operation(now + timedelta(minutes=5))['id'] == created['id']


@pytest.mark.parametrize('limit', [True, 0, -1, 101, '20'])
def test_expiry_recheck_rejects_invalid_batch_size(limit):
    from backend.repositories import ScmDataRepository
    from src.plugin_sdk.runtime import bind_context
    from .test_v3_data_repository import _deploy_key_binding_host

    with bind_context(_deploy_key_binding_host().context()):
        with pytest.raises(ValueError):
            ScmDataRepository().requeue_deploy_key_expiry_checks(datetime.now(timezone.utc), limit=limit)
