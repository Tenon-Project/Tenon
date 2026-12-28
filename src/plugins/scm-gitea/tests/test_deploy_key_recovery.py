"""scm-gitea 插件部署密钥恢复测试：缺失绑定与歧义原生身份的撤销恢复。"""

from uuid import uuid4

import pytest

from .test_deploy_key_control_plane import CONSUMER_ID, PROJECT_ID, REPOSITORY_ID, PUBLIC_KEY, PUBLIC_KEY_2, _payload, _service
from .test_deploy_key_expiry import KeyClient, _run_expiry


def _controller():
    """构造带内存恢复记录表的测试控制器。"""
    service, client, store, queued, audits = _service()
    records = {}

    def enqueue(**value):
        """记录入队操作，并为 revoke_matching 条目登记恢复记录。"""
        queued.append(value)
        if value['operation'] == 'revoke_matching':
            records.setdefault(value['idempotency_key'], {'id': str(uuid4()), **value, 'state': 'pending'})

    def get_recovery(**scope):
        """按作用域条件查找恢复记录，不匹配时返回 None。"""
        row = records.get(scope['idempotency_key'])
        if row is None or any(row[key] != value for key, value in scope.items()):
            return None
        return dict(row)

    service._enqueue_revoke = enqueue
    store.get_deploy_key_recovery = get_recovery
    return service, client, store, queued, records, audits


def _request(**changes):
    """构造默认的恢复撤销请求，可用 changes 覆盖字段。"""
    base = _payload()
    return {key: base[key] for key in ('actor', 'project_id', 'code_repository_id', 'consumer_resource_id', 'purpose')} | {
        'reason': 'workspace deleted', 'idempotency_key': 'delete-workspace-native-key',
        'public_key': PUBLIC_KEY, 'access': 'write', **changes,
    }


def test_missing_binding_is_pending_until_worker_removes_the_exact_orphan():
    """验证绑定缺失时保持 pending，直到 worker 移除精确孤儿密钥。"""
    service, _, _, queued, records, audits = _controller()
    first = service.revoke(_request())
    assert first['state'] == 'revoking'
    assert queued[0]['operation'] == 'revoke_matching'
    assert queued[0]['read_only'] is False
    row = next(iter(records.values()))
    client = KeyClient([{'id': 77, 'title': row['title'], 'key': PUBLIC_KEY}])
    result, completed, failed, _ = _run_expiry(client, item=row)
    assert result['status'] == 'completed' and len(completed) == 1 and not failed
    assert client.keys == []
    row['state'] = 'completed'
    second = service.revoke(_request())
    assert second['state'] == 'revoked'
    assert second['grant_id'] == first['grant_id']
    assert len(records) == 1
    assert all(audit[1] == 'scm.gitea.deploy_key.revoke' for audit in audits)


@pytest.mark.parametrize('public_key', ['', PUBLIC_KEY])
def test_ambiguous_native_identity_cannot_be_deleted_or_reported_absent(public_key):
    """验证歧义的原生身份既不能被删除也不能被报告为不存在。"""
    service, _, _, _, records, _ = _controller()
    assert service.revoke(_request(public_key=public_key))['state'] == 'revoking'
    row = next(iter(records.values()))
    client = KeyClient([{'id': 77, 'title': row['title'], 'key': PUBLIC_KEY_2}])
    result, completed, failed, _ = _run_expiry(client, item=row)
    assert result['status'] == 'retry' and not completed and len(failed) == 1
    assert client.keys[0]['id'] == 77
    assert not [call for call in client.calls if call[0] == 'DELETE']
    assert service.revoke(_request(public_key=public_key))['state'] == 'revoking'


def test_without_public_key_only_native_observed_absence_can_complete():
    """验证无公钥时只有原生观测到的缺失才允许完成。"""
    service, _, _, _, records, _ = _controller()
    assert service.revoke(_request(public_key=''))['state'] == 'revoking'
    row = next(iter(records.values()))
    client = KeyClient([{'id': 88, 'title': 'unrelated', 'key': PUBLIC_KEY_2}])
    result, completed, failed, _ = _run_expiry(client, item=row)
    assert result['status'] == 'completed' and len(completed) == 1 and not failed
    assert not [call for call in client.calls if call[0] == 'DELETE']
    row['state'] = 'completed'
    assert service.revoke(_request(public_key=''))['state'] == 'revoked'


@pytest.mark.parametrize('change', [
    {'public_key': 'ssh-rsa invalid'}, {'public_key': True}, {'access': 'admin'},
    {'project_id': str(uuid4())}, {'private_key': 'must-not-be-accepted'},
])
def test_recovery_rejects_bad_identity_before_enqueue(change):
    """验证非法身份在入队之前即被拒绝。"""
    service, client, _, queued, _, _ = _controller()
    with pytest.raises((ValueError, PermissionError)):
        service.revoke(_request(**change))
    assert queued == [] and client.calls == []


def test_completed_recovery_intents_are_registered_for_bounded_reinspection():
    """验证已完成的恢复意图被登记为有界重检。"""
    from pathlib import Path
    import yaml

    manifest = yaml.safe_load((Path(__file__).parents[1] / 'plugin.yaml').read_text())
    model = next(model for model in manifest['database_models'] if model['name'] == 'GiteaDeployKeyOutbox')
    assert 'in' in model['access']['filters']['operation']


def test_known_native_id_with_a_different_title_is_still_deleted_before_completion():
    """验证已知原生 ID 即使标题不同也先在完成前删除。"""
    from backend.services.deploy_key import DeployKeyService

    service, _, _, _, records, _ = _controller()
    service.revoke(_request())
    row = next(iter(records.values()))
    binding = {'project_id': PROJECT_ID, 'key_id': 77, 'title': row['title'],
        'key_fingerprint': DeployKeyService.fingerprint(PUBLIC_KEY)}
    client = KeyClient([{'id': 77, 'title': 'another-title', 'key': PUBLIC_KEY}])
    result, completed, failed, revoked = _run_expiry(client, item=row, binding=binding)
    assert result['status'] == 'completed' and completed and not failed
    assert client.keys == [] and revoked[0]['expected_key_id'] == 77


def test_failed_delete_of_a_known_native_id_cannot_mark_binding_revoked():
    """验证已知原生 ID 删除失败时不能标记绑定为已撤销。"""
    from backend.client import GiteaApiError
    from backend.services.deploy_key import DeployKeyService

    service, _, _, _, records, _ = _controller()
    service.revoke(_request())
    row = next(iter(records.values()))
    binding = {'project_id': PROJECT_ID, 'key_id': 77, 'title': row['title'],
        'key_fingerprint': DeployKeyService.fingerprint(PUBLIC_KEY)}
    client = KeyClient([{'id': 77, 'title': 'another-title', 'key': PUBLIC_KEY}])
    request = client.request

    def fail_delete(method, path, **kwargs):
        """模拟 DELETE 请求返回 503，其余方法透传。"""
        if method == 'DELETE':
            raise GiteaApiError('unavailable', status_code=503)
        return request(method, path, **kwargs)

    client.request = fail_delete
    result, completed, failed, revoked = _run_expiry(client, item=row, binding=binding)
    assert result['status'] == 'retry' and not completed and failed and not revoked
    assert client.keys[0]['id'] == 77


def test_old_public_identity_cannot_enqueue_revocation_of_the_new_binding_id():
    """迟到的旧材料撤销只能处理旧公钥，不能撤销新代绑定。"""
    service, _, store, queued, records, _ = _controller()
    current = service.ensure(_payload(public_key=PUBLIC_KEY_2))
    assert service.revoke(_request())['state'] == 'revoking'
    assert [item['operation'] for item in queued] == ['revoke_matching']
    assert all(item['key_id'] is None for item in queued)
    row = next(iter(records.values()))
    binding = next(iter(store.deploy_keys.values()))
    client = KeyClient([{'id': 77, 'title': row['title'], 'key': PUBLIC_KEY_2},
                        {'id': 88, 'title': row['title'], 'key': PUBLIC_KEY}])
    result, completed, failed, revoked = _run_expiry(client, item=row, binding=binding)
    assert result['status'] == 'completed' and completed and not failed and not revoked
    assert [key['id'] for key in client.keys] == [77]
    row['state'] = 'completed'
    assert service.revoke(_request())['state'] == 'revoked'
    assert next(iter(store.deploy_keys.values()))['key_fingerprint'] == current['fingerprint']
    assert not [item for item in queued if item['operation'] == 'revoke']


@pytest.mark.parametrize('change', [{'key_id': 99}, {'project_id': str(uuid4())},
                                   {'key_fingerprint': 'SHA256:unrelated'}])
def test_same_title_different_key_requires_exact_persisted_new_identity(change):
    """只有完整匹配持久新代身份才可排除同名公钥歧义。"""
    service, _, store, _, records, _ = _controller()
    service.ensure(_payload(public_key=PUBLIC_KEY_2))
    service.revoke(_request())
    row = next(iter(records.values()))
    binding = {**next(iter(store.deploy_keys.values())), **change}
    client = KeyClient([{'id': 77, 'title': row['title'], 'key': PUBLIC_KEY_2}])
    result, completed, failed, revoked = _run_expiry(client, item=row, binding=binding)
    assert result['status'] == 'retry' and failed and not completed and not revoked
    assert [key['id'] for key in client.keys] == [77]


def test_binding_without_native_id_needs_exact_fingerprint_before_marking_revoked():
    """验证无原生 ID 的绑定需精确指纹匹配才可标记为已撤销。"""
    from datetime import datetime, timezone
    from backend.repositories import ScmDataRepository
    from backend.services.deploy_key import DeployKeyService
    from src.plugin_sdk.runtime import bind_context
    from .test_v3_data_repository import _deploy_key_binding_host

    host = _deploy_key_binding_host()
    with bind_context(host.context()):
        store = ScmDataRepository()
        binding = store.save_deploy_key_binding({'owner_plugin_id': 'training-workspace', 'project_id': PROJECT_ID,
            'code_repository_id': REPOSITORY_ID, 'consumer_resource_id': CONSUMER_ID, 'purpose': 'interactive_git',
            'gitea_repository_id': 900, 'organization_name': 'sm-p-test', 'repository_name': 'demo',
            'key_id': 77, 'title': 'known-title', 'key_fingerprint': DeployKeyService.fingerprint(PUBLIC_KEY),
            'read_only': False, 'state': 'active'})
        host.gateway.declared_v3_models['GiteaDeployKeyBinding'].rows[0]['key_id'] = None
        scope = {'owner_plugin_id': 'training-workspace', 'code_repository_id': REPOSITORY_ID,
            'consumer_resource_id': CONSUMER_ID, 'purpose': 'interactive_git'}
        store.mark_deploy_key_revoked(**scope, expected_key_id=None, now=datetime.now(timezone.utc),
            expected_fingerprint=DeployKeyService.fingerprint(PUBLIC_KEY_2), expected_title='known-title')
        assert store.get_deploy_key_binding(**scope)['state'] == 'active'
        store.mark_deploy_key_revoked(**scope, expected_key_id=None, now=datetime.now(timezone.utc),
            expected_fingerprint=binding['key_fingerprint'], expected_title='known-title')
        assert store.get_deploy_key_binding(**scope)['state'] == 'revoked'
