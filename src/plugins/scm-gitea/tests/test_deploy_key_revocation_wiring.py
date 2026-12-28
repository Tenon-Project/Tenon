"""scm-gitea 插件部署密钥撤销接线测试：入队、worker 载荷校验与绑定标记。"""

from types import SimpleNamespace

import pytest


def payload(**changes):
    """构造默认的部署密钥撤销载荷，可用 changes 覆盖字段。"""
    return {'owner_plugin_id': 'workspace-provider', 'project_id': '123e4567-e89b-12d3-a456-426614174000',
            'code_repository_id': '11111111-1111-4111-8111-111111111111', 'consumer_resource_id': '22222222-2222-4222-8222-222222222222',
            'purpose': 'interactive_git', 'gitea_repository_id': 70, 'organization_name': 'sm-p-project', 'repository_name': 'repo',
            'title': 'private-editor-key', 'public_key': '', 'read_only': False, 'operation': 'revoke',
            'key_id': 81, 'idempotency_key': 'revoke-workspace-key-0001', **changes}


def test_deploy_key_enqueue_preserves_the_native_revocation_id(monkeypatch):
    """验证部署密钥入队保留原生撤销 ID 与操作类型。"""
    import backend
    queued = []
    plugin = backend.ScmGiteaPlugin()
    monkeypatch.setattr(plugin, '_data_repository', lambda: SimpleNamespace(enqueue_deploy_key_operation=lambda value: queued.append(value)))
    monkeypatch.setattr(plugin, 'host_enqueue_task', lambda *_args, **_kwargs: None)
    plugin._enqueue_deploy_key_operation(**payload())
    assert queued[0]['key_id'] == 81
    assert queued[0]['operation'] == 'revoke'


@pytest.mark.parametrize('key_id', [None, True, 0, -1, '81'])
def test_deploy_key_enqueue_rejects_unrevocable_ids_before_writing(monkeypatch, key_id):
    """验证不可撤销的密钥 ID 在写入存储之前即被拒绝。"""
    import backend
    plugin = backend.ScmGiteaPlugin()
    monkeypatch.setattr(plugin, '_data_repository', lambda: SimpleNamespace(enqueue_deploy_key_operation=lambda _value: pytest.fail('invalid key must not be queued')))
    with pytest.raises(ValueError):
        plugin._enqueue_deploy_key_operation(**payload(key_id=key_id))


@pytest.mark.parametrize('data', [[], False, '', {'unknown': 1}, {'batch_size': True},
                                 {'batch_size': '20'}, {'batch_size': 1.5},
                                 {'batch_size': 0}, {'batch_size': 101}])
def test_deploy_key_worker_rejects_invalid_payload_before_reading_store(monkeypatch, data):
    """畸形工作载荷不能触发数据库读取或原生请求。"""
    import backend
    plugin = SimpleNamespace(_data_repository=lambda: pytest.fail('invalid payload reached storage'))
    monkeypatch.setattr(backend, '_plugin_instance', plugin)
    with pytest.raises(ValueError):
        backend._deploy_key_worker(data)


def test_worker_does_not_complete_a_revocation_with_a_missing_native_id():
    """验证原生 ID 缺失的撤销条目不会被 worker 标记完成。"""
    from backend.services.deploy_key import DeployKeyOutboxWorker
    completed = []
    failed = []
    store = SimpleNamespace(
        claim_deploy_key_operation=lambda _now: {**payload(key_id=None), 'id': 'task', 'attempts': 1},
        mark_deploy_key_revoked=lambda **_kwargs: pytest.fail('a missing key was not revoked'),
        complete_deploy_key_operation=lambda *args: completed.append(args),
        fail_deploy_key_operation=lambda *args: failed.append(args),
    )
    service = SimpleNamespace(revoke=lambda **_kwargs: pytest.fail('missing native key must not reach Gitea'))
    assert DeployKeyOutboxWorker(store=store, deploy_key_service=service).process_one()['status'] == 'retry'
    assert completed == []
    assert len(failed) == 1


def test_old_key_revocation_does_not_mark_a_rotated_binding_revoked():
    """验证旧密钥撤销不会将已轮转的绑定标记为已撤销。"""
    from backend.repositories import ScmDataRepository
    from src.plugin_sdk.runtime import bind_context
    from .test_v3_data_repository import _deploy_key_binding_host
    from datetime import datetime, timezone

    with bind_context(_deploy_key_binding_host().context()):
        store = ScmDataRepository()
        value = payload()
        binding = store.save_deploy_key_binding({
            'owner_plugin_id': value['owner_plugin_id'], 'project_id': value['project_id'],
            'code_repository_id': value['code_repository_id'], 'consumer_resource_id': value['consumer_resource_id'], 'purpose': value['purpose'],
            'gitea_repository_id': 70, 'organization_name': value['organization_name'], 'repository_name': value['repository_name'],
            'key_id': 82, 'key_fingerprint': 'SHA256:new-key', 'title': value['title'], 'read_only': False, 'state': 'active',
        })
        identity = {key: value[key] for key in ('owner_plugin_id', 'code_repository_id', 'consumer_resource_id', 'purpose')}
        store.mark_deploy_key_revoked(**identity, expected_key_id=81, now=datetime.now(timezone.utc))
        assert store.get_deploy_key_binding(**identity)['state'] == 'active'
        store.mark_deploy_key_revoked(**identity, expected_key_id=82, now=datetime.now(timezone.utc))
        assert store.get_deploy_key_binding(**identity)['state'] == 'revoked'
