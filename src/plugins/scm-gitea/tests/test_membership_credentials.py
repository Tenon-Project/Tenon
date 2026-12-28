"""scm-gitea 插件成员凭据撤销测试：批量撤销、回滚与 outbox 派发。"""

from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from src.plugin_sdk.data import CreateRecord, DataQuery, RecordKey
from src.plugin_sdk.testing import FakeHost


PROJECT = '123e4567-e89b-12d3-a456-426614174000'
WORKSPACE = '11111111-1111-4111-8111-111111111111'
NOW = datetime(2026, 10, 24, tzinfo=timezone.utc)


def environment():
    """构造假宿主数据环境并初始化组织映射与期望成员状态。"""
    from backend.repositories import ScmDataRepository
    names = {'GiteaObjectMapping', 'GiteaDesiredMembership', 'GiteaCredentialGrant', 'GiteaPatGrant', 'GiteaCredentialRevocationOutbox', 'GiteaPatRevocationOutbox'}
    manifest = yaml.safe_load((Path(__file__).resolve().parents[1] / 'plugin.yaml').read_text())
    host = FakeHost(plugin_id='scm-gitea')
    for model in manifest['database_models']:
        if model['name'] not in names:
            continue
        grant = model['access']
        host.declare_model(model['name'], fields={name: field['type'] for name, field in model['fields'].items()},
                           operations=tuple(grant['operations']), readable_fields=tuple(grant['readable_fields']), writable_fields=tuple(grant['writable_fields']),
                           filters={name: tuple(values) for name, values in grant['filters'].items()}, ordering=tuple(grant['ordering']))
    data = host.context().data
    data.repository('GiteaObjectMapping').create(CreateRecord({'owner_plugin_id': 'workspace-provider', 'object_type': 'organization', 'local_object_id': PROJECT,
        'gitea_object_id': 70, 'gitea_owner': 'sm-p-test', 'gitea_name': 'sm-p-test', 'metadata_json': {}}), idempotency_key='organization')
    repository = ScmDataRepository(data)
    repository.save_desired_membership({'project_id': PROJECT, 'user_id': 42, 'username': 'sm-u-42', 'desired_role': 'read', 'membership_version': 4, 'state': 'active'})
    return data, repository


def seed(data, kind, *, label, scope='write:repository', owner='workspace-provider', project=PROJECT, user=42):
    """种入一条指定类型的凭据授权记录，返回模型名与记录键。"""
    values = {'owner_plugin_id': owner, 'project_id': project, 'workspace_id': WORKSPACE, 'user_id': user,
              'repository_ids_json': [], 'token_hash': label.ljust(64, '0'), 'token_hash_prefix': label.ljust(16, '0'),
              'scope': scope, 'fencing_epoch': 1, 'expires_at': NOW + timedelta(minutes=10),
              'residual_until': None, 'revoked_at': None, 'revoke_reason': ''}
    if kind == 'oauth':
        model = 'GiteaCredentialGrant'
        values.update({'grant_kind': 'oauth_shared', 'refresh_secret_ref': '', 'oauth_application_id': None})
    else:
        model = 'GiteaPatGrant'
        values.update({'gitea_token_id': 101, 'state': 'active'})
    row = data.repository(model).create(CreateRecord(values), idempotency_key=label)
    return model, row.key


def test_read_role_revokes_only_its_write_credentials_and_queues_real_cleanup():
    """验证读角色只撤销写凭据并入队真实清理，重复请求不重复入队。"""
    data, repository = environment()
    targets = [seed(data, 'oauth', label='oauth-write'), seed(data, 'pat', label='pat-write')]
    untouched = [seed(data, 'oauth', label='oauth-read', scope='read:repository'), seed(data, 'pat', label='pat-read', scope='read:repository'),
                 seed(data, 'oauth', label='other-owner', owner='other-plugin'), seed(data, 'pat', label='other-user', user=43),
                 seed(data, 'oauth', label='other-project', project=WORKSPACE)]
    result = repository.revoke_membership_credentials(project_id=PROJECT, user_id=42, membership_version=4, role='read', now=NOW)
    assert (result.oauth_grants, result.pat_grants) == (1, 1)
    for model, key in targets:
        assert data.repository(model).get(key=key).fields['revoked_at'] is not None
    for model, key in untouched:
        assert data.repository(model).get(key=key).fields['revoked_at'] is None
    assert data.repository('GiteaCredentialRevocationOutbox').list(DataQuery()).total == 1
    assert data.repository('GiteaPatRevocationOutbox').list(DataQuery()).total == 1
    replay = repository.revoke_membership_credentials(project_id=PROJECT, user_id=42, membership_version=4, role='read', now=NOW)
    assert (replay.oauth_grants, replay.pat_grants) == (0, 0)
    assert data.repository('GiteaPatRevocationOutbox').list(DataQuery()).total == 1


def test_credential_revocation_and_both_outboxes_roll_back_together(monkeypatch):
    """验证凭据撤销与两个 outbox 整体回滚。"""
    from backend.repositories import ScmDataRepository
    data, repository = environment()
    targets = [seed(data, 'oauth', label='oauth-write'), seed(data, 'pat', label='pat-write')]
    original = ScmDataRepository._queue_member_revocation
    def fail(repository, *, values, key):
        """模拟 PAT outbox 入队失败以触发整批回滚。"""
        if 'pat_grant_id' in values:
            raise RuntimeError('injected PAT outbox failure')
        return original(repository, values=values, key=key)
    monkeypatch.setattr(ScmDataRepository, '_queue_member_revocation', staticmethod(fail))
    with pytest.raises(RuntimeError):
        repository.revoke_membership_credentials(project_id=PROJECT, user_id=42, membership_version=4, role='read', now=NOW)
    for model, key in targets:
        assert data.repository(model).get(key=key).fields['revoked_at'] is None
    for model in ('GiteaCredentialRevocationOutbox', 'GiteaPatRevocationOutbox'):
        assert data.repository(model).list(DataQuery()).total == 0


def test_stale_member_snapshot_cannot_revoke_current_credentials():
    """验证过期的成员快照不能撤销当前凭据。"""
    from backend.repositories import StaleMembershipVersionError
    data, repository = environment()
    model, key = seed(data, 'pat', label='write-token')
    with pytest.raises(StaleMembershipVersionError):
        repository.revoke_membership_credentials(project_id=PROJECT, user_id=42, membership_version=3, role='read', now=NOW)
    assert data.repository(model).get(key=key).fields['revoked_at'] is None


def test_removed_member_revokes_both_read_and_write_credentials():
    """验证被移除成员同时撤销读与写凭据。"""
    data, repository = environment()
    targets = [seed(data, kind, label=f'{kind}-{scope}', scope=scope) for kind in ('oauth', 'pat') for scope in ('read:repository', 'write:repository')]
    repository.save_desired_membership({'project_id': PROJECT, 'user_id': 42, 'username': 'sm-u-42', 'desired_role': 'removed', 'membership_version': 5, 'state': 'removed'})
    result = repository.revoke_membership_credentials(project_id=PROJECT, user_id=42, membership_version=5, role='removed', now=NOW)
    assert (result.oauth_grants, result.pat_grants) == (2, 2)
    for model, key in targets:
        assert data.repository(model).get(key=key).fields['revoke_reason'] == 'membership_removed'


def test_missing_pat_id_is_rejected_before_returning_plaintext_to_the_caller():
    """验证缺失 PAT ID 时在向调用方返回明文之前即被拒绝。"""
    from backend.services.pat_fallback import PatFallbackService
    service = PatFallbackService(client=SimpleNamespace(request=lambda *_args, **_kwargs: {'id': True, 'sha1': 'must-not-be-returned'}),
                                 store=SimpleNamespace(create_pat_grant=lambda *_args: pytest.fail('an unrevocable PAT must not be stored')), allow_fallback=True)
    with pytest.raises(RuntimeError, match='revocable token ID'):
        service.issue(owner_plugin_id='workspace-provider', workspace_id=WORKSPACE, project_id=PROJECT, user_id=42,
                      repository_ids=(WORKSPACE,), scope='write:repository', fencing_epoch=1)


def test_member_credential_service_dispatches_after_the_persisted_batch():
    """验证成员凭据服务在批量持久化之后派发任务与审计。"""
    from backend.dtos import MembershipCredentialRevocation
    from backend.services.membership_credentials import MembershipCredentialService
    events = []
    service = MembershipCredentialService(
        store=SimpleNamespace(revoke_membership_credentials=lambda **kwargs: (events.append(('commit', kwargs)), MembershipCredentialRevocation(1, 1))[1]),
        dispatch=lambda task, data, key: events.append(('dispatch', task)), audit=lambda text: events.append(('audit', text)), now=lambda: NOW,
    )
    service.revoke({'project_id': PROJECT, 'user_id': 42, 'membership_version': 4, 'desired_role': 'read'})
    assert [entry[0] for entry in events] == ['commit', 'dispatch', 'dispatch', 'audit']
    assert events[1][1] == 'scm_gitea.credential_revocation'
    assert events[2][1] == 'scm_gitea.pat_revocation'


def test_pat_without_a_native_token_id_is_not_treated_as_deleted():
    """验证无原生 token ID 的 PAT 不被当作已删除处理。"""
    from backend.services.pat_fallback import PatFallbackService
    service = PatFallbackService(client=SimpleNamespace(request=lambda *_args, **_kwargs: pytest.fail('invalid token must not reach upstream')), store=object(), allow_fallback=True)
    with pytest.raises(ValueError):
        service.revoke(gitea_username='sm-u-42', gitea_token_id=None)
