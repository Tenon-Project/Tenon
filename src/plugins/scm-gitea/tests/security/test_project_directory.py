"""项目目录服务的所有者过滤、调用范围与分页安全测试。"""
from src.tests.plugin_modules import plugin_paths_for
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import pytest
import yaml

from src.plugin_sdk.data import CreateRecord
from src.plugin_sdk.testing import FakeHost


def store():
    """构造基于 FakeHost 的数据仓库与 GiteaObjectMapping 仓储。

    Returns:
        (ScmDataRepository 实例, GiteaObjectMapping 仓储) 二元组。
    """
    from backend.repositories import ScmDataRepository

    definition = next(row for row in yaml.safe_load((plugin_paths_for(__file__).root / 'plugin.yaml').read_text())['database_models']
                      if row['name'] == 'GiteaObjectMapping')
    access = definition['access']
    host = FakeHost(plugin_id='scm-gitea')
    host.declare_model(definition['name'], fields={key: value['type'] for key, value in definition['fields'].items()},
        operations=tuple(access['operations']), readable_fields=tuple(access['readable_fields']),
        writable_fields=tuple(access['writable_fields']), filters={key: tuple(value) for key, value in access['filters'].items()},
        ordering=tuple(access['ordering']), version_field=access['concurrency']['version_field'],
        idempotency_field=access['concurrency']['idempotency_field'])
    data = host.context().data
    return ScmDataRepository(data), data.repository('GiteaObjectMapping')


def test_directory_filters_owner_and_invocation_scope_before_pagination(monkeypatch):
    """校验目录在分页前先按所有者与调用范围过滤。"""
    from backend.services import project_directory as module

    repository, mappings = store()
    projects = [str(uuid4()) for _ in range(3)]
    for number, project in enumerate(projects):
        mappings.create(CreateRecord({'owner_plugin_id': 'workspace-provider' if number < 2 else 'another-provider',
            'object_type': 'organization', 'local_object_id': project}), idempotency_key=project)
    monkeypatch.setattr(module, 'get_invocation_project_ids', lambda: ())
    result = module.project_directory(caller_plugin_id='workspace-provider', store=repository, payload={'page': 1})
    assert result['total'] == 2 and set(result['project_ids']) == set(projects[:2])
    monkeypatch.setattr(module, 'get_invocation_project_ids', lambda: (projects[0], projects[2]))
    assert module.project_directory(caller_plugin_id='workspace-provider', store=repository, payload={'page': 1}) == {
        'page': 1, 'total': 1, 'project_ids': [projects[0]]}


def test_directory_covers_multiple_pages_without_workspace_records(monkeypatch):
    """校验目录可跨多页覆盖记录且各页互不重叠。"""
    from backend.services import project_directory as module

    repository, mappings = store()
    projects = {str(uuid4()) for _ in range(51)}
    for project in projects:
        mappings.create(CreateRecord({'owner_plugin_id': 'workspace-provider', 'object_type': 'organization',
            'local_object_id': project}), idempotency_key=project)
    monkeypatch.setattr(module, 'get_invocation_project_ids', lambda: ())
    first = module.project_directory(caller_plugin_id='workspace-provider', store=repository, payload={'page': 1})
    last = module.project_directory(caller_plugin_id='workspace-provider', store=repository, payload={'page': 2})
    assert first['total'] == last['total'] == 51
    assert len(first['project_ids']) == 50 and len(last['project_ids']) == 1
    assert set(first['project_ids']).isdisjoint(last['project_ids'])
    assert set(first['project_ids'] + last['project_ids']) == projects


@pytest.mark.parametrize('payload', [{}, {'page': True}, {'page': 0}, {'page': 2001}, {'page': '1'}, {'page': 1, 'owner_plugin_id': 'another-provider'}])
def test_directory_rejects_malformed_and_owner_spoofing_requests(payload):
    """校验目录拒绝畸形分页与伪造所有者的请求。"""
    from backend.services.project_directory import project_directory

    with pytest.raises(ValueError):
        project_directory(caller_plugin_id='workspace-provider', store=SimpleNamespace(), payload=payload)


@pytest.mark.parametrize('caller', ['', 'system', 'scm-gitea', None, 'invalid/caller'])
def test_directory_requires_a_trusted_plugin_caller(caller):
    """校验目录要求受信任的插件调用方。"""
    from backend.services.project_directory import project_directory

    with pytest.raises(PermissionError):
        project_directory(caller_plugin_id=caller, store=SimpleNamespace(), payload={'page': 1})


def test_directory_rejects_out_of_scope_or_partial_results(monkeypatch):
    """校验目录拒绝越界或部分匹配的结果集。"""
    from backend.services import project_directory as module

    project, other = str(uuid4()), str(uuid4())
    monkeypatch.setattr(module, 'get_invocation_project_ids', lambda: (project,))
    with pytest.raises(PermissionError):
        module.project_directory(caller_plugin_id='workspace-provider', store=SimpleNamespace(project_directory=lambda _: (1, (other,))), payload={'page': 1})
    with pytest.raises(ValueError):
        module.project_directory(caller_plugin_id='workspace-provider', store=SimpleNamespace(project_directory=lambda _: (2, (project,))), payload={'page': 1})
