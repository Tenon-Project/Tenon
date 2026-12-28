"""scm-gitea 插件仓库能力探测测试：凭据描述与可用性判定。"""

from datetime import datetime, timedelta, timezone

import pytest


PROJECT = '123e4567-e89b-12d3-a456-426614174000'


def provider(monkeypatch, **changes):
    """构造带预置密钥描述能力的插件实例，返回插件与调用记录。"""
    from backend import ScmGiteaPlugin

    plugin = ScmGiteaPlugin()
    from types import SimpleNamespace
    monkeypatch.setattr(plugin, '_data_repository', lambda: SimpleNamespace(provider_ready=lambda: True))
    settings = {'public_url': 'https://git.example.test', 'public_url_style': 'base_path', 'public_base_path': '/gitea'}
    monkeypatch.setattr(plugin, 'get_setting', lambda name, default=None: settings.get(name, default))
    monkeypatch.setattr(plugin, '_service_secret_location', lambda: ('gitea', 'service'))
    monkeypatch.setattr(plugin, '_latest_completed_bootstrap_operation', lambda: None)
    metadata = {'plugin_id': 'scm-gitea', 'namespace': 'gitea', 'key': 'service',
        'secret_ref': 'plugin-secret://scm-gitea/gitea/service', 'key_version': 1,
        'masked_value': '***', 'metadata': {}, 'expires_at': None, 'revoked': False, **changes}
    calls = []

    def describe(namespace, key):
        """记录查询参数并返回预置的密钥描述元数据。"""
        calls.append((namespace, key))
        return metadata

    monkeypatch.setattr(plugin, 'host_describe_secret', describe)
    return plugin, calls


def test_capabilities_only_describes_credential_without_exposing_it(monkeypatch):
    """验证能力探测只描述凭据而不暴露其内容。"""
    plugin, calls = provider(monkeypatch)
    result = plugin.plugin_repository_capabilities({'project_id': PROJECT}, caller_plugin_id='training-workspace')
    assert result == {'project_id': PROJECT, 'available': True}
    assert calls == [('gitea', 'service')]
    assert 'masked_value' not in result and 'secret_ref' not in result


def test_unfinished_bootstrap_cannot_enable_creation_even_with_valid_secret(monkeypatch):
    """正式凭据已保存但初始化未完成时不能宣告可用。"""
    from types import SimpleNamespace
    plugin, calls = provider(monkeypatch)
    monkeypatch.setattr(plugin, '_data_repository', lambda: SimpleNamespace(provider_ready=lambda: False))
    assert plugin.plugin_repository_capabilities({'project_id': PROJECT}, caller_plugin_id='training-workspace')['available'] is False
    assert calls == []


@pytest.mark.parametrize('changes', [{'revoked': True},
    {'expires_at': (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat()}])
def test_revoked_or_expired_credential_does_not_enable_creation(monkeypatch, changes):
    """验证已撤销或过期的凭据不启用创建能力。"""
    plugin, _ = provider(monkeypatch, **changes)
    assert plugin.plugin_repository_capabilities({'project_id': PROJECT}, caller_plugin_id='training-workspace')['available'] is False


def test_missing_credential_does_not_initialize_or_resolve_it(monkeypatch):
    """验证凭据缺失时不初始化也不解析它。"""
    plugin, _ = provider(monkeypatch)

    def missing(*_args):
        """模拟密钥描述查询不存在。"""
        raise KeyError('missing')

    monkeypatch.setattr(plugin, 'host_describe_secret', missing)
    assert plugin.plugin_repository_capabilities({'project_id': PROJECT}, caller_plugin_id='training-workspace')['available'] is False


@pytest.mark.parametrize('changes', [{'plugin_id': 'other'}, {'key': 'other'}, {'revoked': 'false'},
    {'expires_at': 'invalid'}, {'expires_at': datetime.now(timezone.utc).isoformat().split('+')[0]},
    {'unexpected': 'value'}])
def test_malformed_description_cannot_enable_creation(monkeypatch, changes):
    """验证畸形的密钥描述不能启用创建能力。"""
    plugin, _ = provider(monkeypatch, **changes)
    with pytest.raises(ValueError):
        plugin.plugin_repository_capabilities({'project_id': PROJECT}, caller_plugin_id='training-workspace')


def test_caller_and_project_scope_checked_before_credential_description(monkeypatch):
    """验证调用方与项目作用域在密钥描述之前校验。"""
    plugin, calls = provider(monkeypatch)
    for caller in ('system', 'scm-gitea', '../training-workspace'):
        with pytest.raises(PermissionError):
            plugin.plugin_repository_capabilities({'project_id': PROJECT}, caller_plugin_id=caller)
    monkeypatch.setattr('backend.services.repository_control_plane.get_invocation_project_ids', lambda: ('another-project',))
    with pytest.raises(PermissionError):
        plugin.plugin_repository_capabilities({'project_id': PROJECT}, caller_plugin_id='training-workspace')
    assert calls == []
