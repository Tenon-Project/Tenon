"""宿主 host.sftp.upload 能力的安全边界测试。"""
from __future__ import annotations

from types import SimpleNamespace

import pytest
from django.core.cache import cache

from src.apps.plugin.core.invocation import InvocationContextManager, PluginInvocationContext
from src.apps.plugin.core.sftp_gateway import credentials
from src.plugin_sdk.sftp import SftpUploadIssueRequest, SftpUploadRevokeRequest
from src.tests.security.test_host_process_security import _make_gateway

pytestmark = pytest.mark.django_db(transaction=True)


def _settings(tmp_path, **overrides):
    """测试用 SFTPGO/S3 配置。"""
    sftpgo = {
        'ENABLED': True, 'MODE': 'external', 'BINARY': '',
        'SFTP_PORT': 2022, 'BIND_ADDRESS': '127.0.0.1',
        'PUBLIC_HOST': '', 'PUBLIC_PORT': 2022,
        'PANEL_INTERNAL_URL': 'http://127.0.0.1:8000',
        'HOOK_SECRET': 'h' * 48, 'HOOK_SECRET_FILE': '',
        'DATA_DIR': str(tmp_path / 'sftpgo'),
        'HOME_DIR': '/tmp',
        'S3_ENDPOINT': 'http://127.0.0.1:9000', 'S3_REGION': 'us-east-1',
        'S3_FORCE_PATH_STYLE': True, 'S3_SKIP_TLS_VERIFY': False,
        'CREDENTIAL_TTL_SECONDS': 1800, 'MAX_FILES': 50000,
        'AUTO_DOWNLOAD': False, 'TRUSTED_CIDRS': '127.0.0.0/8,::1/128',
        'RUN_AS_USER': '', 'VERSION': '2.7.6',
    }
    sftpgo.update(overrides)
    return sftpgo


def _s3():
    return {
        'ENDPOINT': 'http://127.0.0.1:9000', 'PUBLIC_ENDPOINT': 'http://127.0.0.1:9000',
        'ACCESS_KEY': 'test-access', 'SECRET_KEY': 'test-secret',
        'BUCKET': 'test-bucket', 'SECURE': False,
        'LOCAL_ROOT': 'data/objectstore', 'PUBLIC_BASE': '', 'PUBLIC_SECURE': False,
    }


@pytest.fixture
def host_settings(settings, tmp_path):
    """独立缓存与部署配置。"""
    settings.CACHES = {'default': {'BACKEND': 'django.core.cache.backends.locmem.LocMemCache',
                                   'LOCATION': 'sftp-capability-tests'}}
    settings.SFTPGO = _settings(tmp_path)
    settings.S3 = _s3()
    cache.clear()
    yield settings
    cache.clear()


def _invocation(plugin_id: str = 'training-core', actor_user_id: int = 7):
    return InvocationContextManager(PluginInvocationContext(
        plugin_id, plugin_id, 'plugin.route', 'route', actor_user_id=actor_user_id,
    ))


def test_sftp_capability_requires_declared_permission(host_settings, tmp_path):
    """未声明 host.sftp.upload 的插件无法签发。"""
    gateway = _make_gateway(
        plugin_id='training-core', plugin_dir=tmp_path / 'plugin',
        data_dir=tmp_path / 'data', permissions=(),
    )
    with _invocation():
        with pytest.raises(PermissionError):
            gateway.call('host.sftp.upload.issue', SftpUploadIssueRequest(
                prefix='datasets/p/d/v1/', scope={'project_id': 'p'},
            ))


def test_sftp_capability_binds_plugin_namespace_and_returns_connection(host_settings, tmp_path):
    """有权限时只返回连接信息，前缀绑定调用插件命名空间。"""
    gateway = _make_gateway(
        plugin_id='training-core', plugin_dir=tmp_path / 'plugin',
        data_dir=tmp_path / 'data', permissions=('host.sftp.upload',),
    )
    gateway._object_storage_port = lambda: SimpleNamespace(
        remaining_bucket_bytes=lambda _plugin_id: 10_000_000,
    )
    gateway._audit_sftp_credential = lambda **kwargs: None
    with _invocation():
        result = gateway.call('host.sftp.upload.issue', SftpUploadIssueRequest(
            prefix='datasets/p/d/v1/', scope={'project_id': 'p'}, max_total_bytes=1000,
        ))
    assert result['host']
    assert result['port'] == 2022
    assert result['username'].startswith('up_')
    assert result['password']
    record = credentials.get_credential(result['username'])
    assert record is not None
    assert record.plugin_id == 'training-core'
    assert record.storage_prefix == 'plugin/training-core/datasets/p/d/v1/'
    assert credentials.validate_credential(result['username'], result['password']) is not None
    with _invocation():
        revoked = gateway.call('host.sftp.upload.revoke', SftpUploadRevokeRequest(
            prefix='datasets/p/d/v1/',
        ))
    assert revoked['revoked'] is True
    assert credentials.validate_credential(result['username'], result['password']) is None


def test_sftp_capability_rejects_prefix_escape(host_settings, tmp_path):
    """插件不能借前缀参数逃出自身命名空间。"""
    gateway = _make_gateway(
        plugin_id='training-core', plugin_dir=tmp_path / 'plugin',
        data_dir=tmp_path / 'data', permissions=('host.sftp.upload',),
    )
    gateway._object_storage_port = lambda: SimpleNamespace(
        remaining_bucket_bytes=lambda _plugin_id: 10_000_000,
    )
    gateway._audit_sftp_credential = lambda **kwargs: None
    for prefix in ('/datasets/p/d/v1/', 'datasets/../p/v1/', 'plugin/other/'):
        with _invocation():
            with pytest.raises(ValueError):
                gateway.call('host.sftp.upload.issue', SftpUploadIssueRequest(
                    prefix=prefix, scope={'project_id': 'p'},
                ))


def test_sftp_issue_writes_audit_without_secrets(host_settings, tmp_path):
    """签发写入已注册审计，payload 不含密码或 S3 secret。"""
    import secrets

    from src.apps.audit.models import Audit
    from src.apps.user_manager.models import User

    user = User.objects.create(
        userName='sftp-audit-user', password='x', passwordSalt=secrets.token_hex(16),
    )
    gateway = _make_gateway(
        plugin_id='training-core', plugin_dir=tmp_path / 'plugin',
        data_dir=tmp_path / 'data', permissions=('host.sftp.upload',),
    )
    gateway._object_storage_port = lambda: SimpleNamespace(
        remaining_bucket_bytes=lambda _plugin_id: 10_000_000,
    )
    with _invocation(actor_user_id=user.id):
        result = gateway.call('host.sftp.upload.issue', SftpUploadIssueRequest(
            prefix='datasets/p/d/v1/', scope={'project_id': 'p'},
        ))
    record = Audit.objects.filter(action_id='plugin.sftp.credential_issue').latest('id')
    payload = record.extension.payload
    assert payload['username'] == result['username']
    assert payload['prefix'] == 'plugin/training-core/datasets/p/d/v1/'
    rendered = str(payload).lower()
    assert 'password' not in rendered
    assert 'secret' not in rendered
