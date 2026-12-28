"""宿主 SFTPGo 网关：凭据、Hook、配置生成与二进制解析单元测试。"""
from __future__ import annotations

import json
import os
import shutil
import stat
import tarfile
from pathlib import Path

import pytest
from django.core.cache import cache
from django.test import Client, override_settings

from src.apps.plugin.core.sftp_gateway import credentials
from src.apps.plugin.core.sftp_gateway.config import (
    SFTP_HOOK_HEADER,
    is_trusted_source,
    normalized_s3_endpoint,
    resolve_public_host,
)
from src.apps.plugin.core.sftp_gateway.provisioning import (
    SftpGoUnavailable,
    _extract_binary,
    platform_asset,
    resolve_binary,
    sftpgo_version,
)
from src.apps.plugin.core.sftp_gateway.supervisor import build_config, status_snapshot


pytestmark = [pytest.mark.unit, pytest.mark.django_db]


def _sftpgo_settings(tmp_path: Path, **overrides: object) -> dict[str, object]:
    """构造测试用 SFTPGO 配置。"""
    values: dict[str, object] = {
        'ENABLED': True,
        'MODE': 'embedded',
        'BINARY': '',
        'SFTP_PORT': 2022,
        'BIND_ADDRESS': '127.0.0.1',
        'PUBLIC_HOST': '',
        'PUBLIC_PORT': 2022,
        'PANEL_INTERNAL_URL': 'http://127.0.0.1:8000',
        'HOOK_SECRET': 'h' * 48,
        'HOOK_SECRET_FILE': '',
        'DATA_DIR': str(tmp_path / 'sftpgo'),
        'HOME_DIR': '/tmp',
        'S3_ENDPOINT': 'http://127.0.0.1:9000',
        'S3_REGION': 'us-east-1',
        'S3_FORCE_PATH_STYLE': True,
        'S3_SKIP_TLS_VERIFY': False,
        'CREDENTIAL_TTL_SECONDS': 1800,
        'MAX_FILES': 50000,
        'AUTO_DOWNLOAD': False,
        'TRUSTED_CIDRS': '127.0.0.0/8,::1/128',
        'VERSION': '2.7.6',
    }
    values.update(overrides)
    return values


def _s3_settings() -> dict[str, object]:
    """构造测试用 S3 配置。"""
    return {
        'ENDPOINT': 'http://127.0.0.1:9000',
        'PUBLIC_ENDPOINT': 'http://127.0.0.1:9000',
        'ACCESS_KEY': 'test-access',
        'SECRET_KEY': 'test-secret',
        'BUCKET': 'test-bucket',
        'SECURE': False,
        'LOCAL_ROOT': 'data/objectstore',
        'PUBLIC_BASE': '',
        'PUBLIC_SECURE': False,
    }


@pytest.fixture
def sftp_cache(settings) -> None:
    """为每个测试使用独立 LocMem 缓存，避免污染共享 Redis。"""
    settings.CACHES = {
        'default': {
            'BACKEND': 'django.core.cache.backends.locmem.LocMemCache',
            'LOCATION': 'sftp-gateway-tests',
        }
    }
    cache.clear()
    yield
    cache.clear()


def _issue(**kwargs: object) -> credentials.IssuedSftpCredential:
    """以默认参数签发一条凭据。"""
    values: dict[str, object] = {
        'plugin_id': 'training-core',
        'actor_user_id': 7,
        'prefix': 'datasets/p/d/v1/',
        'scope': {'project_id': 'p', 'dataset_id': 'd', 'version': 'v1'},
        'ttl_seconds': 1800,
        'max_total_bytes': 1024,
        'max_files': 100,
        'bucket_remaining_bytes': 4096,
    }
    values.update(kwargs)
    return credentials.issue_credential(**values)


def test_issue_validate_revoke(sftp_cache, settings, tmp_path):
    """凭据签发后可用，错误密码与吊销后均失败。"""
    settings.SFTPGO = _sftpgo_settings(tmp_path)
    issued = _issue()
    record = issued.record
    assert record.username.startswith('up_')
    assert len(record.username) == 19
    assert record.storage_prefix == 'plugin/training-core/datasets/p/d/v1/'
    assert record.quota_size == 1024
    assert record.quota_files == 100
    assert credentials.validate_credential(record.username, issued.password) is not None
    assert credentials.validate_credential(record.username, 'wrong-password') is None
    assert credentials.active_username_for_prefix(record.storage_prefix) == record.username
    assert credentials.revoke_by_prefix(record.storage_prefix) == record.username
    assert credentials.validate_credential(record.username, issued.password) is None


def test_issue_revokes_previous_prefix_credential(sftp_cache, settings, tmp_path):
    """同一前缀重新签发时旧密码立即失效。"""
    settings.SFTPGO = _sftpgo_settings(tmp_path)
    first = _issue()
    second = _issue()
    assert credentials.validate_credential(first.record.username, first.password) is None
    assert credentials.validate_credential(second.record.username, second.password) is not None


def test_expired_credential_rejected(sftp_cache, settings, tmp_path, monkeypatch):
    """过期凭据在 Hook 校验阶段拒绝。"""
    settings.SFTPGO = _sftpgo_settings(tmp_path)
    issued = _issue(ttl_seconds=60)
    monkeypatch.setattr(credentials.time, 'time', lambda: issued.record.expires_at + 1)
    assert credentials.validate_credential(issued.record.username, issued.password) is None


def test_prefix_rejects_traversal_and_absolute(sftp_cache, settings, tmp_path):
    """前缀必须是插件命名空间内的安全相对路径。"""
    settings.SFTPGO = _sftpgo_settings(tmp_path)
    for prefix in ('/datasets/p/d/v1/', 'datasets/p/../v1/', 'datasets//p/v1/', 'plugin/x/'):
        with pytest.raises(ValueError):
            credentials.normalize_plugin_prefix('training-core', prefix)
    relative, full = credentials.normalize_plugin_prefix('training-core', 'datasets/p/d/v1')
    assert relative == 'datasets/p/d/v1/'
    assert full == 'plugin/training-core/datasets/p/d/v1/'


def test_hook_returns_sftpgo_user(sftp_cache, settings, tmp_path):
    """Hook 返回 S3 filesystem、权限与配额，且不泄露密码。"""
    settings.SFTPGO = _sftpgo_settings(tmp_path)
    settings.S3 = _s3_settings()
    issued = _issue()
    client = Client()
    response = client.post(
        '/internal/sftp/auth/',
        data=json.dumps({'username': issued.record.username, 'password': issued.password,
                         'ip': '127.0.0.1', 'protocol': 'SSH'}),
        content_type='application/json',
        HTTP_X_SM_SFTP_HOOK='h' * 48,
        REMOTE_ADDR='127.0.0.1',
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload['status'] == 1
    assert payload['username'] == issued.record.username
    assert payload['home_dir'] == '/tmp'
    assert payload['permissions'] == {'/': ['list', 'upload', 'create_dirs', 'overwrite', 'rename']}
    assert payload['filesystem']['provider'] == 1
    s3config = payload['filesystem']['s3config']
    assert s3config['bucket'] == 'test-bucket'
    assert s3config['key_prefix'] == issued.record.storage_prefix
    assert s3config['access_secret'] == {'status': 'Plain', 'payload': 'test-secret'}
    assert s3config['force_path_style'] is True
    assert payload['quota_size'] == 1024
    assert payload['quota_files'] == 100
    assert payload['expiration_date'] == issued.record.expires_at * 1000
    assert 'password' not in payload


def test_hook_rejects_bad_secret_password_and_source(sftp_cache, settings, tmp_path):
    """共享密钥、密码与来源网段任一不通过都拒绝。"""
    settings.SFTPGO = _sftpgo_settings(tmp_path)
    settings.S3 = _s3_settings()
    issued = _issue()
    body = json.dumps({'username': issued.record.username, 'password': issued.password})
    cases = [
        {'HTTP_X_SM_SFTP_HOOK': 'x' * 48, 'REMOTE_ADDR': '127.0.0.1', 'data': body},
        {'HTTP_X_SM_SFTP_HOOK': 'h' * 48, 'REMOTE_ADDR': '203.0.113.9', 'data': body},
        {'HTTP_X_SM_SFTP_HOOK': 'h' * 48, 'REMOTE_ADDR': '127.0.0.1',
         'data': json.dumps({'username': issued.record.username, 'password': 'bad'})},
    ]
    client = Client()
    expected = [403, 403, 401]
    for case, status in zip(cases, expected):
        response = client.post(
            '/internal/sftp/auth/',
            data=case['data'],
            content_type='application/json',
            HTTP_X_SM_SFTP_HOOK=case['HTTP_X_SM_SFTP_HOOK'],
            REMOTE_ADDR=case['REMOTE_ADDR'],
        )
        assert response.status_code == status


def test_hook_rejects_oversized_body(sftp_cache, settings, tmp_path):
    """超过 Hook 请求体上限直接拒绝。"""
    settings.SFTPGO = _sftpgo_settings(tmp_path)
    settings.S3 = _s3_settings()
    client = Client()
    response = client.post(
        '/internal/sftp/auth/',
        data=json.dumps({'username': 'up_' + 'a' * 16, 'password': 'x' * (17 * 1024)}),
        content_type='application/json',
        HTTP_X_SM_SFTP_HOOK='h' * 48,
        REMOTE_ADDR='127.0.0.1',
    )
    assert response.status_code == 401


def test_hook_qa_s3_unavailable(sftp_cache, settings, tmp_path):
    """S3 未配置时 Hook 返回 503，避免 SFTPGo 写入本地模式。"""
    settings.SFTPGO = _sftpgo_settings(tmp_path, S3_ENDPOINT='')
    settings.S3 = {**_s3_settings(), 'ENDPOINT': ''}
    issued = _issue()
    client = Client()
    response = client.post(
        '/internal/sftp/auth/',
        data=json.dumps({'username': issued.record.username, 'password': issued.password}),
        content_type='application/json',
        HTTP_X_SM_SFTP_HOOK='h' * 48,
        REMOTE_ADDR='127.0.0.1',
    )
    assert response.status_code == 503


def test_config_generation(sftp_cache, settings, tmp_path):
    """配置包含监听、Hook 与 S3 无关的 SFTPGo 必需字段。"""
    settings.SFTPGO = _sftpgo_settings(tmp_path, SFTP_PORT=2222)
    config = build_config()
    assert config['sftpd']['bindings'] == [{'address': '127.0.0.1', 'port': 2222}]
    assert config['common']['setstat_mode'] == 1
    assert config['data_provider']['external_auth_hook'] == 'http://127.0.0.1:8000/internal/sftp/auth/'
    assert config['data_provider']['external_auth_scope'] == 1
    header = config['http']['headers'][0]
    assert header['key'] == SFTP_HOOK_HEADER
    assert header['value'] == 'h' * 48


def test_config_file_secret_is_private(sftp_cache, settings, tmp_path):
    """生成的配置只包含 Hook 密钥，不包含 S3 凭据。"""
    settings.SFTPGO = _sftpgo_settings(tmp_path)
    config_text = json.dumps(build_config())
    assert 'test-secret' not in config_text
    assert 'test-access' not in config_text


def test_resolve_binary_uses_configured_executable(sftp_cache, settings, tmp_path, monkeypatch):
    """显式配置的二进制被解析并通过版本检查。"""
    fake = tmp_path / 'sftpgo'
    fake.write_text('#!/bin/sh\necho "SFTPGo 2.7.6"\n')
    fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
    settings.SFTPGO = _sftpgo_settings(tmp_path, BINARY=str(fake))
    assert sftpgo_version(fake) == (2, 7, 6)
    assert resolve_binary(allow_download=False) == fake


def test_resolve_binary_missing_fails_closed(sftp_cache, settings, tmp_path, monkeypatch):
    """无二进制且禁止下载时返回可诊断原因。"""
    settings.SFTPGO = _sftpgo_settings(tmp_path, AUTO_DOWNLOAD=False)
    monkeypatch.setattr('src.apps.plugin.core.sftp_gateway.provisioning.shutil.which', lambda _: None)
    with pytest.raises(SftpGoUnavailable) as exc:
        resolve_binary(allow_download=False)
    assert exc.value.reason == 'binary_missing'


def test_provision_rejects_unpinned_version(sftp_cache, settings, tmp_path):
    """自动安装只接受仓库固定的版本与校验和。"""
    from src.apps.plugin.core.sftp_gateway.provisioning import provision_binary

    settings.SFTPGO = _sftpgo_settings(tmp_path)
    with pytest.raises(SftpGoUnavailable) as exc:
        provision_binary('9.9.9')
    assert exc.value.reason == 'unsupported_version'


def test_extract_binary_ignores_other_members(tmp_path):
    """归档解包只提取根目录 sftpgo 普通文件。"""
    archive = tmp_path / 'pkg.tar.xz'
    source = tmp_path / 'sftpgo'
    source.write_text('#!/bin/sh\necho ok\n')
    with tarfile.open(archive, 'w:xz') as handle:
        handle.add(source, arcname='sftpgo')
        other = tmp_path / 'other'
        other.write_text('x')
        handle.add(other, arcname='other')
    destination = tmp_path / 'bin' / 'sftpgo'
    _extract_binary(archive, destination)
    assert destination.is_file()
    assert os.access(destination, os.X_OK)



def test_ensure_runtime_assets_uses_verified_packaged_release_without_network(settings, tmp_path, monkeypatch):
    """已校验的内置资源包应在启动期直接离线解包，不触发下载。"""
    from hashlib import sha256
    from src.apps.plugin.core.sftp_gateway import provisioning

    settings.SFTPGO = _sftpgo_settings(tmp_path / "runtime")
    template = tmp_path / "reset-password.html"
    template.write_text("test template")
    archive = tmp_path / "release.tar.xz"
    with tarfile.open(archive, "w:xz") as handle:
        handle.add(template, arcname="templates/email/reset-password.html")
    monkeypatch.setattr(provisioning, "_PACKAGED_ARCHIVE", archive)
    monkeypatch.setattr(provisioning, "sftpgo_version", lambda _: (2, 7, 6))
    monkeypatch.setattr(provisioning, "platform_asset", lambda: ("test", sha256(archive.read_bytes()).hexdigest()))
    def unexpected_download(*args, **kwargs):
        """任何下载尝试都视为失败：校验过的内置包不应联网。"""
        pytest.fail("verified packaged release must not download at startup")
    monkeypatch.setattr(provisioning, "_download_archive", unexpected_download)
    provisioning.ensure_runtime_assets(tmp_path / "sftpgo")
    assert (provisioning.runtime_assets_dir() / "templates/email/reset-password.html").read_text() == "test template"
    assert archive.is_file()


def test_ensure_runtime_assets_rejects_corrupt_packaged_release(settings, tmp_path, monkeypatch):
    """被篡改的内置资源包必须因校验失败拒绝解包且不留残余目录。"""
    from src.apps.plugin.core.sftp_gateway import provisioning

    settings.SFTPGO = _sftpgo_settings(tmp_path / "runtime")
    archive = tmp_path / "release.tar.xz"
    archive.write_bytes(b"tampered")
    monkeypatch.setattr(provisioning, "_PACKAGED_ARCHIVE", archive)
    monkeypatch.setattr(provisioning, "sftpgo_version", lambda _: (2, 7, 6))
    monkeypatch.setattr(provisioning, "platform_asset", lambda: ("test", "a" * 64))
    with pytest.raises(SftpGoUnavailable, match="SHA-256") as exc:
        provisioning.ensure_runtime_assets(tmp_path / "sftpgo")
    assert exc.value.reason == "checksum_mismatch"
    assert not provisioning.runtime_assets_dir().exists()


def test_resolve_public_host_and_endpoint(settings, tmp_path):
    """请求 Host 可推导展示主机；无 scheme 的 S3 endpoint 补 http。"""
    settings.SFTPGO = _sftpgo_settings(tmp_path)
    settings.S3 = _s3_settings()
    assert resolve_public_host('192.168.1.32:8000') == '192.168.1.32'
    assert resolve_public_host('[::1]:8000') == '[::1]'
    assert resolve_public_host('panel.internal', configured='sftp.example.com') == 'sftp.example.com'
    assert normalized_s3_endpoint() == 'http://127.0.0.1:9000'
    assert is_trusted_source('127.0.0.1') is True
    assert is_trusted_source('203.0.113.9') is False


def test_status_snapshot_reports_reasons(sftp_cache, settings, tmp_path):
    """状态快照在 S3 不可用时返回原因码，而不是假装可用。"""
    settings.SFTPGO = _sftpgo_settings(tmp_path, S3_ENDPOINT='')
    settings.S3 = {**_s3_settings(), 'ENDPOINT': ''}
    snapshot = status_snapshot()
    assert snapshot['available'] is False
    assert snapshot['reason'] == 's3_not_configured'


def test_preflight_sftpgo_probe(settings, tmp_path):
    """preflight 对可用二进制/未启用状态给出通过结论。"""
    from src.apps.core.preflight import _probe_sftpgo

    fake = tmp_path / 'sftpgo'
    fake.write_text('#!/bin/sh\necho "SFTPGo 2.7.6"\n')
    fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
    settings.SFTPGO = _sftpgo_settings(tmp_path, BINARY=str(fake), AUTO_DOWNLOAD=False)
    passed, detail = _probe_sftpgo()
    assert passed is True
    assert 'sftpgo' in detail

    settings.SFTPGO = _sftpgo_settings(tmp_path, ENABLED=False)
    passed, detail = _probe_sftpgo()
    assert passed is True
    assert '未启用' in detail


def _embedded_sftpgo_skippable() -> bool:
    """内嵌 SFTPGo 监督测试是否因环境不可执行而跳过。

    固定版本 SFTPGo 资源包仅对声明平台提供（PINNED_ASSETS 目前仅 linux）；
    当前平台无资源包时 supervisor 无法拉起内嵌实例，属平台限制而非缺陷。
    """
    return shutil.which('sftpgo') is None or platform_asset() is None


@pytest.mark.skipif(_embedded_sftpgo_skippable(), reason='本机未安装 sftpgo 或当前平台无固定版本 SFTPGo 资源包')
def test_supervisor_starts_and_stops_embedded_sftpgo(sftp_cache, settings, tmp_path, monkeypatch):
    """supervisor 自动拉起 SFTPGo、发布 running 状态并在 stop 后回收进程。"""
    import socket
    import time

    import src.apps.plugin.core.sftp_gateway.supervisor as supervisor_module
    from src.apps.plugin.core.sftp_gateway.supervisor import (
        SftpGoSupervisor,
        read_runtime_status,
    )

    # 状态键 TTL 远短于进程生命期：监督循环必须持续续写，否则健康实例会被误判为启动中。
    monkeypatch.setattr(supervisor_module, 'CACHE_TTL_SFTPGO_STATUS', 1)
    monkeypatch.setattr(supervisor_module, '_RECONCILE_INTERVAL', 0.2)

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(('127.0.0.1', 0))
        port = int(probe.getsockname()[1])
    settings.SFTPGO = _sftpgo_settings(
        tmp_path, BINARY=shutil.which('sftpgo') or '', SFTP_PORT=port,
        MODE='embedded', AUTO_DOWNLOAD=False,
    )
    settings.S3 = _s3_settings()

    class _AlwaysLock:
        """始终可获取/续期/释放的分布式锁替身。"""

        def acquire(self) -> bool:
            """模拟锁立即可得。"""
            return True

        def refresh(self) -> bool:
            """模拟续期成功。"""
            return True

        def release(self) -> bool:
            """模拟释放成功。"""
            return True

    supervisor = SftpGoSupervisor(run_forever=False)
    supervisor._lock = _AlwaysLock()
    supervisor.start()
    try:
        deadline = time.monotonic() + 20
        status = None
        while time.monotonic() < deadline:
            status = read_runtime_status()
            if status is not None and status.state == 'running':
                break
            time.sleep(0.2)
        assert status is not None and status.state == 'running'
        time.sleep(1.6)
        refreshed = read_runtime_status()
        assert refreshed is not None and refreshed.state == 'running'
        with socket.create_connection(('127.0.0.1', port), timeout=2):
            pass
    finally:
        supervisor.stop()
    assert supervisor.process is None
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(('127.0.0.1', port), timeout=0.2):
                time.sleep(0.1)
        except OSError:
            break
    else:
        pytest.fail('SFTPGo 进程在 supervisor.stop() 后仍在监听')
