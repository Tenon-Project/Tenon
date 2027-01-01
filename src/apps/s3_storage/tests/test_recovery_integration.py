"""对象存储故障、回迁与票据的集成回归测试。"""

import hashlib
import os
import socket
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit
from urllib.request import urlopen

import pytest

from src.apps.s3_storage import local_backend, recovery, state
from src.apps.s3_storage.models import S3FallbackObject
from src.apps.s3_storage.tickets import issue_ticket, redact_ticket_path, verify_ticket
from src.middleware.APICallCounterMiddleware import _normalize_api_path
from src.util import s3Utils


@pytest.fixture
def isolated_store(settings, tmp_path):
    """为每个测试用例配置独立的本地对象目录。

    Args:
        settings: pytest-django 提供的 settings fixture。
        tmp_path: pytest 提供的临时目录。

    Yields:
        dict: 更新后的 ``settings.S3`` 配置字典。
    """
    settings.S3 = {**settings.S3, 'LOCAL_ROOT': str(tmp_path / 'objects'), 'BUCKET': 'fallback-integration', 'ENDPOINT': ''}
    state._cache_clear_degraded()
    yield settings.S3
    state._cache_clear_degraded()


def test_local_prefix_and_atomic_compose(isolated_store):
    """验证前缀按对象名匹配，且缺失分片时保留原目标对象。

    Args:
        isolated_store: 隔离的本地 S3 配置 fixture。
    """
    bucket = isolated_store['BUCKET']
    assert s3Utils.upload_bytes_to_s3(b'one', 'group/a')
    assert s3Utils.upload_bytes_to_s3(b'two', 'group/ab')
    assert s3Utils.upload_bytes_to_s3(b'old', 'target')
    assert not s3Utils.compose_s3_object('target', ['group/a', 'group/missing'])
    assert local_backend.read_bytes(bucket, 'target') == b'old'
    assert s3Utils.compose_s3_object('target', ['group/a', 'group/ab'])
    assert local_backend.read_bytes(bucket, 'target') == b'onetwo'
    assert [item['name'] for item in s3Utils.list_s3_objects('group/a', recursive=True)] == ['group/a', 'group/ab']
    assert not s3Utils.delete_s3_objects_by_prefix('/group')
    assert not s3Utils.delete_s3_objects_by_prefix('.')
    assert s3Utils.delete_s3_objects_by_prefix('group/a')
    assert not s3Utils.file_exists_in_s3('group/ab')


def test_local_checked_compose_does_not_publish_changed_source(isolated_store):
    bucket = isolated_store['BUCKET']
    assert s3Utils.upload_bytes_to_s3(b'new-size', 'source')
    assert s3Utils.upload_bytes_to_s3(b'old', 'target')
    assert not s3Utils.compose_s3_object('target', ['source'], expected_sources=((3, 'old-etag'),))
    assert local_backend.read_bytes(bucket, 'target') == b'old'
    assert s3Utils.compose_s3_object('target', ['source'], expected_sources=((8, 'etag'),))
    assert local_backend.read_bytes(bucket, 'target') == b'new-size'


def test_checked_single_source_compose_preserves_server_side_copy(settings, isolated_store):
    settings.S3 = {**isolated_store, 'ENDPOINT': 'rustfs:9000'}
    info = SimpleNamespace(content_type='application/octet-stream', size=3, etag='old')
    with patch.object(s3Utils, 'get_s3_client') as get_client, patch.object(s3Utils, 'ensure_bucket_exists'),             patch.object(s3Utils, 'get_s3_object_info', return_value=info):
        assert s3Utils.compose_s3_object('target', ['one'], expected_sources=((3, 'old'),))
    source = get_client.return_value.copy_object.call_args.args[2]
    assert source.match_etag == 'old'
    get_client.return_value.get_object.assert_not_called()


def test_checked_remote_compose_rejects_changed_source_before_copy(settings, isolated_store):
    settings.S3 = {**isolated_store, 'ENDPOINT': 'rustfs:9000'}
    with patch.object(s3Utils, 'get_s3_client') as get_client, patch.object(s3Utils, 'ensure_bucket_exists'):
        get_client.return_value.stat_object.return_value = SimpleNamespace(size=99, etag='changed')
        assert not s3Utils.compose_s3_object('target', ['a', 'b'], expected_sources=((3, 'old'), (4, 'old')))
    get_client.return_value.compose_object.assert_not_called()
    get_client.return_value.copy_object.assert_not_called()


def test_remote_compose_uses_minio_compose_sources(settings, isolated_store):
    """验证远端合成会向 MinIO 客户端传入 ``ComposeSource`` 实例。

    Args:
        settings: pytest-django 提供的 settings fixture。
        isolated_store: 隔离的本地 S3 配置 fixture。
    """
    from minio.commonconfig import ComposeSource

    settings.S3 = {**isolated_store, 'ENDPOINT': 'rustfs:9000'}
    with patch.object(s3Utils, 'get_s3_client') as get_client, patch.object(s3Utils, 'ensure_bucket_exists'):
        assert s3Utils.compose_s3_object('target', ['one', 'two'])

    bucket, target, sources = get_client.return_value.compose_object.call_args.args
    assert (bucket, target) == (isolated_store['BUCKET'], 'target')
    assert all(isinstance(source, ComposeSource) for source in sources)
    assert [source.object_name for source in sources] == ['one', 'two']


def test_remote_compose_single_source_uses_server_side_copy(settings, isolated_store):
    """验证单源合成在类型一致时优先走服务端复制，绕开 RustFS 极小单段 compose 误报。

    Args:
        settings: pytest-django 提供的 settings fixture。
        isolated_store: 隔离的本地 S3 配置 fixture。
    """
    from minio.commonconfig import CopySource

    settings.S3 = {**isolated_store, 'ENDPOINT': 'rustfs:9000'}
    info = SimpleNamespace(content_type='application/octet-stream')
    with patch.object(s3Utils, 'get_s3_client') as get_client, patch.object(s3Utils, 'ensure_bucket_exists'), \
            patch.object(s3Utils, 'get_s3_object_info', return_value=info):
        assert s3Utils.compose_s3_object('target', ['one'])

    bucket, target, source = get_client.return_value.copy_object.call_args.args
    assert (bucket, target) == (isolated_store['BUCKET'], 'target')
    assert isinstance(source, CopySource)
    assert (source.bucket_name, source.object_name) == (isolated_store['BUCKET'], 'one')
    get_client.return_value.copy_object.assert_called_once()
    get_client.return_value.get_object.assert_not_called()
    get_client.return_value.compose_object.assert_not_called()


def test_remote_compose_single_source_copy_failure_does_not_relay_through_panel(settings, isolated_store):
    """验证服务端复制失败时退回 compose，不经 Panel 全量中转。

    Args:
        settings: pytest-django 提供的 settings fixture。
        isolated_store: 隔离的本地 S3 配置 fixture。
    """
    settings.S3 = {**isolated_store, 'ENDPOINT': 'rustfs:9000'}
    info = SimpleNamespace(content_type='application/octet-stream')
    with patch.object(s3Utils, 'get_s3_client') as get_client, patch.object(s3Utils, 'ensure_bucket_exists'), \
            patch.object(s3Utils, 'get_s3_object_info', return_value=info):
        get_client.return_value.copy_object.side_effect = RuntimeError('copy unsupported')
        assert s3Utils.compose_s3_object('target', ['one'])

    get_client.return_value.copy_object.assert_called_once()
    get_client.return_value.get_object.assert_not_called()
    get_client.return_value.compose_object.assert_called_once()


def test_remote_compose_single_source_keeps_requested_content_type(settings, isolated_store):
    """验证请求类型与源类型不同时改走 compose 以保留目标 Content-Type。

    Args:
        settings: pytest-django 提供的 settings fixture。
        isolated_store: 隔离的本地 S3 配置 fixture。
    """
    settings.S3 = {**isolated_store, 'ENDPOINT': 'rustfs:9000'}
    info = SimpleNamespace(content_type='application/zip')
    with patch.object(s3Utils, 'get_s3_client') as get_client, patch.object(s3Utils, 'ensure_bucket_exists'), \
            patch.object(s3Utils, 'get_s3_object_info', return_value=info):
        assert s3Utils.compose_s3_object('target', ['one'], content_type='application/x-tar')

    get_client.return_value.copy_object.assert_not_called()
    get_client.return_value.compose_object.assert_called_once()
    assert get_client.return_value.compose_object.call_args.kwargs['metadata'] == {
        'Content-Type': 'application/x-tar',
    }


def test_remote_compose_single_source_missing_object_skips_copy(settings, isolated_store):
    """验证源对象缺失时跳过服务端复制并交由 compose 处理。

    Args:
        settings: pytest-django 提供的 settings fixture。
        isolated_store: 隔离的本地 S3 配置 fixture。
    """
    settings.S3 = {**isolated_store, 'ENDPOINT': 'rustfs:9000'}
    with patch.object(s3Utils, 'get_s3_client') as get_client, patch.object(s3Utils, 'ensure_bucket_exists'), \
            patch.object(s3Utils, 'get_s3_object_info', return_value=None):
        s3Utils.compose_s3_object('target', ['missing'])

    get_client.return_value.copy_object.assert_not_called()
    get_client.return_value.compose_object.assert_called_once()


def test_local_single_source_compose_preserves_bytes(isolated_store):
    """验证本地模式单源合成经流式复制完整保留字节内容。

    Args:
        isolated_store: 隔离的本地 S3 配置 fixture。
    """
    assert s3Utils.upload_bytes_to_s3(b'local-bytes', 'local-source')
    assert s3Utils.compose_s3_object('local-target', ['local-source'])
    assert local_backend.read_bytes(isolated_store['BUCKET'], 'local-target') == b'local-bytes'


def test_ticket_rejects_other_bucket_and_enforces_upload_size(client, isolated_store):
    """验证票据代理路由校验存储桶绑定与签名大小上限。

    Args:
        client: Django 测试客户端。
        isolated_store: 隔离的本地 S3 配置 fixture。
    """
    other_ticket = issue_ticket(op='put', bucket='old-bucket', key='file')
    response = client.put(f'/api/s3/storage/object/{other_ticket}', b'ok', content_type='text/plain')
    assert response.status_code == 403
    url = s3Utils.get_presigned_put_url('file', max_size=2)
    assert client.put(url, b'abc', content_type='text/plain').status_code == 413
    assert not s3Utils.file_exists_in_s3('file')
    assert client.put(url, b'ab', content_type='text/plain').status_code == 200
    assert _normalize_api_path(url) == '/api/s3/storage/object/'
    assert redact_ticket_path(f'Forbidden: {url}') == 'Forbidden: /api/s3/storage/object/<ticket>'


async def test_asgi_ticket_download_streams_in_bounded_chunks(async_client, isolated_store):
    """验证 ASGI 代理端点通过异步迭代器分块发送大对象。

    Args:
        async_client: Django 异步测试客户端。
        isolated_store: 隔离的本地 S3 配置 fixture。
    """
    payload = b'a' * (1024 * 1024) + b'tail'
    local_backend.put_bytes(isolated_store['BUCKET'], 'large', payload)
    response = await async_client.get(s3Utils.get_presigned_url('large'))
    assert response.status_code == 200
    assert response.is_async
    assert response['Content-Length'] == str(len(payload))
    try:
        assert [chunk async for chunk in response.streaming_content] == [payload[:-4], b'tail']
    finally:
        response.close()


@pytest.mark.django_db
def test_recovery_keeps_local_when_remote_integrity_check_fails(isolated_store):
    """验证仅凭上传成功不足以删除本地副本，必须通过远端摘要校验。

    Args:
        isolated_store: 隔离的本地 S3 配置 fixture。
    """
    isolated_store['ENDPOINT'] = '127.0.0.1:1'
    state.mark_degraded()
    assert s3Utils.upload_bytes_to_s3(b'expected', 'file')
    with patch.object(s3Utils, 'upload_stream_to_s3', return_value=True), patch.object(
        s3Utils, '_open_remote_stream', side_effect=ConnectionError('offline'),
    ) as remote_read:
        result = recovery.migrate_pending(ignore_routing=True)
    remote_read.assert_called_once_with('file')
    row = S3FallbackObject.objects.get(object_key='file')
    assert result.migrated == 0
    assert row.status == S3FallbackObject.STATUS_PENDING
    assert row.attempts == 0
    assert s3Utils.read_s3_object_text('file') == 'expected'


def test_redirect_keeps_local_write_that_arrives_during_signing(isolated_store):
    """验证签名期间出现待迁本地写入时继续保留 Django 下载路径。

    Args:
        isolated_store: 隔离的本地 S3 配置 fixture。
    """
    isolated_store['ENDPOINT'] = '127.0.0.1:1'
    until = int(datetime.now(timezone.utc).timestamp()) + 60
    with patch.object(s3Utils, '_has_current_local', side_effect=[False, True]), patch.object(
        s3Utils, 'get_s3_client',
    ) as remote, patch.object(s3Utils, 'get_s3_presign_client') as signer:
        signer.return_value.presigned_get_object.return_value = 'http://s3.test/file'
        assert s3Utils.get_presigned_url('file', ticket_expires_at=until) is None
        remote.return_value.stat_object.assert_called_once_with(isolated_store['BUCKET'], 'file')


@pytest.mark.e2e
@pytest.mark.django_db(transaction=True)
def test_real_minio_ticket_survives_outage_and_replay(client, isolated_store):
    """通过真实 MinIO 实例、数据库和票据 API 端到端验证降级与回迁。

    Args:
        client: Django 测试客户端。
        isolated_store: 隔离的本地 S3 配置 fixture。
    """
    endpoint = os.getenv('SM_TEST_MINIO_ENDPOINT')
    if not endpoint:
        pytest.skip('需要隔离的 MinIO 测试实例')
    isolated_store.update(
        ENDPOINT=endpoint,
        ACCESS_KEY=os.getenv('SM_TEST_MINIO_ACCESS_KEY', 'smfallback'),
        SECRET_KEY=os.getenv('SM_TEST_MINIO_SECRET_KEY', 'smfallback-test-only'),
        SECURE=False,
        PUBLIC_ENDPOINT='', PUBLIC_SECURE=False,
    )
    assert s3Utils.upload_bytes_to_s3(b'remote', 'original')
    with socket.socket() as unavailable:
        unavailable.bind(('127.0.0.1', 0))
        isolated_store['ENDPOINT'] = f'127.0.0.1:{unavailable.getsockname()[1]}'
        assert s3Utils.upload_bytes_to_s3(b'local', 'original', 'text/plain')
        assert state.current_mode().degraded
        assert not s3Utils.delete_file_from_s3('original')
        ticket_url = s3Utils.get_presigned_url('original')
        assert b''.join(client.get(ticket_url).streaming_content) == b'local'
        put_url = s3Utils.get_presigned_put_url('chunk', max_size=8)
        assert client.put(put_url, b'chunk', content_type='text/plain').status_code == 200
        assert s3Utils.copy_s3_object('chunk', 'copy')
        assert s3Utils.compose_s3_object('merged', ['original', 'copy'])

    isolated_store['ENDPOINT'] = endpoint
    assert recovery.run_recovery_job() == {'status': 'ok', 'migrated': 4, 'failed': 0, 'read': 4}
    redirected = client.get(ticket_url)
    assert redirected.status_code == 302
    assert redirected['Cache-Control'] == 'private, no-store'
    location = redirected['Location']
    signature = parse_qs(urlsplit(location).query)
    signed_at = datetime.strptime(signature['X-Amz-Date'][0], '%Y%m%dT%H%M%SZ').replace(tzinfo=timezone.utc)
    signed_expiry = int(signed_at.timestamp()) + int(signature['X-Amz-Expires'][0])
    assert signed_expiry <= verify_ticket(ticket_url.rsplit('/', 1)[-1]).exp
    with urlopen(location, timeout=10) as response:
        assert response.read() == b'local'
    assert s3Utils.calculate_s3_object_sha256('merged', force_remote=True) == hashlib.sha256(b'localchunk').hexdigest()
    assert s3Utils.get_s3_object_info('copy').content_type == 'text/plain'
    assert not list(local_backend.iter_prefix_files(isolated_store['BUCKET'], ''))
    assert recovery.run_recovery_job()['migrated'] == 0
