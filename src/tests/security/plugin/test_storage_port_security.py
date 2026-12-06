"""PluginStoragePort 安全测试。

每个测试是一个独立的安全边界。命名空间隔离与配额是 S3存储直连模型下唯一
能阻止跨插件覆盖的机制（节点直接 PUT/GET S3存储，面板事后无法回溯）。
"""
from __future__ import annotations

import datetime

import pytest

from src.apps.plugin.core.port_adapters import StoragePortAdapter
from src.apps.plugin.ports.storage import (
    ComposeSourceSpec,
    PresignedPutResult,
    PresignedPutSpec,
    StorageQuotaConfig,
)


class _FakeStatObject:
    def __init__(self, *, size: int, content_type: str = "application/octet-stream",
                 etag: str = "e", last_modified: datetime.datetime | None = None):
        self.size = size
        self.content_type = content_type
        self.etag = etag
        self.last_modified = last_modified or datetime.datetime(2026, 6, 1)


class _FakeListObject:
    def __init__(self, *, object_name: str, size: int):
        self.object_name = object_name
        self.size = size
        self.etag = ""
        self.content_type = ""
        self.last_modified = datetime.datetime(2026, 6, 1)


class _FakeS3Client:
    def __init__(self, *, objects: dict[str, _FakeStatObject] | None = None):
        self.objects: dict[str, _FakeStatObject] = dict(objects or {})
        self.data: dict[str, bytes] = {}

    def get_presigned_url(self, method, bucket, object_name, *, expires):
        seconds = int(expires.total_seconds())
        return (
            f"https://s3.example/{bucket}/{object_name}"
            f"?X-Amz-Expires={seconds}&X-Amz-Date=20260601T000000Z"
            f"&X-Amz-Signature=sig"
        )

    def presigned_get_object(self, bucket, object_name, *, expires):
        seconds = int(expires.total_seconds())
        return (
            f"https://s3.example/{bucket}/{object_name}"
            f"?X-Amz-Expires={seconds}&X-Amz-Date=20260601T000000Z"
            f"&X-Amz-Signature=sig"
        )

    def stat_object(self, bucket, object_name):
        if object_name in self.objects:
            return self.objects[object_name]
        from minio.error import S3Error
        raise S3Error(
            code="NoSuchKey", message="missing", resource=object_name,
            request_id="", host_id="", response=None,
        )

    def list_objects(self, bucket, *, prefix: str, recursive: bool):
        for name, meta in self.objects.items():
            if name.startswith(prefix):
                yield _FakeListObject(object_name=name, size=meta.size)

    def compose_object(self, bucket, object_name, sources, metadata=None):
        total = sum(self.objects[source.object_name].size for source in sources)
        self.objects[object_name] = _FakeStatObject(size=total)

    def remove_object(self, bucket, object_name):
        self.objects.pop(object_name, None)
        self.data.pop(object_name, None)


    def get_object(self, bucket, object_name):
        if object_name not in self.objects and object_name not in self.data:
            raise KeyError(object_name)
        return _FakeObjectResponse(self.data.get(object_name, object_name.encode("utf-8")))

    def put_object(self, bucket, object_name, data, *, length, content_type):
        content = data.read(length)
        self.data[object_name] = content
        self.objects[object_name] = _FakeStatObject(size=len(content), content_type=content_type)


class _FakeObjectResponse:
    def __init__(self, content: bytes):
        self.content = content

    def stream(self, chunk_size):
        yield self.content

    def close(self):
        pass

    def release_conn(self):
        pass


DEFAULT_QUOTA = StorageQuotaConfig(
    bucket_quota_bytes=10 * 1024 * 1024,
    max_object_bytes=1 * 1024 * 1024,
    allowed_content_types=("application/octet-stream", "application/gzip"),
    retention_days=30,
)


def test_batch_presign_scans_usage_once_and_preserves_owner(adapter, monkeypatch):
    scans = []
    original = adapter._namespace_usage_bytes
    monkeypatch.setattr(adapter, '_namespace_usage_bytes', lambda owner: scans.append(owner) or original(owner))
    rows = adapter.presigned_put_urls('my-plugin', tuple(PresignedPutSpec(f'uploads/{i}', 'application/octet-stream', 17)
        for i in range(64)), expires_seconds=600)
    assert scans == ['my-plugin']
    assert len(rows) == 64
    assert all(row.object_key.startswith('plugin/my-plugin/uploads/') and row.max_size_bytes == 17 for row in rows)
    assert all(dict(row.headers) == {'Content-Type': 'application/octet-stream'} for row in rows)


def test_batch_presign_checks_combined_quota_before_signing(adapter, fake_client, monkeypatch):
    adapter._quota_config = StorageQuotaConfig(10 * 1024**2, 8 * 1024**2, ('application/octet-stream',), 30)
    fake_client.objects['plugin/my-plugin/existing'] = _FakeStatObject(size=2 * 1024**2)
    signed = []
    monkeypatch.setattr(fake_client, 'get_presigned_url', lambda *a, **kw: signed.append(a))
    with pytest.raises(PermissionError, match='配额'):
        adapter.presigned_put_urls('my-plugin', (PresignedPutSpec('a', 'application/octet-stream', 4 * 1024**2),
            PresignedPutSpec('b', 'application/octet-stream', 5 * 1024**2)), expires_seconds=600)
    assert signed == []


@pytest.mark.parametrize('case', ['owner', 'namespace', 'duplicate', 'too-many', 'empty', 'mime'])
def test_batch_presign_rejects_invalid_scope_before_storage_io(adapter, monkeypatch, case):
    monkeypatch.setattr(adapter, '_namespace_usage_bytes', lambda *_: pytest.fail('invalid batch reached storage'))
    rows = (PresignedPutSpec('a', 'application/octet-stream', 1),)
    owner = 'my-plugin'
    if case == 'owner': owner = 'other-plugin'
    elif case == 'namespace': rows += (PresignedPutSpec('plugin/other-plugin/b', 'application/octet-stream', 1),)
    elif case == 'duplicate': rows += (PresignedPutSpec('plugin/my-plugin/a', 'application/octet-stream', 1),)
    elif case == 'too-many': rows *= 129
    elif case == 'empty': rows = ()
    elif case == 'mime': rows = (PresignedPutSpec('a', 'text/html', 1),)
    with pytest.raises((PermissionError, ValueError)):
        adapter.presigned_put_urls(owner, rows, expires_seconds=600)


@pytest.mark.parametrize('size', [True, 0, -1, 1.5, '1'])
def test_batch_upload_spec_rejects_loose_size_types(size):
    with pytest.raises(ValueError):
        PresignedPutSpec('a', 'application/octet-stream', size)


@pytest.fixture
def fixed_clock():
    return lambda: 1_750_000_000


@pytest.fixture
def fake_client():
    return _FakeS3Client()


@pytest.fixture
def adapter(tmp_path, fake_client, fixed_clock):
    return StoragePortAdapter(
        "my-plugin",
        str(tmp_path),
        quota_config=DEFAULT_QUOTA,
        s3_client_factory=lambda: fake_client,
        presign_client_factory=lambda: fake_client,
        bucket="b",
        clock=fixed_clock,
    )


class TestCrossNamespaceRejected:
    def test_plugin_cannot_presign_other_plugin_prefix(self, adapter):
        with pytest.raises(PermissionError, match="plugin/"):
            adapter.presigned_put_url(
                "my-plugin",
                "plugin/other-plugin/foo",
                expires_seconds=300,
                content_type="application/octet-stream",
                max_size_bytes=1024,
            )

    def test_plugin_cannot_get_other_plugin_prefix(self, adapter):
        with pytest.raises(PermissionError, match="plugin/"):
            adapter.presigned_get_url(
                "my-plugin",
                "plugin/other-plugin/foo",
                expires_seconds=300,
            )

    def test_plugin_cannot_head_other_plugin_prefix(self, adapter):
        with pytest.raises(PermissionError, match="plugin/"):
            adapter.head_object("my-plugin", "plugin/other-plugin/foo")

    def test_plugin_cannot_delete_other_plugin_prefix(self, adapter):
        with pytest.raises(PermissionError, match="plugin/"):
            adapter.delete_object("my-plugin", "plugin/other-plugin/foo")

    def test_plugin_cannot_read_other_plugin_prefix(self, adapter):
        with pytest.raises(PermissionError, match="plugin/"):
            adapter.read_object("my-plugin", "plugin/other-plugin/foo")

    def test_plugin_cannot_write_other_plugin_prefix(self, adapter):
        with pytest.raises(PermissionError, match="plugin/"):
            adapter.write_object(
                "my-plugin",
                "plugin/other-plugin/foo",
                b"x",
                content_type="application/octet-stream",
            )

    def test_plugin_cannot_compose_to_other_plugin_prefix(self, adapter):
        with pytest.raises(PermissionError, match="plugin/"):
            adapter.compose_object(
                "my-plugin",
                "plugin/other-plugin/final.bin",
                (ComposeSourceSpec(key="chunks/a.part", size_bytes=1),),
                content_type="application/octet-stream",
            )

    def test_plugin_cannot_compose_from_other_plugin_prefix(self, adapter):
        with pytest.raises(PermissionError, match="plugin/"):
            adapter.compose_object(
                "my-plugin",
                "final.bin",
                (ComposeSourceSpec(key="plugin/other-plugin/chunks/a.part", size_bytes=1),),
                content_type="application/octet-stream",
            )

    def test_plugin_cannot_list_other_plugin_prefix(self, adapter):
        with pytest.raises(PermissionError, match="plugin/"):
            adapter.list_objects("my-plugin", prefix="plugin/other-plugin/")

    def test_adapter_rejects_caller_with_different_plugin_id(self, adapter):
        with pytest.raises(PermissionError, match="other-plugin"):
            adapter.presigned_put_url(
                "other-plugin",
                "foo",
                expires_seconds=300,
                content_type="application/octet-stream",
                max_size_bytes=1024,
            )


class TestPathTraversalRejected:
    def test_path_traversal_rejected(self, adapter):
        with pytest.raises(PermissionError, match="路径回溯"):
            adapter.presigned_put_url(
                "my-plugin",
                "../escape",
                expires_seconds=300,
                content_type="application/octet-stream",
                max_size_bytes=1024,
            )

    def test_path_traversal_in_middle_rejected(self, adapter):
        with pytest.raises(PermissionError, match="路径回溯"):
            adapter.presigned_get_url(
                "my-plugin",
                "foo/../../other-plugin/bar",
                expires_seconds=300,
            )

    def test_path_traversal_in_head_rejected(self, adapter):
        with pytest.raises(PermissionError, match="路径回溯"):
            adapter.head_object("my-plugin", "../etc/passwd")

    def test_path_traversal_via_list_prefix_rejected(self, adapter):
        with pytest.raises(PermissionError, match="路径回溯"):
            adapter.list_objects("my-plugin", prefix="../other")

    def test_path_traversal_via_compose_destination_rejected(self, adapter):
        with pytest.raises(PermissionError, match="路径回溯"):
            adapter.compose_object(
                "my-plugin",
                "../final.bin",
                (ComposeSourceSpec(key="chunks/a.part", size_bytes=1),),
                content_type="application/octet-stream",
            )

    def test_path_traversal_via_compose_source_rejected(self, adapter):
        with pytest.raises(PermissionError, match="路径回溯"):
            adapter.compose_object(
                "my-plugin",
                "final.bin",
                (ComposeSourceSpec(key="../chunks/a.part", size_bytes=1),),
                content_type="application/octet-stream",
            )

    def test_filename_starting_with_dotdot_text_allowed(self, adapter):
        result = adapter.presigned_put_url(
            "my-plugin",
            "..foo/bar",
            expires_seconds=300,
            content_type="application/octet-stream",
            max_size_bytes=1024,
        )
        assert result.object_key == "plugin/my-plugin/..foo/bar"


class TestAbsoluteKeyRejected:
    def test_absolute_key_rejected(self, adapter):
        with pytest.raises(PermissionError, match="绝对路径"):
            adapter.presigned_put_url(
                "my-plugin",
                "/etc/passwd",
                expires_seconds=300,
                content_type="application/octet-stream",
                max_size_bytes=1024,
            )

    def test_absolute_key_rejected_on_get(self, adapter):
        with pytest.raises(PermissionError, match="绝对路径"):
            adapter.presigned_get_url("my-plugin", "/etc/passwd", expires_seconds=300)


class TestQuotaEnforcement:
    def test_quota_exceeded_rejects_presigned_url_minting(self, tmp_path, fixed_clock):
        existing = {
            "plugin/my-plugin/old.bin": _FakeStatObject(size=9 * 1024 * 1024 + 512 * 1024),
        }
        client = _FakeS3Client(objects=existing)
        adapter = StoragePortAdapter(
            "my-plugin",
            str(tmp_path),
            quota_config=DEFAULT_QUOTA,
            s3_client_factory=lambda: client,
            presign_client_factory=lambda: client,
            bucket="b",
            clock=fixed_clock,
        )
        with pytest.raises(PermissionError, match="配额"):
            adapter.presigned_put_url(
                "my-plugin",
                "new.bin",
                expires_seconds=300,
                content_type="application/octet-stream",
                max_size_bytes=1 * 1024 * 1024,
            )

    def test_quota_allows_when_within_budget(self, tmp_path, fixed_clock):
        existing = {
            "plugin/my-plugin/old.bin": _FakeStatObject(size=1 * 1024 * 1024),
        }
        client = _FakeS3Client(objects=existing)
        adapter = StoragePortAdapter(
            "my-plugin",
            str(tmp_path),
            quota_config=DEFAULT_QUOTA,
            s3_client_factory=lambda: client,
            presign_client_factory=lambda: client,
            bucket="b",
            clock=fixed_clock,
        )
        result = adapter.presigned_put_url(
            "my-plugin",
            "new.bin",
            expires_seconds=300,
            content_type="application/octet-stream",
            max_size_bytes=1 * 1024 * 1024,
        )
        assert isinstance(result, PresignedPutResult)


class TestContentTypeEnforcement:
    def test_disallowed_content_type_rejected(self, adapter):
        with pytest.raises(PermissionError, match="content_type"):
            adapter.presigned_put_url(
                "my-plugin",
                "script.sh",
                expires_seconds=300,
                content_type="application/x-sh",
                max_size_bytes=1024,
            )

    def test_content_type_match_is_case_insensitive(self, adapter):
        result = adapter.presigned_put_url(
            "my-plugin",
            "blob.bin",
            expires_seconds=300,
            content_type="Application/Octet-Stream",
            max_size_bytes=1024,
        )
        assert result.content_type == "application/octet-stream"

    def test_empty_content_type_rejected(self, adapter):
        with pytest.raises(ValueError, match="content_type"):
            adapter.presigned_put_url(
                "my-plugin",
                "blob.bin",
                expires_seconds=300,
                content_type="",
                max_size_bytes=1024,
            )


class TestMaxObjectSizeEnforcement:
    def test_max_object_size_enforced_in_url_conditions(self, adapter):
        with pytest.raises(PermissionError, match="单对象大小"):
            adapter.presigned_put_url(
                "my-plugin",
                "huge.bin",
                expires_seconds=300,
                content_type="application/octet-stream",
                max_size_bytes=2 * 1024 * 1024,
            )

    def test_max_object_size_returned_in_upload_result(self, adapter):
        result = adapter.presigned_put_url(
            "my-plugin",
            "file.bin",
            expires_seconds=300,
            content_type="application/octet-stream",
            max_size_bytes=512 * 1024,
        )
        assert result.max_size_bytes == 512 * 1024

    def test_zero_or_negative_max_size_rejected(self, adapter):
        with pytest.raises(ValueError):
            adapter.presigned_put_url(
                "my-plugin",
                "file.bin",
                expires_seconds=300,
                content_type="application/octet-stream",
                max_size_bytes=0,
            )
        with pytest.raises(ValueError):
            adapter.presigned_put_url(
                "my-plugin",
                "file.bin",
                expires_seconds=300,
                content_type="application/octet-stream",
                max_size_bytes=-1,
            )


class TestUrlExpiry:
    def test_url_expiry_enforced(self, adapter):
        result = adapter.presigned_put_url(
            "my-plugin",
            "file.bin",
            expires_seconds=900,
            content_type="application/octet-stream",
            max_size_bytes=1024,
        )
        assert result.expires_at == 1_750_000_000 + 900
        assert "X-Amz-Expires=900" in result.url
        assert dict(result.headers) == {'Content-Type': 'application/octet-stream'}

    def test_expires_seconds_must_be_positive(self, adapter):
        with pytest.raises(ValueError):
            adapter.presigned_put_url(
                "my-plugin",
                "file.bin",
                expires_seconds=0,
                content_type="application/octet-stream",
                max_size_bytes=1024,
            )

    def test_expires_seconds_capped_at_seven_days(self, adapter):
        with pytest.raises(ValueError):
            adapter.presigned_put_url(
                "my-plugin",
                "file.bin",
                expires_seconds=8 * 24 * 3600,
                content_type="application/octet-stream",
                max_size_bytes=1024,
            )

    def test_get_url_expiry_validation(self, adapter):
        with pytest.raises(ValueError):
            adapter.presigned_get_url("my-plugin", "file.bin", expires_seconds=-1)


class TestPresignedPutWithoutPermissionDenied:
    """验证 BasePlugin.host_storage_presigned_put 在缺少权限时拒绝。"""

    def _make_plugin(self, permissions):
        from src.plugin_sdk import PluginService
        from src.plugin_sdk.testing import FakeHost

        class _StubPlugin(PluginService):
            plugin_id = 'stub-plugin'
            plugin_name = 'Stub'

            def on_load(self):
                pass

        plugin = _StubPlugin()
        ctx = FakeHost(plugin_id='stub-plugin').grant(*permissions).context()
        plugin.set_context(ctx)
        return plugin

    def test_presigned_put_without_permission_denied(self):
        plugin = self._make_plugin(permissions=['plugin.storage.read'])
        with pytest.raises(PermissionError, match="plugin.storage.write"):
            plugin.host_storage_presigned_put(
                "file.bin",
                expires_seconds=300,
                content_type="application/octet-stream",
                max_size_bytes=1024,
            )

    def test_presigned_get_without_permission_denied(self):
        plugin = self._make_plugin(permissions=['plugin.storage.write'])
        with pytest.raises(PermissionError, match="plugin.storage.read"):
            plugin.host_storage_presigned_get("file.bin", expires_seconds=300)

    def test_delete_without_permission_denied(self):
        plugin = self._make_plugin(permissions=['plugin.storage.read', 'plugin.storage.write'])
        with pytest.raises(PermissionError, match="plugin.storage.delete"):
            plugin.host_storage_delete("file.bin")

    def test_list_without_permission_denied(self):
        plugin = self._make_plugin(permissions=['plugin.storage.write'])
        with pytest.raises(PermissionError, match="plugin.storage.read"):
            plugin.host_storage_list()

    def test_head_without_permission_denied(self):
        plugin = self._make_plugin(permissions=['plugin.storage.write'])
        with pytest.raises(PermissionError, match="plugin.storage.read"):
            plugin.host_storage_head("file.bin")

    def test_read_without_permission_denied(self):
        plugin = self._make_plugin(permissions=['plugin.storage.write'])
        with pytest.raises(PermissionError, match="plugin.storage.read"):
            plugin.host_storage_read("file.bin")

    def test_write_without_permission_denied(self):
        plugin = self._make_plugin(permissions=['plugin.storage.read'])
        with pytest.raises(PermissionError, match="plugin.storage.write"):
            plugin.host_storage_write("file.bin", b"x", content_type="application/octet-stream")


def test_default_storage_clients_reuse_connections_until_config_or_process_changes(monkeypatch):
    from django.test import override_settings
    from src.util import s3Utils
    instances = []
    def create():
        value = object()
        instances.append(value)
        return value
    monkeypatch.setattr(s3Utils, 'get_s3_client', create)
    monkeypatch.setattr(s3Utils, 'get_s3_presign_client', create)
    monkeypatch.setattr('src.apps.plugin.core.port_adapters.os.getpid', lambda: 100)
    config = {'ENDPOINT': 'storage.example', 'ACCESS_KEY': 'a', 'SECRET_KEY': 'b', 'SECURE': True, 'BUCKET': 'objects'}
    with override_settings(S3=config):
        adapter = StoragePortAdapter('sample', '/unused', quota_config=DEFAULT_QUOTA)
        first, signed = adapter._client(), adapter._presign_client()
        assert adapter._client() is first
        assert adapter._presign_client() is signed
        assert first is not signed
        assert len(instances) == 2
        with override_settings(S3={**config, 'SECRET_KEY': 'rotated'}):
            assert adapter._client() is not first
        current = adapter._client()
        monkeypatch.setattr('src.apps.plugin.core.port_adapters.os.getpid', lambda: 101)
        assert adapter._client() is not current


def test_storage_hash_streams_without_buffering_the_full_object(adapter, fake_client, monkeypatch):
    import hashlib
    key = 'plugin/my-plugin/images/example.png'
    fake_client.objects[key] = _FakeStatObject(size=6)
    fake_client.data[key] = b'abcdef'
    monkeypatch.setattr(adapter, 'read_object', lambda *_args, **_kwargs: pytest.fail('hash must stream'))
    assert adapter.sha256_object('my-plugin', 'images/example.png') == hashlib.sha256(b'abcdef').hexdigest()


@pytest.mark.parametrize('failure', ['overflow', 'read_error'])
def test_storage_hash_limits_streamed_bytes_and_releases_failed_responses(adapter, fake_client, monkeypatch, failure):
    key = 'plugin/my-plugin/images/example.png'
    fake_client.objects[key] = _FakeStatObject(size=1)
    closed = []
    class Response:
        def stream(self, _chunk_size):
            if failure == 'read_error':
                raise RuntimeError('read failed')
            yield b'x' * (DEFAULT_QUOTA.max_object_bytes + 1)
        def close(self):
            closed.append('close')
        def release_conn(self):
            closed.append('release')
    monkeypatch.setattr(fake_client, 'get_object', lambda *_: Response())
    with pytest.raises(PermissionError if failure == 'overflow' else RuntimeError):
        adapter.sha256_object('my-plugin', 'images/example.png')
    assert closed == ['close', 'release']
