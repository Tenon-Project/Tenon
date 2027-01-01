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


pytestmark = pytest.mark.django_db


class _FakeStatObject:
    """模拟 S3 对象元数据，用于配额与类型校验测试。"""

    def __init__(self, *, size: int, content_type: str = "application/octet-stream",
                 etag: str = "e", last_modified: datetime.datetime | None = None):
        """记录对象大小、内容类型与时间戳等元数据。"""
        self.size = size
        self.content_type = content_type
        self.etag = etag
        self.last_modified = last_modified or datetime.datetime(2026, 6, 1)


class _FakeListObject:
    """模拟 list_objects 返回的单条对象记录。"""

    def __init__(self, *, object_name: str, size: int):
        """记录对象名与大小。"""
        self.object_name = object_name
        self.size = size
        self.etag = ""
        self.content_type = ""
        self.last_modified = datetime.datetime(2026, 6, 1)


class _FakeS3Client:
    """内存版 S3 客户端替身，覆盖端口适配器用到的全部操作。"""

    def __init__(self, *, objects: dict[str, _FakeStatObject] | None = None):
        """初始化对象元数据表与字节内容表。"""
        self.objects: dict[str, _FakeStatObject] = dict(objects or {})
        self.data: dict[str, bytes] = {}

    def get_presigned_url(self, method, bucket, object_name, *, expires):
        """生成带过期参数的假预签名上传 URL。"""
        seconds = int(expires.total_seconds())
        return (
            f"https://s3.example/{bucket}/{object_name}"
            f"?X-Amz-Expires={seconds}&X-Amz-Date=20260601T000000Z"
            f"&X-Amz-Signature=sig"
        )

    def presigned_get_object(self, bucket, object_name, *, expires):
        """生成带过期参数的假预签名下载 URL。"""
        seconds = int(expires.total_seconds())
        return (
            f"https://s3.example/{bucket}/{object_name}"
            f"?X-Amz-Expires={seconds}&X-Amz-Date=20260601T000000Z"
            f"&X-Amz-Signature=sig"
        )

    def stat_object(self, bucket, object_name):
        """返回对象元数据，缺失时抛出 S3Error。"""
        if object_name in self.objects:
            return self.objects[object_name]
        from minio.error import S3Error
        raise S3Error(
            code="NoSuchKey", message="missing", resource=object_name,
            request_id="", host_id="", response=None,
        )

    def list_objects(self, bucket, *, prefix: str, recursive: bool, start_after: str = ""):
        """按前缀迭代对象记录。"""
        for name, meta in sorted(self.objects.items()):
            if name.startswith(prefix) and name > start_after:
                yield _FakeListObject(object_name=name, size=meta.size)

    def compose_object(self, bucket, object_name, sources, metadata=None):
        """按源对象大小之和记录合并结果。"""
        total = sum(self.objects[getattr(source, "object_name", source)].size for source in sources)
        self.objects[object_name] = _FakeStatObject(size=total)

    def remove_object(self, bucket, object_name):
        """删除对象元数据与字节内容。"""
        self.objects.pop(object_name, None)
        self.data.pop(object_name, None)


    def get_object(self, bucket, object_name):
        """读取对象字节内容，缺失时抛出 KeyError。"""
        if object_name not in self.objects and object_name not in self.data:
            raise KeyError(object_name)
        return _FakeObjectResponse(self.data.get(object_name, object_name.encode("utf-8")))

    def put_object(self, bucket, object_name, data, *, length, content_type):
        """写入对象字节内容并登记元数据。"""
        content = data.read(length)
        self.data[object_name] = content
        self.objects[object_name] = _FakeStatObject(size=len(content), content_type=content_type)


class _FakeObjectResponse:
    """模拟 S3 下载响应，支持流式读取与连接释放。"""

    def __init__(self, content: bytes):
        """保存待流式返回的字节内容。"""
        self.content = content

    def stream(self, chunk_size):
        """一次性产出全部内容模拟分块流。"""
        yield self.content

    def close(self):
        """关闭响应（替身无副作用）。"""
        pass

    def release_conn(self):
        """释放底层连接（替身无副作用）。"""
        pass


DEFAULT_QUOTA = StorageQuotaConfig(
    bucket_quota_bytes=10 * 1024 * 1024,
    max_object_bytes=1 * 1024 * 1024,
    allowed_content_types=("application/octet-stream", "application/gzip"),
    retention_days=30,
)


@pytest.mark.django_db
def test_namespace_usage_merges_pending_and_migrated_files(tmp_path, monkeypatch):
    from types import SimpleNamespace
    from src.apps.s3_storage import local_backend
    from src.apps.s3_storage.models import S3FallbackObject
    from src.util import s3Utils

    monkeypatch.setattr(local_backend, "local_root", lambda: tmp_path)
    monkeypatch.setattr(s3Utils, "get_s3_bucket", lambda: "bucket")
    mode = SimpleNamespace(configured=False)
    monkeypatch.setattr(s3Utils, "_s3_mode", lambda: mode)
    prefix = "plugin/my-plugin/"
    for key, size in (("pending", 11), ("migrated", 17), ("nested/new", 7)):
        local_backend.put_bytes("bucket", prefix + key, b"x" * size)
    local_backend.put_bytes("bucket", "plugin/my-plugin-two/private", b"secret")
    assert s3Utils.namespace_usage_bytes(prefix) == 35
    for key, status in (("pending", "pending"), ("migrated", "migrated")):
        S3FallbackObject.objects.create(bucket="bucket", object_key=prefix + key, status=status)
    mode.configured = True
    objects = [SimpleNamespace(object_name=prefix + key, size=size)
               for key, size in (("pending", 5), ("migrated", 19), ("remote", 23))]
    client = SimpleNamespace(list_objects=lambda *args, **kwargs: iter(objects))
    monkeypatch.setattr(s3Utils, "get_s3_client", lambda: client)
    assert s3Utils.namespace_usage_bytes(prefix) == 11 + 7 + 19 + 23
    objects[-1].size = None
    with pytest.raises(ValueError):
        s3Utils.namespace_usage_bytes(prefix)


def test_namespace_usage_does_not_stop_at_one_thousand(adapter, fake_client):
    fake_client.objects.update({f"plugin/my-plugin/{i}": _FakeStatObject(size=11) for i in range(12005)})
    fake_client.objects["plugin/another-plugin/private"] = _FakeStatObject(size=500)
    assert adapter.remaining_bucket_bytes("my-plugin") == DEFAULT_QUOTA.bucket_quota_bytes - 12005 * 11


def test_no_bucket_limit_skips_namespace_scan_and_reservation(adapter, fake_client, monkeypatch):
    from src.apps.s3_storage.models import StorageUploadReservation
    adapter._quota_config = StorageQuotaConfig(None, 4 * 1024**3, ("application/octet-stream",), 365)
    fake_client.objects["plugin/my-plugin/old.bin"] = _FakeStatObject(size=84 * 1024**3)

    def unexpected_scan(*args, **kwargs):
        pytest.fail("unlimited quota must not scan namespace")

    monkeypatch.setattr(adapter, "_namespace_usage_bytes", unexpected_scan)
    assert adapter.remaining_bucket_bytes("my-plugin") is None
    signed = adapter.presigned_put_url("my-plugin", "new.bin", expires_seconds=300,
                                      content_type="application/octet-stream", max_size_bytes=5)
    assert signed.object_key == "plugin/my-plugin/new.bin"
    batch = adapter.presigned_put_urls("my-plugin", (
        PresignedPutSpec("batch.bin", "application/octet-stream", 5),
    ), expires_seconds=300)
    assert batch[0].max_size_bytes == 5
    assert StorageUploadReservation.objects.count() == 0
    for key, mime, size in (
        ("plugin/other/private", "application/octet-stream", 5),
        ("new.bin", "text/html", 5),
        ("new.bin", "application/octet-stream", 4 * 1024**3 + 1),
    ):
        with pytest.raises(PermissionError):
            adapter.presigned_put_url("my-plugin", key, expires_seconds=300,
                                      content_type=mime, max_size_bytes=size)
    with pytest.raises(PermissionError):
        adapter.remaining_bucket_bytes("other")


def test_undeclared_storage_uses_host_default_bucket_limit(adapter, fake_client):
    adapter._quota_config = None
    fake_client.objects["plugin/my-plugin/old.bin"] = _FakeStatObject(size=10 * 1024**3)
    assert adapter.remaining_bucket_bytes("my-plugin") == 0
    with pytest.raises(PermissionError, match="配额"):
        adapter.presigned_put_url("my-plugin", "new.bin", expires_seconds=300,
                                  content_type="application/octet-stream", max_size_bytes=1)


def test_synchronous_write_checks_bucket_and_uses_overwrite_credit(adapter, fake_client):
    adapter._quota_config = StorageQuotaConfig(10, 10, ("application/octet-stream",), 30)
    mime = "application/octet-stream"
    adapter.write_object("my-plugin", "old", b"a" * 7, content_type=mime)
    with pytest.raises(PermissionError, match="配额"):
        adapter.write_object("my-plugin", "new", b"b" * 4, content_type=mime)
    assert "plugin/my-plugin/new" not in fake_client.objects
    adapter.write_object("my-plugin", "old", b"c" * 10, content_type=mime)
    assert adapter.remaining_bucket_bytes("my-plugin") == 0
    adapter.write_object("my-plugin", "old", b"d" * 3, content_type=mime)
    adapter.write_object("my-plugin", "new", b"e" * 7, content_type=mime)
    assert adapter.remaining_bucket_bytes("my-plugin") == 0


def test_compose_enforces_actual_final_size_and_bucket(adapter, fake_client):
    mime = "application/octet-stream"
    adapter._quota_config = StorageQuotaConfig(10, 6, (mime,), 30)
    adapter.write_object("my-plugin", "a", b"aaa", content_type=mime)
    adapter.write_object("my-plugin", "b", b"bbbb", content_type=mime)
    with pytest.raises(PermissionError, match="单对象"):
        adapter.compose_object("my-plugin", "whole", (ComposeSourceSpec("a", 3), ComposeSourceSpec("b", 4)), content_type=mime)
    assert "plugin/my-plugin/whole" not in fake_client.objects
    with pytest.raises(PermissionError, match="配额"):
        adapter.compose_object("my-plugin", "whole", (ComposeSourceSpec("b", 4),), content_type=mime)
    result = adapter.compose_object("my-plugin", "a", (ComposeSourceSpec("b", 4),), content_type=mime)
    assert result.size_bytes == 4
    assert adapter.remaining_bucket_bytes("my-plugin") == 2


def test_synchronous_write_honors_upload_grants_and_fences_stale_scan(adapter):
    from django.utils import timezone
    from src.apps.s3_storage.reservations import AdmissionDenied, reserve_uploads, scope_id

    mime = "application/octet-stream"
    adapter._quota_config = StorageQuotaConfig(10, 10, (mime,), 30)
    adapter.presigned_put_url("my-plugin", "reserved", expires_seconds=300, content_type=mime, max_size_bytes=7)
    with pytest.raises(PermissionError, match="配额"):
        adapter.write_object("my-plugin", "new", b"x" * 4, content_type=mime)
    stale = timezone.now()
    adapter.write_object("my-plugin", "new", b"x" * 3, content_type=mime)
    with pytest.raises(AdmissionDenied, match="过期"):
        reserve_uploads(scope=scope_id("b", "plugin/my-plugin/"), entries=(("late", 1),),
                        observed_at=stale, used=0, limit=10, lifetime=300)


def test_synchronous_write_does_not_add_duplicate_target_reservation(adapter):
    from src.apps.s3_storage.models import StorageUploadReservation

    mime = "application/octet-stream"
    adapter._quota_config = StorageQuotaConfig(10, 10, (mime,), 30)
    adapter.presigned_put_url("my-plugin", "same", expires_seconds=300, content_type=mime, max_size_bytes=7)
    # Same target: the already reserved possible write is not added again.
    result = adapter.write_object("my-plugin", "same", b"x" * 7, content_type=mime)
    assert result.size_bytes == 7
    assert StorageUploadReservation.objects.count() == 1
    assert StorageUploadReservation.objects.get().size == 7


def test_uncertain_write_preserves_reservation_and_stale_scan_fence(adapter, fake_client, monkeypatch):
    from django.utils import timezone
    from src.apps.s3_storage.models import StorageUploadReservation
    from src.apps.s3_storage.reservations import AdmissionDenied, reserve_uploads, scope_id

    mime = "application/octet-stream"
    adapter._quota_config = StorageQuotaConfig(10, 10, (mime,), 30)
    stale = timezone.now()
    def timeout(*args, **kwargs):
        raise TimeoutError("write uncertain")

    with monkeypatch.context() as patch:
        patch.setattr(fake_client, "put_object", timeout)
        with pytest.raises(TimeoutError):
            adapter.write_object("my-plugin", "unknown", b"x" * 7, content_type=mime)
    assert StorageUploadReservation.objects.get().size == 7
    assert adapter.remaining_bucket_bytes("my-plugin") == 3
    with pytest.raises(AdmissionDenied, match="过期"):
        reserve_uploads(scope=scope_id("b", "plugin/my-plugin/"), entries=(("late", 1),),
                        observed_at=stale, used=0, limit=10, lifetime=300)
    # After the conservative lease expires, the next admission uses real
    # storage usage again, and an upload that did not land no longer blocks.
    StorageUploadReservation.objects.update(expires_at=timezone.now() - datetime.timedelta(seconds=1))
    assert adapter.remaining_bucket_bytes("my-plugin") == 10
    adapter.write_object("my-plugin", "unknown", b"x" * 7, content_type=mime)
    assert adapter.remaining_bucket_bytes("my-plugin") == 3


def test_unlimited_quota_direct_write_and_compose_do_not_scan(adapter, monkeypatch):
    mime = "application/octet-stream"
    adapter._quota_config = StorageQuotaConfig(None, 4, (mime,), 30)
    def unexpected(*args, **kwargs):
        pytest.fail("unlimited quota must not scan namespace")
    monkeypatch.setattr(adapter, "_namespace_usage_bytes", unexpected)
    adapter.write_object("my-plugin", "a", b"abc", content_type=mime)
    adapter.write_object("my-plugin", "b", b"de", content_type=mime)
    with pytest.raises(PermissionError, match="单对象"):
        adapter.compose_object("my-plugin", "whole", (ComposeSourceSpec("a", 3), ComposeSourceSpec("b", 2)), content_type=mime)
    result = adapter.compose_object("my-plugin", "whole", (ComposeSourceSpec("a", 3),), content_type=mime)
    assert result.size_bytes == 3


def test_measurement_is_shared_only_while_running():
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event
    from unittest.mock import patch
    from src.apps.s3_storage import reservations

    started, joined = Event(), Event()
    def scan():
        started.set()
        assert joined.wait(4)
        return 50
    with ThreadPoolExecutor(2) as pool:
        first = pool.submit(reservations.measure_once, "one", scan)
        assert started.wait(4)
        pending = reservations._scans["one"]
        original = pending.result
        def wait_for_scan(timeout):
            joined.set()
            return original(timeout)
        with patch.object(pending, "result", wait_for_scan):
            assert reservations.measure_once("one", lambda: 0) == first.result()
    assert reservations.measure_once("one", lambda: 80)[1] == 80


def test_upload_reservation_replay_expiry_and_rollback(adapter):
    from django.utils import timezone
    from src.apps.s3_storage.models import StorageUploadReservation

    adapter._quota_config = StorageQuotaConfig(100, 100, ("application/octet-stream",), 30)
    def sign(key, size):
        return adapter.presigned_put_url("my-plugin", key, expires_seconds=300,
                                         content_type="application/octet-stream", max_size_bytes=size)
    sign("a", 70)
    sign("a", 40)
    assert adapter.remaining_bucket_bytes("my-plugin") == 30
    with pytest.raises(PermissionError):
        adapter.presigned_put_urls("my-plugin", tuple(
            PresignedPutSpec(key, "application/octet-stream", 20) for key in ("b", "c")
        ), expires_seconds=300)
    assert StorageUploadReservation.objects.count() == 1
    StorageUploadReservation.objects.update(expires_at=timezone.now())
    sign("b", 90)
    assert adapter.remaining_bucket_bytes("my-plugin") == 10
    assert StorageUploadReservation.objects.count() == 1


@pytest.mark.django_db(transaction=True)
def test_concurrent_upload_reservations_are_atomic():
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier
    from django.db import connections
    from django.utils import timezone
    from src.apps.s3_storage.reservations import AdmissionDenied, outstanding, reserve_uploads

    if connections["default"].vendor != "postgresql":
        pytest.skip("需要 PostgreSQL 行锁")
    barrier = Barrier(12)
    def attempt(i):
        observed = timezone.now()
        barrier.wait(timeout=10)
        try:
            reserve_uploads(scope="a" * 64, entries=((str(i), 20),), used=20, limit=100,
                            observed_at=observed, lifetime=100)
            return True
        except AdmissionDenied:
            return False
        finally:
            connections.close_all()
    with ThreadPoolExecutor(12) as pool:
        assert sum(pool.map(attempt, range(12))) == 4
    assert outstanding("a" * 64, timezone.now()) == 80


@pytest.mark.django_db(transaction=True)
def test_concurrent_sync_write_and_presign_share_quota_fence():
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier
    from django.db import connections
    from django.utils import timezone
    from src.apps.s3_storage.reservations import AdmissionDenied, admit_synchronous_write, reserve_uploads

    if connections["default"].vendor != "postgresql":
        pytest.skip("需要 PostgreSQL 行锁")
    barrier = Barrier(6)
    scope = "d" * 64
    def attempt(i):
        observed = timezone.now()
        barrier.wait(timeout=10)
        try:
            if i % 2:
                reserve_uploads(scope=scope, entries=((str(i), 6),), used=0, limit=10,
                                observed_at=observed, lifetime=300)
            else:
                with admit_synchronous_write(scope=scope, binding=str(i), observed_at=observed,
                                              used=0, previous_size=0, size=6, limit=10):
                    pass
            return True
        except AdmissionDenied:
            return False
        finally:
            connections.close_all()
    with ThreadPoolExecutor(6) as pool:
        assert sum(pool.map(attempt, range(6))) == 1


def test_batch_presign_scans_usage_once_and_preserves_owner(adapter, monkeypatch):
    """批量预签名只扫描一次命名空间用量，且保留属主与单对象上限。"""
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
    """批量上传在签名前校验合计配额，超限则不签发任何 URL。"""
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
    """非法批量请求（跨属主/跨命名空间/重复键/超量/空/MIME 不符）在触达存储前拒绝。"""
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
    """批量上传规格拒绝宽松类型与非法大小（True/0/-1/浮点/字符串）。"""
    with pytest.raises(ValueError):
        PresignedPutSpec('a', 'application/octet-stream', size)


@pytest.fixture
def fixed_clock():
    """提供固定时钟，保证过期时间断言可复现。"""
    return lambda: 1_750_000_000


@pytest.fixture
def fake_client():
    """提供内存版 S3 客户端替身。"""
    return _FakeS3Client()


@pytest.fixture
def adapter(tmp_path, fake_client, fixed_clock):
    """构造绑定默认配额与固定时钟的存储端口适配器。"""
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
    """插件不得跨命名空间访问他人前缀下的对象。"""

    def test_plugin_cannot_presign_other_plugin_prefix(self, adapter):
        """插件无法为他人前缀签发上传 URL。"""
        with pytest.raises(PermissionError, match="plugin/"):
            adapter.presigned_put_url(
                "my-plugin",
                "plugin/other-plugin/foo",
                expires_seconds=300,
                content_type="application/octet-stream",
                max_size_bytes=1024,
            )

    def test_plugin_cannot_get_other_plugin_prefix(self, adapter):
        """插件无法为他人前缀签发下载 URL。"""
        with pytest.raises(PermissionError, match="plugin/"):
            adapter.presigned_get_url(
                "my-plugin",
                "plugin/other-plugin/foo",
                expires_seconds=300,
            )

    def test_plugin_cannot_head_other_plugin_prefix(self, adapter):
        """插件无法 HEAD 他人前缀下的对象。"""
        with pytest.raises(PermissionError, match="plugin/"):
            adapter.head_object("my-plugin", "plugin/other-plugin/foo")

    def test_plugin_cannot_delete_other_plugin_prefix(self, adapter):
        """插件无法删除他人前缀下的对象。"""
        with pytest.raises(PermissionError, match="plugin/"):
            adapter.delete_object("my-plugin", "plugin/other-plugin/foo")

    def test_plugin_cannot_read_other_plugin_prefix(self, adapter):
        """插件无法读取他人前缀下的对象内容。"""
        with pytest.raises(PermissionError, match="plugin/"):
            adapter.read_object("my-plugin", "plugin/other-plugin/foo")

    def test_plugin_cannot_write_other_plugin_prefix(self, adapter):
        """插件无法写入他人前缀下的对象。"""
        with pytest.raises(PermissionError, match="plugin/"):
            adapter.write_object(
                "my-plugin",
                "plugin/other-plugin/foo",
                b"x",
                content_type="application/octet-stream",
            )

    def test_plugin_cannot_compose_to_other_plugin_prefix(self, adapter):
        """插件无法把对象合并写入他人前缀。"""
        with pytest.raises(PermissionError, match="plugin/"):
            adapter.compose_object(
                "my-plugin",
                "plugin/other-plugin/final.bin",
                (ComposeSourceSpec(key="chunks/a.part", size_bytes=1),),
                content_type="application/octet-stream",
            )

    def test_plugin_cannot_compose_from_other_plugin_prefix(self, adapter):
        """插件无法以他人前缀对象作为合并源。"""
        with pytest.raises(PermissionError, match="plugin/"):
            adapter.compose_object(
                "my-plugin",
                "final.bin",
                (ComposeSourceSpec(key="plugin/other-plugin/chunks/a.part", size_bytes=1),),
                content_type="application/octet-stream",
            )

    def test_plugin_cannot_list_other_plugin_prefix(self, adapter):
        """插件无法列举他人前缀下的对象。"""
        with pytest.raises(PermissionError, match="plugin/"):
            adapter.list_objects("my-plugin", prefix="plugin/other-plugin/")

    def test_adapter_rejects_caller_with_different_plugin_id(self, adapter):
        """调用方携带不同插件 id 时适配器直接拒绝。"""
        with pytest.raises(PermissionError, match="other-plugin"):
            adapter.presigned_put_url(
                "other-plugin",
                "foo",
                expires_seconds=300,
                content_type="application/octet-stream",
                max_size_bytes=1024,
            )


class TestPathTraversalRejected:
    """对象键中的路径回溯必须被拒绝。"""

    def test_path_traversal_rejected(self, adapter):
        """以 ../ 开头的上传键被拒绝。"""
        with pytest.raises(PermissionError, match="路径回溯"):
            adapter.presigned_put_url(
                "my-plugin",
                "../escape",
                expires_seconds=300,
                content_type="application/octet-stream",
                max_size_bytes=1024,
            )

    def test_path_traversal_in_middle_rejected(self, adapter):
        """键中段的回溯被拒绝。"""
        with pytest.raises(PermissionError, match="路径回溯"):
            adapter.presigned_get_url(
                "my-plugin",
                "foo/../../other-plugin/bar",
                expires_seconds=300,
            )

    def test_path_traversal_in_head_rejected(self, adapter):
        """HEAD 操作的回溯键被拒绝。"""
        with pytest.raises(PermissionError, match="路径回溯"):
            adapter.head_object("my-plugin", "../etc/passwd")

    def test_path_traversal_via_list_prefix_rejected(self, adapter):
        """列举前缀中的回溯被拒绝。"""
        with pytest.raises(PermissionError, match="路径回溯"):
            adapter.list_objects("my-plugin", prefix="../other")

    def test_path_traversal_via_compose_destination_rejected(self, adapter):
        """合并目标键的回溯被拒绝。"""
        with pytest.raises(PermissionError, match="路径回溯"):
            adapter.compose_object(
                "my-plugin",
                "../final.bin",
                (ComposeSourceSpec(key="chunks/a.part", size_bytes=1),),
                content_type="application/octet-stream",
            )

    def test_path_traversal_via_compose_source_rejected(self, adapter):
        """合并源键的回溯被拒绝。"""
        with pytest.raises(PermissionError, match="路径回溯"):
            adapter.compose_object(
                "my-plugin",
                "final.bin",
                (ComposeSourceSpec(key="../chunks/a.part", size_bytes=1),),
                content_type="application/octet-stream",
            )

    def test_filename_starting_with_dotdot_text_allowed(self, adapter):
        """以 .. 开头的普通文件名（非回溯段）允许使用。"""
        result = adapter.presigned_put_url(
            "my-plugin",
            "..foo/bar",
            expires_seconds=300,
            content_type="application/octet-stream",
            max_size_bytes=1024,
        )
        assert result.object_key == "plugin/my-plugin/..foo/bar"


class TestAbsoluteKeyRejected:
    """绝对路径对象键必须被拒绝。"""

    def test_absolute_key_rejected(self, adapter):
        """上传 URL 拒绝绝对路径键。"""
        with pytest.raises(PermissionError, match="绝对路径"):
            adapter.presigned_put_url(
                "my-plugin",
                "/etc/passwd",
                expires_seconds=300,
                content_type="application/octet-stream",
                max_size_bytes=1024,
            )

    def test_absolute_key_rejected_on_get(self, adapter):
        """下载 URL 拒绝绝对路径键。"""
        with pytest.raises(PermissionError, match="绝对路径"):
            adapter.presigned_get_url("my-plugin", "/etc/passwd", expires_seconds=300)


class TestQuotaEnforcement:
    """命名空间配额约束预签名签发。"""

    def test_quota_exceeded_rejects_presigned_url_minting(self, tmp_path, fixed_clock):
        """已有用量加新对象超配额时拒绝签发。"""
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
        """用量在预算内时正常签发上传 URL。"""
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
    """content_type 白名单与大小写归一约束。"""

    def test_disallowed_content_type_rejected(self, adapter):
        """未允许的 content_type 被拒绝。"""
        with pytest.raises(PermissionError, match="content_type"):
            adapter.presigned_put_url(
                "my-plugin",
                "script.sh",
                expires_seconds=300,
                content_type="application/x-sh",
                max_size_bytes=1024,
            )

    def test_content_type_match_is_case_insensitive(self, adapter):
        """content_type 匹配不区分大小写并归一为小写。"""
        result = adapter.presigned_put_url(
            "my-plugin",
            "blob.bin",
            expires_seconds=300,
            content_type="Application/Octet-Stream",
            max_size_bytes=1024,
        )
        assert result.content_type == "application/octet-stream"

    def test_empty_content_type_rejected(self, adapter):
        """空 content_type 被拒绝。"""
        with pytest.raises(ValueError, match="content_type"):
            adapter.presigned_put_url(
                "my-plugin",
                "blob.bin",
                expires_seconds=300,
                content_type="",
                max_size_bytes=1024,
            )


class TestMaxObjectSizeEnforcement:
    """单对象大小上限约束。"""

    def test_max_object_size_enforced_in_url_conditions(self, adapter):
        """超出单对象上限时拒绝签发。"""
        with pytest.raises(PermissionError, match="单对象大小"):
            adapter.presigned_put_url(
                "my-plugin",
                "huge.bin",
                expires_seconds=300,
                content_type="application/octet-stream",
                max_size_bytes=2 * 1024 * 1024,
            )

    def test_max_object_size_returned_in_upload_result(self, adapter):
        """上传结果回传单对象大小上限。"""
        result = adapter.presigned_put_url(
            "my-plugin",
            "file.bin",
            expires_seconds=300,
            content_type="application/octet-stream",
            max_size_bytes=512 * 1024,
        )
        assert result.max_size_bytes == 512 * 1024

    def test_zero_or_negative_max_size_rejected(self, adapter):
        """零或负的单对象上限被拒绝。"""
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
    """预签名 URL 有效期校验。"""

    def test_url_expiry_enforced(self, adapter):
        """过期时间与 URL 中的过期参数一致，并回传请求头。"""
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
        """有效期必须为正数。"""
        with pytest.raises(ValueError):
            adapter.presigned_put_url(
                "my-plugin",
                "file.bin",
                expires_seconds=0,
                content_type="application/octet-stream",
                max_size_bytes=1024,
            )

    def test_expires_seconds_capped_at_seven_days(self, adapter):
        """有效期超过七天的请求被拒绝。"""
        with pytest.raises(ValueError):
            adapter.presigned_put_url(
                "my-plugin",
                "file.bin",
                expires_seconds=8 * 24 * 3600,
                content_type="application/octet-stream",
                max_size_bytes=1024,
            )

    def test_get_url_expiry_validation(self, adapter):
        """下载 URL 的负有效期被拒绝。"""
        with pytest.raises(ValueError):
            adapter.presigned_get_url("my-plugin", "file.bin", expires_seconds=-1)


class TestPresignedPutWithoutPermissionDenied:
    """验证 BasePlugin.host_storage_presigned_put 在缺少权限时拒绝。"""

    def _make_plugin(self, permissions):
        """构造仅授予指定存储权限的桩插件实例。"""
        from src.plugin_sdk import PluginService
        from src.plugin_sdk.testing import FakeHost

        class _StubPlugin(PluginService):
            """最小插件桩，仅用于权限校验路径。"""

            plugin_id = 'stub-plugin'
            plugin_name = 'Stub'

            def on_load(self):
                """加载钩子占位：桩插件无加载逻辑。"""

                pass

        plugin = _StubPlugin()
        ctx = FakeHost(plugin_id='stub-plugin').grant(*permissions).context()
        plugin.set_context(ctx)
        return plugin

    def test_presigned_put_without_permission_denied(self):
        """缺少 plugin.storage.write 权限时预签名上传被拒绝。"""
        plugin = self._make_plugin(permissions=['plugin.storage.read'])
        with pytest.raises(PermissionError, match="plugin.storage.write"):
            plugin.host_storage_presigned_put(
                "file.bin",
                expires_seconds=300,
                content_type="application/octet-stream",
                max_size_bytes=1024,
            )

    def test_presigned_get_without_permission_denied(self):
        """缺少 plugin.storage.read 权限时预签名下载被拒绝。"""
        plugin = self._make_plugin(permissions=['plugin.storage.write'])
        with pytest.raises(PermissionError, match="plugin.storage.read"):
            plugin.host_storage_presigned_get("file.bin", expires_seconds=300)

    def test_delete_without_permission_denied(self):
        """缺少 plugin.storage.delete 权限时删除被拒绝。"""
        plugin = self._make_plugin(permissions=['plugin.storage.read', 'plugin.storage.write'])
        with pytest.raises(PermissionError, match="plugin.storage.delete"):
            plugin.host_storage_delete("file.bin")

    def test_list_without_permission_denied(self):
        """缺少 plugin.storage.read 权限时列举被拒绝。"""
        plugin = self._make_plugin(permissions=['plugin.storage.write'])
        with pytest.raises(PermissionError, match="plugin.storage.read"):
            plugin.host_storage_list()

    def test_head_without_permission_denied(self):
        """缺少 plugin.storage.read 权限时 HEAD 被拒绝。"""
        plugin = self._make_plugin(permissions=['plugin.storage.write'])
        with pytest.raises(PermissionError, match="plugin.storage.read"):
            plugin.host_storage_head("file.bin")

    def test_read_without_permission_denied(self):
        """缺少 plugin.storage.read 权限时读取被拒绝。"""
        plugin = self._make_plugin(permissions=['plugin.storage.write'])
        with pytest.raises(PermissionError, match="plugin.storage.read"):
            plugin.host_storage_read("file.bin")

    def test_write_without_permission_denied(self):
        """缺少 plugin.storage.write 权限时写入被拒绝。"""
        plugin = self._make_plugin(permissions=['plugin.storage.read'])
        with pytest.raises(PermissionError, match="plugin.storage.write"):
            plugin.host_storage_write("file.bin", b"x", content_type="application/octet-stream")


def test_default_storage_clients_reuse_connections_until_config_or_process_changes(monkeypatch):
    """默认存储客户端复用连接，直到配置变更或进程号变化才重建。"""
    from django.test import override_settings
    from src.util import s3Utils
    instances = []
    def create():
        """记录每次客户端创建并返回替身对象。"""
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
    """对象哈希走流式读取，不整体缓冲对象内容。"""
    import hashlib
    key = 'plugin/my-plugin/images/example.png'
    fake_client.objects[key] = _FakeStatObject(size=6)
    fake_client.data[key] = b'abcdef'
    monkeypatch.setattr(adapter, 'read_object', lambda *_args, **_kwargs: pytest.fail('hash must stream'))
    assert adapter.sha256_object('my-plugin', 'images/example.png') == hashlib.sha256(b'abcdef').hexdigest()


@pytest.mark.parametrize('failure', ['overflow', 'read_error'])
def test_storage_hash_limits_streamed_bytes_and_releases_failed_responses(adapter, fake_client, monkeypatch, failure):
    """哈希流式读取限制字节上限，失败时仍释放响应连接。"""
    key = 'plugin/my-plugin/images/example.png'
    fake_client.objects[key] = _FakeStatObject(size=1)
    closed = []
    class Response:
        """测试用响应替身，按失败模式制造溢出或读取异常。"""

        def stream(self, _chunk_size):
            """产出超限字节或抛出读取异常。"""
            if failure == 'read_error':
                raise RuntimeError('read failed')
            yield b'x' * (DEFAULT_QUOTA.max_object_bytes + 1)

        def close(self):
            """记录关闭调用。"""
            closed.append('close')

        def release_conn(self):
            """记录连接释放调用。"""
            closed.append('release')
    monkeypatch.setattr(fake_client, 'get_object', lambda *_: Response())
    with pytest.raises(PermissionError if failure == 'overflow' else RuntimeError):
        adapter.sha256_object('my-plugin', 'images/example.png')
    assert closed == ['close', 'release']
