"""PluginStoragePort 功能测试。

覆盖通用对象存储端口的核心契约：

- 预签名 PUT URL 在返回结果中绑定 ``Content-Type`` 与 ``max_size_bytes`` 约束；
- 预签名 GET URL 只能签发本插件命名空间下的对象；
- 任意用户传入的相对 key 自动归一化为 ``plugin/<plugin_id>/<key>``；
- 列举对象只返回本插件命名空间下的对象；
- 缺失对象的 head 返回 ``None``；
- 删除对象后再 list 不可见。

测试通过注入 fake S3存储客户端工厂，避免真实 S3存储依赖。
"""
from __future__ import annotations

import datetime
import hashlib
import json

import pytest

from src.apps.plugin.core.port_adapters import StoragePortAdapter
from src.apps.plugin.core.capabilities import build_runtime_capability_set
from src.apps.plugin.ports.storage import (
    PLUGIN_NAMESPACE_PREFIX,
    ComposeSourceSpec,
    ObjectMetadata,
    PresignedPutResult,
    StorageQuotaConfig,
    build_plugin_namespace,
)


class _FakeStatObject:
    def __init__(self, *, size: int, content_type: str, etag: str, last_modified: datetime.datetime):
        self.size = size
        self.content_type = content_type
        self.etag = etag
        self.last_modified = last_modified


class _FakeListObject:
    def __init__(self, *, object_name: str, size: int, etag: str = "", last_modified: datetime.datetime | None = None):
        self.object_name = object_name
        self.size = size
        self.etag = etag
        self.last_modified = last_modified or datetime.datetime(2026, 6, 1)
        self.content_type = ""


class _FakeS3Client:
    def __init__(self, *, objects: dict[str, _FakeStatObject] | None = None, data: dict[str, bytes] | None = None):
        self.objects: dict[str, _FakeStatObject] = dict(objects or {})
        self.data: dict[str, bytes] = dict(data or {})
        self.put_calls: list[tuple[str, str, dict]] = []
        self.get_calls: list[tuple[str, str, int]] = []
        self.compose_calls: list[tuple[str, str, list[str], dict]] = []
        self.removed: list[str] = []

    def get_presigned_url(self, method, bucket, object_name, *, expires):
        seconds = int(expires.total_seconds())
        self.put_calls.append((method, object_name, {"expires": seconds}))
        return (
            f"https://s3.example/{bucket}/{object_name}"
            f"?X-Amz-Expires={seconds}&X-Amz-Signature=fake-{method}"
        )

    def presigned_get_object(self, bucket, object_name, *, expires):
        seconds = int(expires.total_seconds())
        self.get_calls.append((bucket, object_name, seconds))
        return (
            f"https://s3.example/{bucket}/{object_name}"
            f"?X-Amz-Expires={seconds}&X-Amz-Signature=fake-GET"
        )

    def stat_object(self, bucket, object_name):
        if object_name in self.objects:
            return self.objects[object_name]
        from minio.error import S3Error
        raise S3Error(
            code="NoSuchKey", message="Object missing", resource=object_name,
            request_id="", host_id="", response=None,
        )

    def list_objects(self, bucket, *, prefix: str, recursive: bool):
        for name, meta in self.objects.items():
            if name.startswith(prefix):
                yield _FakeListObject(
                    object_name=name,
                    size=meta.size,
                    etag=meta.etag,
                    last_modified=meta.last_modified,
                )

    def remove_object(self, bucket, object_name):
        self.removed.append(object_name)
        self.objects.pop(object_name, None)
        self.data.pop(object_name, None)

    def get_object(self, bucket, object_name):
        if object_name not in self.objects and object_name not in self.data:
            raise KeyError(object_name)
        return _FakeObjectResponse(self.data.get(object_name, object_name.encode("utf-8")))

    def put_object(self, bucket, object_name, data, *, length, content_type):
        content = data.read(length)
        self.data[object_name] = content
        self.objects[object_name] = _FakeStatObject(
            size=len(content),
            content_type=content_type,
            etag="written",
            last_modified=datetime.datetime(2026, 6, 2),
        )

    def compose_object(self, bucket, object_name, sources, metadata=None):
        # 同时支持裸对象名与 ComposeSource 兼容对象（object_name 属性）。
        source_names = [getattr(source, "object_name", source) for source in sources]
        content = b"".join(self.data.get(name, b"x" * self.objects[name].size) for name in source_names)
        meta = dict(metadata or {})
        self.compose_calls.append((bucket, object_name, source_names, meta))
        self.data[object_name] = content
        self.objects[object_name] = _FakeStatObject(
            size=len(content),
            content_type=meta.get("Content-Type", "application/octet-stream"),
            etag="composed",
            last_modified=datetime.datetime(2026, 6, 3),
        )


class _FakeObjectResponse:
    def __init__(self, content: bytes):
        self.content = content
        self.closed = False
        self.released = False

    def stream(self, chunk_size):
        yield self.content

    def close(self):
        self.closed = True

    def release_conn(self):
        self.released = True


DEFAULT_QUOTA = StorageQuotaConfig(
    bucket_quota_bytes=10 * 1024 * 1024 * 1024,
    max_object_bytes=1 * 1024 * 1024 * 1024,
    allowed_content_types=("application/octet-stream", "application/gzip", "application/json"),
    retention_days=365,
)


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
        bucket="plugins-bucket",
        clock=fixed_clock,
    )


class TestPresignedPutUrl:
    def test_presigned_put_url_sets_content_type_and_does_not_enforce_size(self, adapter, fake_client):
        result = adapter.presigned_put_url(
            "my-plugin",
            "datasets/v1/manifest.json",
            expires_seconds=900,
            content_type="application/json",
            max_size_bytes=1024,
        )

        assert isinstance(result, PresignedPutResult)
        assert result.url.startswith("https://s3.example/plugins-bucket/plugin/my-plugin/datasets/v1/manifest.json?")
        assert result.object_key == "plugin/my-plugin/datasets/v1/manifest.json"
        assert result.content_type == "application/json"
        assert result.max_size_bytes == 1024
        header_dict = dict(result.headers)
        assert header_dict == {"Content-Type": "application/json"}
        # S3 预签名 PUT 不附带 content-length 条件，服务端不会校验这个上限：
        # max_size_bytes 只用于插件侧配额计算，不构成传输期强制。显式断言该
        # 头不存在，避免读者误以为上限已由对象存储强制。
        assert "x-amz-meta-max-size" not in header_dict
        assert result.fields == ()
        assert result.expires_at == 1_750_000_000 + 900
        assert fake_client.put_calls[0][1] == "plugin/my-plugin/datasets/v1/manifest.json"


class TestTemporaryCredentials:
    def test_temporary_credentials_are_scoped_to_plugin_prefix(self, adapter, monkeypatch):
        captured = {}

        def fake_get_sts(policy, *, expires):
            captured["policy"] = json.loads(policy)
            captured["expires"] = expires
            return {
                "access_key": "tmp-ak",
                "secret_key": "tmp-sk",
                "session_token": "tmp-token",
                "expiration": "2030-01-01T00:00:00+00:00",
            }

        monkeypatch.setattr("src.util.s3Utils.get_s3_sts_credentials", fake_get_sts)
        monkeypatch.setattr("src.util.s3Utils.get_s3_public_base_url", lambda: "https://s3.example")

        result = adapter.temporary_credentials(
            "my-plugin",
            "datasets/project-a/dataset-a/v1/",
            expires_seconds=3600,
            content_type="application/octet-stream",
            max_size_bytes=1024,
        )

        assert result.endpoint == "https://s3.example"
        assert result.bucket == "plugins-bucket"
        assert result.prefix == "plugin/my-plugin/datasets/project-a/dataset-a/v1/"
        assert result.access_key == "tmp-ak"
        assert result.secret_key == "tmp-sk"
        assert result.session_token == "tmp-token"
        assert result.expires_at == 1_750_000_000 + 3600
        assert captured["expires"] == 3600
        statements = captured["policy"]["Statement"]
        assert statements[0]["Resource"] == [
            "arn:aws:s3:::plugins-bucket/plugin/my-plugin/datasets/project-a/dataset-a/v1/*"
        ]
        assert statements[1]["Condition"] == {
            "StringLike": {
                "s3:prefix": ["plugin/my-plugin/datasets/project-a/dataset-a/v1/*"],
            }
        }
        assert statements[1]["Action"] == ["s3:ListBucket"]
        assert statements[2] == {
            "Effect": "Allow",
            "Action": ["s3:GetBucketLocation"],
            "Resource": ["arn:aws:s3:::plugins-bucket"],
        }

    def test_temporary_credentials_reject_cross_plugin_prefix(self, adapter, monkeypatch):
        monkeypatch.setattr("src.util.s3Utils.get_s3_sts_credentials", lambda *args, **kwargs: {})
        with pytest.raises(PermissionError):
            adapter.temporary_credentials(
                "my-plugin",
                "plugin/other-plugin/datasets/v1/",
                expires_seconds=3600,
                content_type="application/octet-stream",
                max_size_bytes=1024,
            )


class TestPresignedGetUrl:
    def test_presigned_get_only_for_namespace_keys(self, adapter, fake_client):
        url = adapter.presigned_get_url("my-plugin", "datasets/v1/manifest.json", expires_seconds=600)
        assert url.startswith(
            "https://s3.example/plugins-bucket/plugin/my-plugin/datasets/v1/manifest.json?"
        )
        assert fake_client.get_calls == [
            ("plugins-bucket", "plugin/my-plugin/datasets/v1/manifest.json", 600)
        ]


class TestObjectSha256:
    def test_sha256_streams_namespaced_object(self, adapter, fake_client):
        key = "plugin/my-plugin/datasets/v1/manifest.json"
        fake_client.objects[key] = _FakeStatObject(
            size=10,
            content_type="application/json",
            etag="etag",
            last_modified=datetime.datetime(2026, 6, 1),
        )

        digest = adapter.sha256_object("my-plugin", "datasets/v1/manifest.json")

        assert digest == hashlib.sha256(key.encode("utf-8")).hexdigest()

    def test_sha256_rejects_cross_namespace_key(self, adapter):
        with pytest.raises(PermissionError):
            adapter.sha256_object("my-plugin", "plugin/other/file.bin")


class TestReadWriteObject:
    def test_read_object_streams_namespaced_bytes(self, adapter, fake_client):
        key = "plugin/my-plugin/images/a.png"
        fake_client.objects[key] = _FakeStatObject(
            size=4,
            content_type="image/png",
            etag="etag",
            last_modified=datetime.datetime(2026, 6, 1),
        )
        fake_client.data[key] = b"data"

        assert adapter.read_object("my-plugin", "images/a.png") == b"data"

    def test_read_object_enforces_requested_max_bytes_before_download(self, adapter, fake_client):
        key = "plugin/my-plugin/images/large.png"
        fake_client.objects[key] = _FakeStatObject(
            size=5,
            content_type="image/png",
            etag="etag",
            last_modified=datetime.datetime(2026, 6, 1),
        )
        fake_client.data[key] = b"large"

        with pytest.raises(PermissionError, match="读取限制"):
            adapter.read_object("my-plugin", "images/large.png", max_bytes=4)

    @pytest.mark.parametrize("max_bytes", [0, -1, True, "invalid"])
    def test_read_object_rejects_invalid_max_bytes(self, adapter, max_bytes):
        with pytest.raises(ValueError, match="max_bytes"):
            adapter.read_object("my-plugin", "images/a.png", max_bytes=max_bytes)

    def test_write_object_puts_bytes_under_namespace(self, adapter, fake_client):
        meta = adapter.write_object(
            "my-plugin",
            "datasets/out.json",
            b"{}",
            content_type="application/json",
        )

        assert fake_client.data["plugin/my-plugin/datasets/out.json"] == b"{}"
        assert meta.key == "plugin/my-plugin/datasets/out.json"
        assert meta.size_bytes == 2

    def test_read_write_rejects_cross_namespace_key(self, adapter):
        with pytest.raises(PermissionError):
            adapter.read_object("my-plugin", "plugin/other/file.bin")
        with pytest.raises(PermissionError):
            adapter.write_object(
                "my-plugin",
                "plugin/other/file.bin",
                b"x",
                content_type="application/octet-stream",
            )


class TestKeyNormalization:
    def test_key_normalized_to_plugin_namespace(self, adapter, fake_client):
        result = adapter.presigned_put_url(
            "my-plugin",
            "foo/bar",
            expires_seconds=300,
            content_type="application/octet-stream",
            max_size_bytes=2048,
        )
        assert result.object_key == "plugin/my-plugin/foo/bar"

    def test_namespace_helper_builds_expected_prefix(self):
        assert build_plugin_namespace("sample-plugin") == "plugin/sample-plugin/"
        assert PLUGIN_NAMESPACE_PREFIX == "plugin/"


class TestStorageRuntimeCapability:
    def test_manifest_storage_quota_is_frozen_into_runtime_context(self):
        capability_set = build_runtime_capability_set(
            "agent-core",
            {
                "id": "agent-core",
                "storage": {
                    "bucket_quota_bytes": 20 * 1024 * 1024 * 1024,
                    "max_object_bytes": 512 * 1024 * 1024,
                    "allowed_content_types": ["application/octet-stream", "text/plain"],
                    "retention_days": 1,
                },
            },
            ["plugin.storage.read", "plugin.storage.write"],
        )

        assert capability_set.storage_quota is not None
        assert capability_set.storage_quota.max_object_bytes == 512 * 1024 * 1024
        assert capability_set.storage_quota.allowed_content_types == (
            "application/octet-stream",
            "text/plain",
        )

    def test_object_storage_adapter_does_not_create_local_data_directory(self, tmp_path, settings):
        settings.DATA_DIR = tmp_path / "runtime"
        plugin_dir = tmp_path / "plugin"
        plugin_dir.mkdir()

        StoragePortAdapter(
            "object-only",
            str(plugin_dir),
            quota_config=StorageQuotaConfig(
                bucket_quota_bytes=2048,
                max_object_bytes=1024,
                allowed_content_types=("text/plain",),
                retention_days=1,
            ),
            s3_client_factory=lambda: object(),
            presign_client_factory=lambda: object(),
            bucket="test",
        )

        assert not (plugin_dir / "data").exists()
        assert not (settings.DATA_DIR / "plugin-data" / "object-only").exists()


class TestListObjects:
    def test_list_returns_only_own_namespace(self, tmp_path, fixed_clock):
        objects = {
            "plugin/my-plugin/dataset/a.json": _FakeStatObject(
                size=100, content_type="application/json", etag="e1",
                last_modified=datetime.datetime(2026, 1, 1),
            ),
            "plugin/my-plugin/dataset/b.json": _FakeStatObject(
                size=200, content_type="application/json", etag="e2",
                last_modified=datetime.datetime(2026, 2, 2),
            ),
            "plugin/other-plugin/dataset/x.json": _FakeStatObject(
                size=300, content_type="application/json", etag="e3",
                last_modified=datetime.datetime(2026, 3, 3),
            ),
            "system/orphan.bin": _FakeStatObject(
                size=400, content_type="application/octet-stream", etag="e4",
                last_modified=datetime.datetime(2026, 4, 4),
            ),
        }
        client = _FakeS3Client(objects=objects)
        adapter = StoragePortAdapter(
            "my-plugin",
            str(tmp_path),
            quota_config=DEFAULT_QUOTA,
            s3_client_factory=lambda: client,
            presign_client_factory=lambda: client,
            bucket="b",
            clock=fixed_clock,
        )

        listed = adapter.list_objects("my-plugin")
        listed_keys = {item.key for item in listed}
        assert listed_keys == {
            "plugin/my-plugin/dataset/a.json",
            "plugin/my-plugin/dataset/b.json",
        }
        for meta in listed:
            assert isinstance(meta, ObjectMetadata)
            assert meta.key.startswith("plugin/my-plugin/")
            assert meta.size_bytes > 0

    def test_list_with_prefix_scopes_to_subpath(self, tmp_path, fixed_clock):
        objects = {
            "plugin/my-plugin/dataset/a.json": _FakeStatObject(
                size=100, content_type="application/json", etag="e1",
                last_modified=datetime.datetime(2026, 1, 1),
            ),
            "plugin/my-plugin/logs/run1.log": _FakeStatObject(
                size=200, content_type="text/plain", etag="e2",
                last_modified=datetime.datetime(2026, 2, 2),
            ),
        }
        client = _FakeS3Client(objects=objects)
        adapter = StoragePortAdapter(
            "my-plugin",
            str(tmp_path),
            quota_config=DEFAULT_QUOTA,
            s3_client_factory=lambda: client,
            presign_client_factory=lambda: client,
            bucket="b",
            clock=fixed_clock,
        )
        listed = adapter.list_objects("my-plugin", prefix="dataset/")
        keys = {item.key for item in listed}
        assert keys == {"plugin/my-plugin/dataset/a.json"}


class TestHeadObject:
    def test_head_returns_none_for_missing(self, adapter):
        assert adapter.head_object("my-plugin", "missing/file.bin") is None

    def test_head_returns_metadata_for_existing(self, tmp_path, fixed_clock):
        ts = datetime.datetime(2026, 6, 1, 0, 0, 0)
        client = _FakeS3Client(objects={
            "plugin/my-plugin/file.bin": _FakeStatObject(
                size=4096, content_type="application/octet-stream", etag="abc", last_modified=ts,
            ),
        })
        adapter = StoragePortAdapter(
            "my-plugin",
            str(tmp_path),
            quota_config=DEFAULT_QUOTA,
            s3_client_factory=lambda: client,
            presign_client_factory=lambda: client,
            bucket="b",
            clock=fixed_clock,
        )
        meta = adapter.head_object("my-plugin", "file.bin")
        assert isinstance(meta, ObjectMetadata)
        assert meta.key == "plugin/my-plugin/file.bin"
        assert meta.size_bytes == 4096
        assert meta.content_type == "application/octet-stream"
        assert meta.etag == "abc"
        assert meta.last_modified == int(ts.timestamp())


class TestComposeObject:
    def test_compose_object_joins_namespaced_sources(self, adapter, fake_client):
        fake_client.objects["plugin/my-plugin/chunks/a.part"] = _FakeStatObject(
            size=3,
            content_type="application/octet-stream",
            etag="a",
            last_modified=datetime.datetime(2026, 6, 1),
        )
        fake_client.objects["plugin/my-plugin/chunks/b.part"] = _FakeStatObject(
            size=4,
            content_type="application/octet-stream",
            etag="b",
            last_modified=datetime.datetime(2026, 6, 1),
        )
        fake_client.data["plugin/my-plugin/chunks/a.part"] = b"abc"
        fake_client.data["plugin/my-plugin/chunks/b.part"] = b"defg"

        meta = adapter.compose_object(
            "my-plugin",
            "datasets/v1/file.bin",
            (
                ComposeSourceSpec(key="chunks/a.part", size_bytes=3),
                ComposeSourceSpec(key="chunks/b.part", size_bytes=4),
            ),
            content_type="application/octet-stream",
        )

        assert meta.key == "plugin/my-plugin/datasets/v1/file.bin"
        assert meta.size_bytes == 7
        assert fake_client.data["plugin/my-plugin/datasets/v1/file.bin"] == b"abcdefg"
        assert fake_client.compose_calls[0][2] == [
            "plugin/my-plugin/chunks/a.part",
            "plugin/my-plugin/chunks/b.part",
        ]

    def test_compose_rejects_size_mismatch(self, adapter, fake_client):
        fake_client.objects["plugin/my-plugin/chunks/a.part"] = _FakeStatObject(
            size=3,
            content_type="application/octet-stream",
            etag="a",
            last_modified=datetime.datetime(2026, 6, 1),
        )

        with pytest.raises(ValueError, match="大小不匹配"):
            adapter.compose_object(
                "my-plugin",
                "datasets/v1/file.bin",
                (ComposeSourceSpec(key="chunks/a.part", size_bytes=4),),
                content_type="application/octet-stream",
            )


class TestDeleteObject:
    def test_delete_removes_object(self, tmp_path, fixed_clock):
        client = _FakeS3Client(objects={
            "plugin/my-plugin/temp.bin": _FakeStatObject(
                size=1024, content_type="application/octet-stream", etag="e",
                last_modified=datetime.datetime(2026, 1, 1),
            ),
        })
        adapter = StoragePortAdapter(
            "my-plugin",
            str(tmp_path),
            quota_config=DEFAULT_QUOTA,
            s3_client_factory=lambda: client,
            presign_client_factory=lambda: client,
            bucket="b",
            clock=fixed_clock,
        )
        adapter.delete_object("my-plugin", "temp.bin")
        assert "plugin/my-plugin/temp.bin" in client.removed
        assert adapter.head_object("my-plugin", "temp.bin") is None


class TestStorageQuotaConfigDataclass:
    def test_frozen(self):
        q = StorageQuotaConfig(
            bucket_quota_bytes=100, max_object_bytes=10,
            allowed_content_types=("application/json",), retention_days=30,
        )
        with pytest.raises(Exception):
            q.bucket_quota_bytes = 200  # type: ignore[misc]

    def test_max_object_must_not_exceed_quota(self):
        with pytest.raises(ValueError):
            StorageQuotaConfig(
                bucket_quota_bytes=10, max_object_bytes=100,
                allowed_content_types=("application/json",), retention_days=30,
            )

    def test_positive_required(self):
        with pytest.raises(ValueError):
            StorageQuotaConfig(
                bucket_quota_bytes=0, max_object_bytes=1,
                allowed_content_types=("application/json",), retention_days=30,
            )
        with pytest.raises(ValueError):
            StorageQuotaConfig(
                bucket_quota_bytes=10, max_object_bytes=0,
                allowed_content_types=("application/json",), retention_days=30,
            )
        with pytest.raises(ValueError):
            StorageQuotaConfig(
                bucket_quota_bytes=10, max_object_bytes=5,
                allowed_content_types=("application/json",), retention_days=0,
            )


class TestPresignedPutResultDataclass:
    def test_object_key_must_be_namespaced(self):
        with pytest.raises(ValueError, match="plugin/"):
            PresignedPutResult(
                url="https://x/y",
                headers=(("Content-Type", "application/json"),),
                fields=(),
                expires_at=1,
                object_key="raw/key",
                max_size_bytes=10,
                content_type="application/json",
            )


class TestManifestStorageConfig:
    def _base(self, *, storage, permissions=None):
        from src.apps.plugin.tests import perm_decl
        perms = permissions or [
            perm_decl("plugin.storage.read"),
            perm_decl("plugin.storage.write"),
            perm_decl("plugin.storage.delete"),
        ]
        return {
            "api_version": 2,
            "sdk_version": "^3.0",
            "id": "stor-plugin",
            "name": "Storage Plugin",
            "version": "1.0.0",
            "permissions": perms,
            "storage": storage,
        }

    def test_manifest_rejects_unknown_storage_field(self):
        from src.apps.plugin.core.loader import PluginLoader
        loader = PluginLoader()
        manifest = self._base(storage={
            "bucket_quota_bytes": 10 * 1024 * 1024,
            "max_object_bytes": 1 * 1024 * 1024,
            "allowed_content_types": ["application/json"],
            "retention_days": 30,
            "rogue_field": True,
        })
        with pytest.raises(ValueError, match="未知字段"):
            loader._validate_manifest(manifest)

    def test_manifest_requires_storage_permission(self):
        from src.apps.plugin.core.loader import PluginLoader
        from src.apps.plugin.tests import perm_decl
        loader = PluginLoader()
        manifest = self._base(
            storage={
                "bucket_quota_bytes": 10 * 1024 * 1024,
                "max_object_bytes": 1 * 1024 * 1024,
                "allowed_content_types": ["application/json"],
                "retention_days": 30,
            },
            permissions=[perm_decl("event.subscribe")],
        )
        with pytest.raises(ValueError, match="plugin.storage"):
            loader._validate_manifest(manifest)

    def test_manifest_accepts_valid_storage(self):
        from src.apps.plugin.core.loader import PluginLoader
        loader = PluginLoader()
        manifest = self._base(storage={
            "bucket_quota_bytes": 10 * 1024 * 1024 * 1024,
            "max_object_bytes": 1 * 1024 * 1024 * 1024,
            "allowed_content_types": [
                "application/octet-stream",
                "application/gzip",
                "application/json",
            ],
            "retention_days": 365,
        })
        loader._validate_manifest(manifest)
        normalized = manifest["storage"]
        assert normalized["bucket_quota_bytes"] == 10 * 1024 * 1024 * 1024
        assert normalized["max_object_bytes"] == 1 * 1024 * 1024 * 1024
        assert normalized["allowed_content_types"] == [
            "application/octet-stream",
            "application/gzip",
            "application/json",
        ]
        assert normalized["retention_days"] == 365

    def test_manifest_rejects_max_object_larger_than_quota(self):
        from src.apps.plugin.core.loader import PluginLoader
        loader = PluginLoader()
        manifest = self._base(storage={
            "bucket_quota_bytes": 1024,
            "max_object_bytes": 2048,
            "allowed_content_types": ["application/json"],
            "retention_days": 30,
        })
        with pytest.raises(ValueError, match="max_object_bytes"):
            loader._validate_manifest(manifest)

    def test_manifest_rejects_empty_content_types(self):
        from src.apps.plugin.core.loader import PluginLoader
        loader = PluginLoader()
        manifest = self._base(storage={
            "bucket_quota_bytes": 1024,
            "max_object_bytes": 512,
            "allowed_content_types": [],
            "retention_days": 30,
        })
        with pytest.raises(ValueError, match="allowed_content_types"):
            loader._validate_manifest(manifest)


@pytest.mark.django_db
class TestStoragePortLocalDegradation:
    """StoragePort 在本地/降级模式下必须走票据代理 URL（用户截图回归）。"""

    @pytest.fixture
    def local_adapter(self, tmp_path, fixed_clock, settings):
        settings.S3["ENDPOINT"] = ""
        return StoragePortAdapter(
            "demo-plugin",
            str(tmp_path),
            quota_config=DEFAULT_QUOTA,
            bucket="file-distribution",
            clock=fixed_clock,
        )

    def test_presigned_put_url_returns_panel_ticket_in_local_mode(self, local_adapter):
        result = local_adapter.presigned_put_url(
            "demo-plugin", "datasets/a.part",
            expires_seconds=3600, content_type="application/octet-stream", max_size_bytes=1024,
        )
        assert result.url.startswith("/api/s3/storage/object/")
        from src.apps.s3_storage.tickets import verify_ticket

        parsed = verify_ticket(result.url.rsplit("/", 1)[-1])
        assert parsed.op == "put"
        assert parsed.key == "plugin/demo-plugin/datasets/a.part"
        assert result.object_key == "plugin/demo-plugin/datasets/a.part"

    def test_presigned_put_urls_batch_returns_tickets_in_local_mode(self, local_adapter):
        from src.apps.plugin.ports.storage import PresignedPutSpec

        batch = local_adapter.presigned_put_urls(
            "demo-plugin",
            (PresignedPutSpec(key="datasets/a.part", content_type="application/octet-stream", max_size_bytes=512),),
            expires_seconds=3600,
        )
        assert len(batch) == 1
        assert batch[0].url.startswith("/api/s3/storage/object/")

    def test_presigned_get_url_returns_panel_ticket_in_local_mode(self, local_adapter):
        url = local_adapter.presigned_get_url("demo-plugin", "datasets/a.part", expires_seconds=600)
        assert url.startswith("/api/s3/storage/object/")
        from src.apps.s3_storage.tickets import verify_ticket

        assert verify_ticket(url.rsplit("/", 1)[-1]).op == "get"

    def test_write_read_sha_roundtrip_in_local_mode(self, local_adapter):
        payload = b"dataset-chunk"
        local_adapter.write_object("demo-plugin", "datasets/a.part", payload, content_type="application/octet-stream")
        assert local_adapter.read_object("demo-plugin", "datasets/a.part") == payload
        import hashlib

        assert local_adapter.sha256_object("demo-plugin", "datasets/a.part") == hashlib.sha256(payload).hexdigest()

    def test_ticket_put_then_head_in_local_mode(self, local_adapter):
        """票据 PUT 落盘后 head/read 应能取到（complete 链路依赖）。"""
        result = local_adapter.presigned_put_url(
            "demo-plugin", "datasets/a.part",
            expires_seconds=3600, content_type="application/octet-stream", max_size_bytes=1024,
        )
        # 经票据代理端点 PUT（真实浏览器动作）
        from django.test import Client

        client = Client()
        resp = client.put(result.url, data=b"ticketed", content_type="application/octet-stream")
        assert resp.status_code == 200
        meta = local_adapter.head_object("demo-plugin", "datasets/a.part")
        assert meta is not None
        assert meta.size_bytes == len(b"ticketed")

    def test_degraded_mode_presign_failure_falls_back_to_ticket(self, tmp_path, fixed_clock, settings):
        """已配置但 S3 不可达：预签名签发连带失败 → 降级票据（用户截图场景）。"""
        settings.S3["ENDPOINT"] = "127.0.0.1:9999"
        settings.S3["ACCESS_KEY"] = "x"
        settings.S3["SECRET_KEY"] = "y"
        adapter = StoragePortAdapter(
            "demo-plugin", str(tmp_path), quota_config=DEFAULT_QUOTA, bucket="file-distribution", clock=fixed_clock,
        )
        result = adapter.presigned_put_url(
            "demo-plugin", "datasets/a.part",
            expires_seconds=3600, content_type="application/octet-stream", max_size_bytes=1024,
        )
        assert result.url.startswith("/api/s3/storage/object/")
