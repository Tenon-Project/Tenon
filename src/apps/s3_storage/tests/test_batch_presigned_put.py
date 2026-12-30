"""批内签发复用：远端实际签名、本地票据、降级及错误的独立回归。"""
from collections import Counter
from datetime import timedelta
import os
from pathlib import Path
import time
from urllib.parse import parse_qs, urlsplit, unquote
from uuid import uuid4

import pytest
import requests

from src.apps.plugin.core.port_adapters import StoragePortAdapter
from src.apps.plugin.ports.storage import PresignedPutSpec, StorageQuotaConfig
from src.apps.s3_storage import local_backend, state
from src.apps.s3_storage.tickets import MAX_TICKET_TTL, verify_ticket
from src.util import s3Utils

pytestmark = pytest.mark.django_db(transaction=True)


@pytest.fixture
def isolated(settings, tmp_path):
    root = str(tmp_path / "objects")
    endpoint = os.environ.get("TENON_TEST_RUSTFS_ENDPOINT")
    if not endpoint:
        endpoint = ""
    settings.S3 = {
        **settings.S3, "ENDPOINT": endpoint, "PUBLIC_ENDPOINT": endpoint.replace("127.0.0.1", "localhost"),
        "SECURE": False, "PUBLIC_SECURE": False, "BUCKET": f"quota-batch-{uuid4().hex[:12]}",
        "ACCESS_KEY": os.environ.get("TENON_TEST_RUSTFS_ACCESS", ""),
        "SECRET_KEY": os.environ.get("TENON_TEST_RUSTFS_SECRET", ""), "LOCAL_ROOT": root,
    }
    state._cache_clear_degraded()
    yield settings.S3
    state._cache_clear_degraded()


def adapter(tmp_path):
    return StoragePortAdapter("batch-owner", str(tmp_path), quota_config=StorageQuotaConfig(
        bucket_quota_bytes=1024**3, max_object_bytes=1024**2,
        allowed_content_types=("application/octet-stream",), retention_days=1,
    ))


def test_real_rustfs_batch_presign_reuses_signer_bucket_and_cors(isolated, tmp_path, monkeypatch):
    if not isolated["ENDPOINT"]:
        pytest.skip("explicit isolated RustFS required")
    s3Utils.ensure_bucket_exists()
    s3Utils.ensure_bucket_cors()
    port = adapter(tmp_path)
    specs = tuple(PresignedPutSpec(f"files/{i:03d} 空格%+.bin", "application/octet-stream", i + 1) for i in range(128))
    calls = Counter()
    for name in ("get_s3_presign_client", "ensure_bucket_exists", "ensure_bucket_cors"):
        original = getattr(s3Utils, name)
        def wrap(*args, _name=name, _original=original, **kwargs):
            calls[_name] += 1
            return _original(*args, **kwargs)
        monkeypatch.setattr(s3Utils, name, wrap)

    start = time.perf_counter()
    assert port._namespace_usage_bytes("batch-owner") == 0
    for spec in specs:
        url = s3Utils.get_presigned_put_url("plugin/batch-owner/" + spec.key, expires=600, max_size=spec.max_size_bytes)
        assert url
    old_ms = (time.perf_counter() - start) * 1000
    old = dict(calls)
    calls.clear()
    start = time.perf_counter()
    batch = port.presigned_put_urls("batch-owner", specs, expires_seconds=600)
    new_ms = (time.perf_counter() - start) * 1000
    print(f"actual RustFS signed 128 keys: old calls={old} {old_ms:.2f}ms; new calls={dict(calls)} {new_ms:.2f}ms")
    assert old == {"get_s3_presign_client": 128, "ensure_bucket_exists": 128, "ensure_bucket_cors": 128}
    assert calls == {"get_s3_presign_client": 1, "ensure_bucket_exists": 1, "ensure_bucket_cors": 1}
    assert len(batch) == 128
    assert len({result.url for result in batch}) == 128
    # Actual valid remote PUT for all 128 signed URLs, then verify isolated S3 content/size.
    for spec, result in zip(specs, batch):
        parsed = urlsplit(result.url)
        assert parsed.hostname == "localhost"
        assert unquote(parsed.path).endswith("/plugin/batch-owner/" + spec.key)
        assert parse_qs(parsed.query)["X-Amz-Expires"] == ["600"]
        assert result.max_size_bytes == spec.max_size_bytes
        data = b"x" * spec.max_size_bytes
        response = requests.put(result.url, data=data, headers=dict(result.headers), timeout=10)
        assert response.status_code == 200
    assert port._namespace_usage_bytes("batch-owner") == sum(spec.max_size_bytes for spec in specs)
    with pytest.raises(PermissionError):
        port.presigned_put_urls("another-owner", specs, expires_seconds=600)
    with pytest.raises(PermissionError):
        port.presigned_put_urls("batch-owner", (PresignedPutSpec("plugin/another-owner/x", "application/octet-stream", 1),), expires_seconds=600)


def test_individual_local_route_and_size_limits(isolated, tmp_path, settings):
    settings.S3 = {**isolated, "ENDPOINT": "", "PUBLIC_ENDPOINT": ""}
    port = adapter(tmp_path)
    batch = port.presigned_put_urls("batch-owner", tuple(
        PresignedPutSpec(f"files/{i}", "application/octet-stream", i + 1) for i in range(5)
    ), expires_seconds=604800)
    from django.test import Client
    client = Client()
    for i, result in enumerate(batch):
        assert result.url.startswith("/api/s3/storage/object/")
        ticket = verify_ticket(result.url.rsplit("/", 1)[-1])
        assert ticket.op == "put" and ticket.key == result.object_key
        assert ticket.max_size == i + 1
        assert result.expires_at <= int(time.time()) + MAX_TICKET_TTL
        assert client.put(result.url, data=b"x" * (i+1), content_type="application/octet-stream").status_code == 200
        assert client.put(result.url, data=b"x" * (i+2), content_type="application/octet-stream").status_code >= 400


def test_mixed_remote_and_local_keeps_object_route(isolated, tmp_path):
    if not isolated["ENDPOINT"]:
        pytest.skip("explicit isolated RustFS required")
    s3Utils.ensure_bucket_exists()
    local_backend.put_bytes(isolated["BUCKET"], "plugin/batch-owner/pending", b"local-before")
    port=adapter(tmp_path)
    batch=port.presigned_put_urls("batch-owner", (
        PresignedPutSpec("remote", "application/octet-stream", 4),
        PresignedPutSpec("pending", "application/octet-stream", 6),
        PresignedPutSpec("remote2", "application/octet-stream", 5),
    ), expires_seconds=600)
    assert batch[0].url.startswith("http://localhost:")
    assert batch[1].url.startswith("/api/s3/storage/object/")
    assert batch[2].url.startswith("http://localhost:")
    assert verify_ticket(batch[1].url.rsplit("/",1)[-1]).max_size == 6


def test_batch_bad_response_or_configuration_change_fails_closed(isolated, tmp_path, settings, monkeypatch):
    if not isolated["ENDPOINT"]:
        pytest.skip("explicit isolated RustFS required")
    s3Utils.ensure_bucket_exists()
    port = adapter(tmp_path)
    specs=(PresignedPutSpec("a", "application/octet-stream", 1), PresignedPutSpec("b", "application/octet-stream", 1))
    original = s3Utils.get_presigned_put_urls
    with monkeypatch.context() as scoped:
        scoped.setattr(s3Utils, "get_presigned_put_urls", lambda *args, **kwargs: ("bad",))
        with pytest.raises(RuntimeError, match="批量上传凭证"):
            port.presigned_put_urls("batch-owner", specs, expires_seconds=600)
    real_client = s3Utils.get_s3_presign_client()
    class ConfigChange:
        def presigned_put_object(self, *args, **kwargs):
            result = real_client.presigned_put_object(*args, **kwargs)
            settings.S3 = {**settings.S3, "BUCKET": "other-bucket"}
            return result
    with monkeypatch.context() as scoped:
        scoped.setattr(s3Utils, "get_s3_presign_client", lambda: ConfigChange())
        with pytest.raises(s3Utils.S3StorageUnavailable, match="configuration changed"):
            port.presigned_put_urls("batch-owner", specs, expires_seconds=600)
    settings.S3 = isolated
    class InvalidSigner:
        def presigned_put_object(self, *args, **kwargs):
            return None
    with monkeypatch.context() as scoped:
        scoped.setattr(s3Utils, "get_s3_presign_client", lambda: InvalidSigner())
        with pytest.raises(s3Utils.S3StorageUnavailable, match="no URL"):
            port.presigned_put_urls("batch-owner", specs, expires_seconds=600)


def test_connection_failure_keeps_degradation_and_local_ticket_size(isolated, tmp_path, monkeypatch):
    if not isolated["ENDPOINT"]:
        pytest.skip("explicit isolated RustFS required")
    s3Utils.ensure_bucket_exists()
    port=adapter(tmp_path)
    def failure():
        raise ConnectionError("isolated signing transport failure")
    monkeypatch.setattr(s3Utils, "get_s3_presign_client", failure)
    batch=port.presigned_put_urls("batch-owner", (
        PresignedPutSpec("a", "application/octet-stream", 3),
        PresignedPutSpec("b", "application/octet-stream", 4),
    ), expires_seconds=600)
    assert state.current_mode().degraded
    assert [verify_ticket(row.url.rsplit("/",1)[-1]).max_size for row in batch] == [3,4]
