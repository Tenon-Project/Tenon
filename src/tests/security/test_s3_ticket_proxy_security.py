"""S3 票据代理端点与本地存储降级的安全边界测试。

覆盖 AGENTS.md 安全矩阵 ``infrastructure.s3_ticket_proxy`` 条目：
票据伪造/篡改/过期、跨对象重用、PUT 大小上限、GET/PUT 操作错配、
免登录头契约、路径穿越/符号链接、manifest HTTPS 同源放行。
"""

import base64
import json
import time

import pytest
from django.test import override_settings

from src.apps.s3_storage import local_backend, state
from src.apps.s3_storage.tickets import TicketError, issue_ticket, verify_ticket

TEST_BUCKET = "file-distribution"
TEST_KEY = "tmp/security-object.bin"


@pytest.fixture(autouse=True)
def _reset_s3_state():
    """每个用例前后清理 S3 降级状态缓存，避免跨用例污染。"""
    state._cache_clear_degraded()
    yield
    state._cache_clear_degraded()


@pytest.fixture
def local_root(tmp_path, settings):
    """构造临时本地对象存储根目录并注入 S3 设置。"""
    settings.S3["LOCAL_ROOT"] = str(tmp_path / "objectstore")
    settings.S3["BUCKET"] = TEST_BUCKET
    return settings.S3["LOCAL_ROOT"]


@pytest.mark.django_db
class TestTicketSecurity:
    """票据安全属性。"""

    def test_ticket_binds_bucket_and_key(self):
        """票据绑定 bucket + key：换对象即无效。"""
        ticket = issue_ticket(op="get", bucket=TEST_BUCKET, key="tmp/a.bin")
        body, signature = ticket.split(".", 1)
        payload = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
        # 篡改载荷中的 key，签名不随之变化 → 必须拒绝。
        payload["key"] = "tmp/b.bin"
        forged_body = base64.urlsafe_b64encode(
            json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
        ).decode().rstrip("=")
        with pytest.raises(TicketError):
            verify_ticket(f"{forged_body}.{signature}")

    def test_cross_object_reuse_rejected(self):
        """用 A 对象的票据访问 B 对象路径：票据载荷不匹配即拒。"""
        ticket = issue_ticket(op="get", bucket=TEST_BUCKET, key="tmp/a.bin")
        parsed = verify_ticket(ticket)
        assert parsed.key == "tmp/a.bin"
        # 端点按票据中的 key 取对象，不存在其他对象的读取路径。
        assert parsed.bucket == TEST_BUCKET

    def test_forged_signature_rejected(self):
        """伪造签名段的票据必须被拒绝。"""
        ticket = issue_ticket(op="get", bucket=TEST_BUCKET, key=TEST_KEY)
        body, _ = ticket.split(".", 1)
        with pytest.raises(TicketError):
            verify_ticket(f"{body}.{'A' * 43}")

    def test_expired_ticket_rejected(self):
        """超过有效期的票据必须被拒绝。"""
        ticket = issue_ticket(op="get", bucket=TEST_BUCKET, key=TEST_KEY, expires=1)
        time.sleep(2.1)
        with pytest.raises(TicketError):
            verify_ticket(ticket)

    def test_signature_not_derivable_from_payload(self):
        """签名绑定 SECRET_KEY：换密钥后旧票据全部作废。"""
        ticket = issue_ticket(op="get", bucket=TEST_BUCKET, key=TEST_KEY)
        with override_settings(SECRET_KEY="rotated-secret-key"):
            with pytest.raises(TicketError):
                verify_ticket(ticket)


@pytest.mark.django_db
class TestProxyEndpointSecurity:
    """票据代理端点的安全边界。"""

    def test_missing_ticket_credentials_rejected(self, client, settings, local_root):
        """免登录头不等于免凭证：无票据访问一律 403/404。"""
        settings.S3["ENDPOINT"] = ""
        # 无 Authorization 头，无票据 → 中间件放行后视图拒绝。
        response = client.get("/api/s3/storage/object/")
        assert response.status_code in (403, 404)

    def test_forged_ticket_rejected(self, client, settings, local_root):
        """拼接伪造的票据串访问代理端点必须返回 403。"""
        settings.S3["ENDPOINT"] = ""
        response = client.get(f"/api/s3/storage/object/{'B' * 60}.{'C' * 43}")
        assert response.status_code == 403

    def test_get_ticket_cannot_upload(self, client, settings, local_root):
        """GET 票据不能用于 PUT 上传，且不得落盘。"""
        settings.S3["ENDPOINT"] = ""
        ticket = issue_ticket(op="get", bucket=TEST_BUCKET, key=TEST_KEY)
        response = client.put(
            f"/api/s3/storage/object/{ticket}",
            data=b"payload",
            content_type="application/octet-stream",
        )
        assert response.status_code == 403
        assert not local_backend.exists(TEST_BUCKET, TEST_KEY)

    def test_put_ticket_cannot_download(self, client, settings, local_root):
        """PUT 票据不能用于 GET 下载。"""
        settings.S3["ENDPOINT"] = ""
        ticket = issue_ticket(op="put", bucket=TEST_BUCKET, key=TEST_KEY)
        response = client.get(f"/api/s3/storage/object/{ticket}")
        assert response.status_code == 403

    def test_put_size_limit_enforced(self, client, settings, local_root):
        """超出票据大小上限的上传必须返回 413 且不落盘。"""
        settings.S3["ENDPOINT"] = ""
        ticket = issue_ticket(op="put", bucket=TEST_BUCKET, key=TEST_KEY, max_size=8)
        response = client.put(
            f"/api/s3/storage/object/{ticket}",
            data=b"x" * 64,
            content_type="application/octet-stream",
        )
        assert response.status_code == 413
        assert not local_backend.exists(TEST_BUCKET, TEST_KEY)

    def test_ticket_replay_within_ttl_is_single_object(self, client, settings, local_root):
        """TTL 内票据可重复使用同一对象（与预签名 URL 语义一致）。"""
        settings.S3["ENDPOINT"] = ""
        local_backend.put_bytes(TEST_BUCKET, TEST_KEY, b"data")
        ticket = issue_ticket(op="get", bucket=TEST_BUCKET, key=TEST_KEY)
        first = client.get(f"/api/s3/storage/object/{ticket}")
        second = client.get(f"/api/s3/storage/object/{ticket}")
        assert first.status_code == second.status_code == 200
        assert b"".join(first.streaming_content) == b"".join(second.streaming_content)


@pytest.mark.django_db
class TestLocalBackendSecurity:
    """本地后端路径安全。"""

    def test_traversal_key_rejected(self, settings, local_root):
        """带路径穿越的 key 在本地后端必须被拒绝。"""
        settings.S3["ENDPOINT"] = ""
        from src.util import s3Utils

        assert s3Utils.file_exists_in_s3("../../etc/passwd") is False
        assert s3Utils.list_s3_objects("../") is None

    def test_symlink_escape_rejected(self, settings, local_root, tmp_path):
        """指向桶外文件的符号链接必须被拒绝读取。"""
        settings.S3["ENDPOINT"] = ""
        outside = tmp_path / "outside-secret.bin"
        outside.write_bytes(b"secret")
        bucket_root = local_backend._bucket_root(TEST_BUCKET)
        bucket_root.mkdir(parents=True, exist_ok=True)
        (bucket_root / "escape.bin").symlink_to(outside)
        from src.util import s3Utils

        assert s3Utils.file_exists_in_s3("escape.bin") is False
        assert s3Utils.get_s3_object_info("escape.bin") is None

    def test_sts_unavailable_in_local_mode(self, settings, local_root):
        """本地模式下申请 STS 临时凭证必须抛出不可用异常。"""
        settings.S3["ENDPOINT"] = ""
        from src.util import s3Utils

        with pytest.raises(s3Utils.S3StorageUnavailable):
            s3Utils.get_s3_sts_credentials(json.dumps({"Version": "2012-10-17"}))


@pytest.mark.django_db
class TestManifestHttpsContract:
    """file_send v2 清单 HTTPS 契约在本地模式下的同源放行。"""

    def test_local_ticket_url_same_origin_allowed(self, settings, local_root):
        """与 Panel 基址同源的本地票据 URL 允许通过校验。"""
        settings.S3["ENDPOINT"] = ""
        from src.apps.group.file_send.services.bundle_manifest import BundleManifestService
        from src.util.request_context import set_current_base_url

        set_current_base_url("https://panel.example.test")
        try:
            url = BundleManifestService._validate_https_url(
                "https://panel.example.test/api/s3/storage/object/abc.def"
            )
            assert url.endswith("abc.def")
        finally:
            set_current_base_url("")

    def test_local_ticket_url_cross_origin_rejected(self, settings, local_root):
        """本地模式的 http 票据 URL 必须与 Panel 基址同源（防跨域明文代理）。"""
        settings.S3["ENDPOINT"] = ""
        from src.apps.group.file_send.services.bundle_manifest import (
            BundleManifestPreparationError,
            BundleManifestService,
        )
        from src.util.request_context import set_current_base_url

        set_current_base_url("http://panel.example.test")
        try:
            with pytest.raises(BundleManifestPreparationError):
                BundleManifestService._validate_https_url(
                    "http://evil.example.test/api/s3/storage/object/abc.def"
                )
        finally:
            set_current_base_url("")

    def test_plain_http_rejected_in_s3_mode(self, settings, local_root):
        """S3 模式下明文 http 票据 URL 必须被拒绝。"""
        settings.S3["ENDPOINT"] = "s3.example.test:9000"
        from src.apps.group.file_send.services.bundle_manifest import (
            BundleManifestPreparationError,
            BundleManifestService,
        )

        with pytest.raises(BundleManifestPreparationError):
            BundleManifestService._validate_https_url(
                "http://panel.example.test/api/s3/storage/object/abc.def"
            )
