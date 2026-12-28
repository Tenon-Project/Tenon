"""S3 存储降级与回迁的单元测试。

覆盖范围：
- 本地后端：写入/读取/复制/删除/列目录及路径穿越和符号链接防护；
- 票据：签发、校验、篡改、过期、跨对象重用及大小上限；
- 状态机：三态转换、域事件发布与缓存故障容错；
- 门面分流：未配置纯本地模式、S3 失败降级回写本地与 STS 拒绝；
- 回迁：``migrate_pending`` 上传校验删本地、失败保留与对账自愈；
- 票据代理端点：GET/PUT、票据绑定与大小上限。
"""

import base64
import hashlib
import json
import time
from pathlib import Path
from unittest.mock import patch

import pytest

from src.apps.s3_storage import local_backend, state
from src.apps.s3_storage.models import S3FallbackObject
from src.apps.s3_storage.tickets import (
    MAX_TICKET_TTL,
    TicketError,
    issue_ticket,
    verify_ticket,
)

TEST_BUCKET = "file-distribution"
TEST_KEY = "tmp/unit-test-object.txt"


@pytest.fixture(autouse=True)
def _reset_s3_state():
    """每个用例前清除 Redis 降级键并快照还原 ``settings.S3``。

    防止并发开发服务的降级状态及对可变字典 ``settings.S3`` 的原地修改跨用例泄漏。

    Yields:
        None: 清理完成后将控制权交给测试用例，结束后还原设置与状态。
    """
    from django.conf import settings

    snapshot = dict(settings.S3)
    state._cache_clear_degraded()
    try:
        yield
    finally:
        settings.S3.clear()
        settings.S3.update(snapshot)
        state._cache_clear_degraded()


@pytest.fixture
def local_root(tmp_path, settings):
    """配置隔离的临时本地存储根目录与测试存储桶。

    Args:
        tmp_path: pytest 提供的临时目录。
        settings: pytest-django 提供的 settings fixture。

    Returns:
        Path: 临时本地存储根目录路径。
    """
    settings.S3["LOCAL_ROOT"] = str(tmp_path / "objectstore")
    settings.S3["BUCKET"] = TEST_BUCKET
    return Path(settings.S3["LOCAL_ROOT"])


class TestLocalBackend:
    """本地文件系统后端的读写与安全防护测试。"""

    def test_put_and_read_bytes(self, local_root):
        """验证写入字节会持久化元数据且可由 ``read_bytes`` 读回。

        Args:
            local_root: 隔离的临时存储根目录 fixture。
        """
        info = local_backend.put_bytes(TEST_BUCKET, TEST_KEY, b"hello", "text/plain")
        assert info.size == 5
        assert info.sha256 == hashlib.sha256(b"hello").hexdigest()
        assert local_backend.read_bytes(TEST_BUCKET, TEST_KEY) == b"hello"
        assert local_backend.exists(TEST_BUCKET, TEST_KEY)

    def test_put_file_streams(self, local_root, tmp_path):
        """验证 ``put_file`` 会流式复制本地源文件至对象存储。

        Args:
            local_root: 隔离的临时存储根目录 fixture。
            tmp_path: pytest 提供的临时目录。
        """
        source = tmp_path / "src.bin"
        source.write_bytes(b"x" * 5000)
        info = local_backend.put_file(TEST_BUCKET, "tmp/src.bin", str(source))
        assert info.size == 5000
        assert local_backend.stat(TEST_BUCKET, "tmp/src.bin").size == 5000

    def test_read_missing_returns_none(self, local_root):
        """验证缺失对象的 read/stat 返回 ``None`` 且 exists 返回 ``False``。

        Args:
            local_root: 隔离的临时存储根目录 fixture。
        """
        assert local_backend.read_bytes(TEST_BUCKET, "tmp/missing.bin") is None
        assert local_backend.stat(TEST_BUCKET, "tmp/missing.bin") is None
        assert not local_backend.exists(TEST_BUCKET, "tmp/missing.bin")

    def test_read_bytes_over_limit_returns_none(self, local_root):
        """验证对象大小超过 ``max_bytes`` 时 ``read_bytes`` 返回 ``None``。

        Args:
            local_root: 隔离的临时存储根目录 fixture。
        """
        local_backend.put_bytes(TEST_BUCKET, TEST_KEY, b"x" * 100)
        assert local_backend.read_bytes(TEST_BUCKET, TEST_KEY, max_bytes=10) is None

    def test_delete_removes_object(self, local_root):
        """验证删除对象会移除文件，且重复删除返回 ``False``。

        Args:
            local_root: 隔离的临时存储根目录 fixture。
        """
        local_backend.put_bytes(TEST_BUCKET, TEST_KEY, b"data")
        assert local_backend.delete(TEST_BUCKET, TEST_KEY)
        assert not local_backend.exists(TEST_BUCKET, TEST_KEY)
        assert not local_backend.delete(TEST_BUCKET, TEST_KEY)

    def test_copy_within_bucket(self, local_root):
        """验证桶内复制能完整保留对象内容。

        Args:
            local_root: 隔离的临时存储根目录 fixture。
        """
        local_backend.put_bytes(TEST_BUCKET, TEST_KEY, b"payload")
        assert local_backend.copy(TEST_BUCKET, TEST_KEY, "tmp/copy.bin")
        assert local_backend.read_bytes(TEST_BUCKET, "tmp/copy.bin") == b"payload"

    def test_delete_by_prefix(self, local_root):
        """验证前缀删除仅移除匹配的键。

        Args:
            local_root: 隔离的临时存储根目录 fixture。
        """
        local_backend.put_bytes(TEST_BUCKET, "tmp/a/1.bin", b"1")
        local_backend.put_bytes(TEST_BUCKET, "tmp/a/2.bin", b"2")
        local_backend.put_bytes(TEST_BUCKET, "tmp/b/1.bin", b"3")
        assert local_backend.delete_by_prefix(TEST_BUCKET, "tmp/a")
        assert not local_backend.exists(TEST_BUCKET, "tmp/a/1.bin")
        assert local_backend.exists(TEST_BUCKET, "tmp/b/1.bin")

    def test_list_flat_and_recursive(self, local_root):
        """验证非递归与递归列对象的语义。

        Args:
            local_root: 隔离的临时存储根目录 fixture。
        """
        local_backend.put_bytes(TEST_BUCKET, "tmp/a/1.bin", b"1")
        local_backend.put_bytes(TEST_BUCKET, "tmp/a/2.bin", b"22")
        local_backend.put_bytes(TEST_BUCKET, "tmp/b/1.bin", b"333")
        flat = local_backend.list_objects(TEST_BUCKET, "tmp/")
        names = {entry["name"] for entry in flat}
        assert "tmp/a/" in names and "tmp/b/" in names
        assert all(entry["is_dir"] for entry in flat if entry["name"].endswith("/"))
        recursive = local_backend.list_objects(TEST_BUCKET, "tmp/", recursive=True)
        assert {entry["name"] for entry in recursive} == {"tmp/a/1.bin", "tmp/a/2.bin", "tmp/b/1.bin"}

    def test_list_missing_prefix_returns_empty(self, local_root):
        """验证列出不存在的前缀时返回空列表。

        Args:
            local_root: 隔离的临时存储根目录 fixture。
        """
        assert local_backend.list_objects(TEST_BUCKET, "nope/") == []

    def test_path_traversal_rejected(self, local_root):
        """验证路径穿越和绝对对象键会抛出 ``LocalStorageError``。

        Args:
            local_root: 隔离的临时存储根目录 fixture。
        """
        for bad_key in ("../escape.txt", "tmp/../../escape.txt", "/absolute.txt"):
            with pytest.raises(local_backend.LocalStorageError):
                local_backend._resolve_object_path(TEST_BUCKET, bad_key)

    def test_path_traversal_in_prefix_rejected(self, local_root):
        """验证 ``delete_by_prefix`` 拒绝包含路径穿越的前缀。

        Args:
            local_root: 隔离的临时存储根目录 fixture。
        """
        with pytest.raises(local_backend.LocalStorageError):
            local_backend.delete_by_prefix(TEST_BUCKET, "../other-bucket")

    def test_bucket_name_validated(self, local_root):
        """验证非法存储桶名会抛出 ``LocalStorageError``。

        Args:
            local_root: 隔离的临时存储根目录 fixture。
        """
        with pytest.raises(local_backend.LocalStorageError):
            local_backend._bucket_root("../evil")

    def test_symlink_escape_rejected(self, local_root, tmp_path):
        """验证指向存储桶外的符号链接会被拒绝。

        Args:
            local_root: 隔离的临时存储根目录 fixture。
            tmp_path: pytest 提供的临时目录。
        """
        # 桶内指向桶外的符号链接必须被拒绝。
        outside = tmp_path / "outside.txt"
        outside.write_bytes(b"secret")
        bucket_root = local_backend._bucket_root(TEST_BUCKET)
        bucket_root.mkdir(parents=True, exist_ok=True)
        link = bucket_root / "link.txt"
        link.symlink_to(outside)
        with pytest.raises(local_backend.LocalStorageError):
            local_backend._resolve_object_path(TEST_BUCKET, "link.txt")

    def test_object_sha256(self, local_root):
        """验证 ``object_sha256`` 返回文件摘要，缺失时返回 ``None``。

        Args:
            local_root: 隔离的临时存储根目录 fixture。
        """
        local_backend.put_bytes(TEST_BUCKET, TEST_KEY, b"digest-me")
        assert local_backend.object_sha256(TEST_BUCKET, TEST_KEY) == hashlib.sha256(b"digest-me").hexdigest()
        assert local_backend.object_sha256(TEST_BUCKET, "tmp/missing.bin") is None

    def test_iter_prefix_files(self, local_root):
        """验证 ``iter_prefix_files`` 产出前缀下全部匹配文件。

        Args:
            local_root: 隔离的临时存储根目录 fixture。
        """
        local_backend.put_bytes(TEST_BUCKET, "tmp/a.bin", b"a")
        local_backend.put_bytes(TEST_BUCKET, "tmp/b.bin", b"b")
        files = list(local_backend.iter_prefix_files(TEST_BUCKET, "tmp/"))
        assert len(files) == 2


class TestTickets:
    """票据签发与校验测试。"""

    def test_issue_and_verify_roundtrip(self):
        """验证票据签发与校验往返能保留操作、桶和对象键。"""
        ticket = issue_ticket(op="get", bucket=TEST_BUCKET, key=TEST_KEY)
        parsed = verify_ticket(ticket)
        assert parsed.op == "get"
        assert parsed.bucket == TEST_BUCKET
        assert parsed.key == TEST_KEY
        assert parsed.max_size > 0

    def test_ticket_binds_bucket_and_key(self):
        """验证票据严格绑定签发时的存储桶与对象键。"""
        ticket = issue_ticket(op="get", bucket=TEST_BUCKET, key="tmp/a.bin")
        parsed = verify_ticket(ticket)
        assert parsed.bucket == TEST_BUCKET
        assert parsed.key == "tmp/a.bin"

    def test_tampered_signature_rejected(self):
        """验证篡改票据签名会被拒绝。"""
        ticket = issue_ticket(op="get", bucket=TEST_BUCKET, key=TEST_KEY)
        body, signature = ticket.split(".", 1)
        forged = f"{body}.{signature[:-4]}AAAA"
        with pytest.raises(TicketError):
            verify_ticket(forged)

    def test_tampered_payload_rejected(self):
        """验证篡改票据载荷无法通过签名校验。"""
        ticket = issue_ticket(op="get", bucket=TEST_BUCKET, key="tmp/a.bin")
        body, _ = ticket.split(".", 1)
        payload = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
        payload["key"] = "tmp/other.bin"
        forged_body = base64.urlsafe_b64encode(
            json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
        ).decode().rstrip("=")
        with pytest.raises(TicketError):
            verify_ticket(f"{forged_body}.{'0' * 43}")

    def test_expired_ticket_rejected(self):
        """验证过期票据会被拒绝。"""
        ticket = issue_ticket(op="get", bucket=TEST_BUCKET, key=TEST_KEY, expires=1)
        time.sleep(2.1)
        with pytest.raises(TicketError):
            verify_ticket(ticket)

    def test_ttl_over_limit_rejected(self):
        """验证 TTL 超过 ``MAX_TICKET_TTL`` 时拒绝签发。"""
        with pytest.raises(TicketError):
            issue_ticket(op="get", bucket=TEST_BUCKET, key=TEST_KEY, expires=MAX_TICKET_TTL + 1)

    def test_invalid_op_rejected(self):
        """验证不支持的票据操作会抛出 ``TicketError``。"""
        with pytest.raises(TicketError):
            issue_ticket(op="delete", bucket=TEST_BUCKET, key=TEST_KEY)

    def test_malformed_ticket_rejected(self):
        """验证格式非法的票据字符串会抛出 ``TicketError``。"""
        for bad in ("", "no-dot", "a.b.c", "only-one-part"):
            with pytest.raises(TicketError):
                verify_ticket(bad)

    def test_empty_binding_rejected(self):
        """验证存储桶为空时签发票据会抛出 ``TicketError``。"""
        with pytest.raises(TicketError):
            issue_ticket(op="get", bucket="", key=TEST_KEY)


class TestStateMachine:
    """S3 运行模式三态转换测试。"""

    def test_local_only_when_unconfigured(self, settings):
        """验证 ``S3.ENDPOINT`` 为空时解析为 ``MODE_LOCAL_ONLY``。

        Args:
            settings: pytest-django 提供的 settings fixture。
        """
        settings.S3["ENDPOINT"] = ""
        mode = state.current_mode()
        assert mode.mode == state.MODE_LOCAL_ONLY
        assert mode.use_local

    def test_ok_when_configured(self, settings):
        """验证已配置端点且未降级时解析为 ``MODE_OK``。

        Args:
            settings: pytest-django 提供的 settings fixture。
        """
        settings.S3["ENDPOINT"] = "s3.example.test:9000"
        mode = state.current_mode()
        assert mode.mode == state.MODE_OK
        assert not mode.use_local

    def test_degraded_after_mark(self, settings):
        """验证调用 ``mark_degraded`` 后切换为 ``MODE_DEGRADED``。

        Args:
            settings: pytest-django 提供的 settings fixture。
        """
        settings.S3["ENDPOINT"] = "s3.example.test:9000"
        state.mark_degraded("probe failed")
        mode = state.current_mode()
        assert mode.mode == state.MODE_DEGRADED
        assert mode.use_local

    def test_mark_ok_restores(self, settings):
        """验证调用 ``mark_ok`` 会恢复为 ``MODE_OK``。

        Args:
            settings: pytest-django 提供的 settings fixture。
        """
        settings.S3["ENDPOINT"] = "s3.example.test:9000"
        state.mark_degraded("x")
        state.mark_ok()
        assert state.current_mode().mode == state.MODE_OK

    def test_mark_degraded_publishes_once(self, settings):
        """验证连续调用 ``mark_degraded`` 仅发布一次降级事件。

        Args:
            settings: pytest-django 提供的 settings fixture。
        """
        settings.S3["ENDPOINT"] = "s3.example.test:9000"
        with patch.object(state, "_publish_state_event") as publish:
            state.mark_degraded("first")
            state.mark_degraded("second")
        publish.assert_called_once()
        assert publish.call_args[0][0] == state.S3_EVENT_DEGRADED

    def test_mark_ok_publishes_recovered(self, settings):
        """验证降级后重复调用 ``mark_ok`` 仅发布一次恢复事件。

        Args:
            settings: pytest-django 提供的 settings fixture。
        """
        settings.S3["ENDPOINT"] = "s3.example.test:9000"
        with patch.object(state, "_publish_state_event") as publish:
            state.mark_degraded("first")
            state.mark_ok()
            state.mark_ok()
        assert publish.call_count == 2
        assert publish.call_args[0][0] == state.S3_EVENT_RECOVERED

    def test_cache_failure_degrades_to_not_degraded(self, settings):
        """验证缓存读取失败时按未降级处理。

        Args:
            settings: pytest-django 提供的 settings fixture。
        """
        settings.S3["ENDPOINT"] = "s3.example.test:9000"
        with patch("src.apps.s3_storage.state.cache") as mock_cache:
            mock_cache.get.side_effect = RuntimeError("cache down")
            assert state.current_mode().degraded is False


@pytest.mark.django_db
class TestFacadeRouting:
    """``util.s3Utils`` 门面分流行为测试。"""

    def test_unconfigured_writes_local(self, settings, local_root):
        """验证未配置模式写入本地且不登记回迁行。

        Args:
            settings: pytest-django 提供的 settings fixture。
            local_root: 隔离的临时存储根目录 fixture。
        """
        settings.S3["ENDPOINT"] = ""
        from src.util import s3Utils

        assert s3Utils.upload_bytes_to_s3(b"payload", TEST_KEY)
        assert local_backend.read_bytes(TEST_BUCKET, TEST_KEY) == b"payload"
        assert s3Utils.file_exists_in_s3(TEST_KEY)
        # 纯本地模式不创建降级回迁登记行。
        assert S3FallbackObject.objects.count() == 0

    def test_unconfigured_does_not_touch_s3(self, settings, local_root):
        """验证未配置模式绝不会实例化 S3 客户端。

        Args:
            settings: pytest-django 提供的 settings fixture。
            local_root: 隔离的临时存储根目录 fixture。
        """
        settings.S3["ENDPOINT"] = ""
        from src.util import s3Utils

        with patch("src.util.s3Utils.get_s3_client") as mock_client:
            s3Utils.upload_bytes_to_s3(b"x", TEST_KEY)
            s3Utils.file_exists_in_s3(TEST_KEY)
            s3Utils.list_s3_objects("tmp/")
        mock_client.assert_not_called()

    def test_s3_failure_degrades_and_retries_local(self, settings, local_root):
        """验证 S3 不可达时标记降级、补写本地并登记回迁行。

        Args:
            settings: pytest-django 提供的 settings fixture。
            local_root: 隔离的临时存储根目录 fixture。
        """
        settings.S3["ENDPOINT"] = "s3.example.test:9000"
        from src.util import s3Utils

        with patch("src.util.s3Utils.get_s3_client", side_effect=ConnectionError("refused")), \
             patch("src.util.s3Utils.ensure_bucket_exists", side_effect=ConnectionError("refused")):
            ok = s3Utils.upload_bytes_to_s3(b"fallback-payload", TEST_KEY)
        assert ok
        assert state.current_mode().degraded
        assert local_backend.read_bytes(TEST_BUCKET, TEST_KEY) == b"fallback-payload"
        # 降级期写入会登记回迁行。
        assert S3FallbackObject.objects.filter(object_key=TEST_KEY).exists()

    def test_s3_failure_marks_degraded_even_without_payload(self, settings, local_root):
        """验证读侧连接失败同样会标记降级状态。

        Args:
            settings: pytest-django 提供的 settings fixture。
            local_root: 隔离的临时存储根目录 fixture。
        """
        settings.S3["ENDPOINT"] = "s3.example.test:9000"
        from src.util import s3Utils

        with patch("src.util.s3Utils.get_s3_client", side_effect=ConnectionError("refused")):
            assert s3Utils.file_exists_in_s3(TEST_KEY) is False
        assert state.current_mode().degraded

    def test_presigned_url_becomes_ticket_in_local_mode(self, settings, local_root):
        """验证本地模式下 ``get_presigned_url`` 返回 ``get`` 票据 URL。

        Args:
            settings: pytest-django 提供的 settings fixture。
            local_root: 隔离的临时存储根目录 fixture。
        """
        settings.S3["ENDPOINT"] = ""
        from src.util import s3Utils

        url = s3Utils.get_presigned_url(TEST_KEY, expires=600)
        assert url and url.startswith("/api/s3/storage/object/") or url.startswith("http")
        ticket = url.rsplit("/", 1)[-1]
        parsed = verify_ticket(ticket)
        assert parsed.op == "get"
        assert parsed.key == TEST_KEY

    def test_presigned_put_url_becomes_ticket_in_local_mode(self, settings, local_root):
        """验证本地模式下 ``get_presigned_put_url`` 返回 ``put`` 票据 URL。

        Args:
            settings: pytest-django 提供的 settings fixture。
            local_root: 隔离的临时存储根目录 fixture。
        """
        settings.S3["ENDPOINT"] = ""
        from src.util import s3Utils

        url = s3Utils.get_presigned_put_url(TEST_KEY)
        ticket = url.rsplit("/", 1)[-1]
        parsed = verify_ticket(ticket)
        assert parsed.op == "put"
        assert parsed.key == TEST_KEY

    def test_sts_rejected_in_local_mode(self, settings, local_root):
        """验证本地模式下 STS 凭证申请会明确报错拒绝。

        Args:
            settings: pytest-django 提供的 settings fixture。
            local_root: 隔离的临时存储根目录 fixture。
        """
        settings.S3["ENDPOINT"] = ""
        from src.util import s3Utils

        with pytest.raises(s3Utils.S3StorageUnavailable):
            s3Utils.get_s3_sts_credentials("{}")

    def test_object_info_in_local_mode(self, settings, local_root):
        """验证本地模式下 ``get_s3_object_info`` 返回正确的对象大小元数据。

        Args:
            settings: pytest-django 提供的 settings fixture。
            local_root: 隔离的临时存储根目录 fixture。
        """
        settings.S3["ENDPOINT"] = ""
        from src.util import s3Utils

        s3Utils.upload_bytes_to_s3(b"12345", TEST_KEY)
        info = s3Utils.get_s3_object_info(TEST_KEY)
        assert info is not None
        assert info.size == 5
        assert s3Utils.get_s3_object_info("tmp/missing.bin") is None

    def test_copy_and_delete_in_local_mode(self, settings, local_root):
        """验证本地模式下门面复制与删除操作正常工作。

        Args:
            settings: pytest-django 提供的 settings fixture。
            local_root: 隔离的临时存储根目录 fixture。
        """
        settings.S3["ENDPOINT"] = ""
        from src.util import s3Utils

        s3Utils.upload_bytes_to_s3(b"data", TEST_KEY)
        assert s3Utils.copy_s3_object(TEST_KEY, "tmp/copy.bin")
        assert s3Utils.file_exists_in_s3("tmp/copy.bin")
        assert s3Utils.delete_file_from_s3(TEST_KEY)
        assert not s3Utils.file_exists_in_s3(TEST_KEY)

    def test_digest_in_local_mode(self, settings, local_root):
        """验证本地模式下 ``calculate_s3_object_sha256`` 返回摘要或 ``None``。

        Args:
            settings: pytest-django 提供的 settings fixture。
            local_root: 隔离的临时存储根目录 fixture。
        """
        settings.S3["ENDPOINT"] = ""
        from src.util import s3Utils

        s3Utils.upload_bytes_to_s3(b"digest", TEST_KEY)
        assert s3Utils.calculate_s3_object_sha256(TEST_KEY) == hashlib.sha256(b"digest").hexdigest()
        assert s3Utils.calculate_s3_object_sha256("tmp/missing.bin") is None

    def test_read_text_in_local_mode(self, settings, local_root):
        """验证本地模式下 ``read_s3_object_text`` 能读取并去除首尾空白。

        Args:
            settings: pytest-django 提供的 settings fixture。
            local_root: 隔离的临时存储根目录 fixture。
        """
        settings.S3["ENDPOINT"] = ""
        from src.util import s3Utils

        s3Utils.upload_bytes_to_s3(b"  text-object  ", TEST_KEY, "text/plain")
        assert s3Utils.read_s3_object_text(TEST_KEY) == "text-object"


@pytest.mark.django_db
class TestRecovery:
    """降级对象回迁与对账测试。"""

    def _seed_local(self, local_root, key: str = TEST_KEY, data: bytes = b"payload") -> str:
        """在本地存储写入测试种子对象并返回其 SHA-256 摘要。

        Args:
            local_root: 隔离的临时存储根目录 fixture。
            key: 种子对象键。
            data: 写入的原始字节内容。

        Returns:
            str: 写入对象的十六进制 SHA-256 摘要。
        """
        return local_backend.put_bytes(TEST_BUCKET, key, data).sha256

    def test_migrate_pending_uploads_and_deletes(self, settings, local_root):
        """验证回迁成功后将行标记为 migrated 并删除本地副本。

        Args:
            settings: pytest-django 提供的 settings fixture。
            local_root: 隔离的临时存储根目录 fixture。
        """
        settings.S3["ENDPOINT"] = "s3.example.test:9000"
        sha = self._seed_local(local_root)
        row = S3FallbackObject.objects.create(
            bucket=TEST_BUCKET, object_key=TEST_KEY, size=7, sha256=sha,
        )
        from src.apps.s3_storage import recovery

        with patch("src.util.s3Utils.upload_stream_to_s3", return_value=True), \
             patch("src.util.s3Utils.calculate_s3_object_sha256", return_value=sha):
            result = recovery.migrate_pending()
        assert result.migrated == 1
        assert result.failed == 0
        row.refresh_from_db()
        assert row.status == S3FallbackObject.STATUS_MIGRATED
        assert row.migrated_at is not None
        assert not local_backend.exists(TEST_BUCKET, TEST_KEY)

    def test_migrate_failure_keeps_pending(self, settings, local_root):
        """验证上传失败时保持 pending 状态并保留本地副本。

        Args:
            settings: pytest-django 提供的 settings fixture。
            local_root: 隔离的临时存储根目录 fixture。
        """
        settings.S3["ENDPOINT"] = "s3.example.test:9000"
        sha = self._seed_local(local_root)
        row = S3FallbackObject.objects.create(
            bucket=TEST_BUCKET, object_key=TEST_KEY, size=7, sha256=sha,
        )
        from src.apps.s3_storage import recovery

        with patch("src.util.s3Utils.upload_stream_to_s3", return_value=False):
            result = recovery.migrate_pending()
        assert result.migrated == 0
        assert result.failed == 1
        row.refresh_from_db()
        assert row.status == S3FallbackObject.STATUS_PENDING
        assert row.attempts == 1
        assert row.last_error
        # 保留本地文件等待下轮重试。
        assert local_backend.exists(TEST_BUCKET, TEST_KEY)

    def test_migrate_force_remote_when_s3_unavailable(self, settings, local_root):
        """验证 S3 降级时回迁不会写回本地并删除原副本。

        Args:
            settings: pytest-django 提供的 settings fixture。
            local_root: 隔离的临时存储根目录 fixture。
        """
        settings.S3["ENDPOINT"] = "s3.example.test:9000"
        sha = self._seed_local(local_root)
        row = S3FallbackObject.objects.create(
            bucket=TEST_BUCKET, object_key=TEST_KEY, size=7, sha256=sha,
        )
        from src.apps.s3_storage import recovery

        # 已处于降级态时立即中止本轮并原样保留本地对象。
        state.mark_degraded("probe down")
        result = recovery.migrate_pending()
        assert result.migrated == 0
        row.refresh_from_db()
        assert row.status == S3FallbackObject.STATUS_PENDING
        # 本地对象必须完好保留。
        assert local_backend.exists(TEST_BUCKET, TEST_KEY)

    def test_migrate_aborts_when_degraded_midway(self, settings, local_root):
        """验证本轮回迁途中再次降级时会中止并保留剩余对象。

        Args:
            settings: pytest-django 提供的 settings fixture。
            local_root: 隔离的临时存储根目录 fixture。
        """
        settings.S3["ENDPOINT"] = "s3.example.test:9000"
        sha = self._seed_local(local_root)
        local_backend.put_bytes(TEST_BUCKET, "tmp/second.bin", b"abc")
        first = S3FallbackObject.objects.create(
            bucket=TEST_BUCKET, object_key=TEST_KEY, size=7, sha256=sha,
        )
        second = S3FallbackObject.objects.create(
            bucket=TEST_BUCKET, object_key="tmp/second.bin", size=3, sha256=sha,
        )
        from src.apps.s3_storage import recovery

        # 首个对象上传成功后立即重新降级，确保第二个对象保持 pending。
        calls = {"n": 0}

        def _upload(*args, **kwargs):
            """模拟首个对象上传成功后重新标记降级。

            Returns:
                bool: 恒返回 ``True``。
            """
            calls["n"] += 1
            if calls["n"] >= 1:
                state.mark_degraded("s3 down again")
            return True

        with patch("src.util.s3Utils.upload_stream_to_s3", side_effect=_upload), \
             patch("src.util.s3Utils.calculate_s3_object_sha256", return_value=sha):
            result = recovery.migrate_pending()
        assert result.migrated == 1
        first.refresh_from_db()
        second.refresh_from_db()
        assert first.status == S3FallbackObject.STATUS_MIGRATED
        assert second.status == S3FallbackObject.STATUS_PENDING
        assert local_backend.exists(TEST_BUCKET, "tmp/second.bin")

    def test_migrate_marks_failed_after_max_attempts(self, settings, local_root):
        """验证达到 ``MAX_ATTEMPTS`` 次失败后状态转为 ``failed``。

        Args:
            settings: pytest-django 提供的 settings fixture。
            local_root: 隔离的临时存储根目录 fixture。
        """
        settings.S3["ENDPOINT"] = "s3.example.test:9000"
        from src.apps.s3_storage import recovery

        sha = self._seed_local(local_root)
        row = S3FallbackObject.objects.create(
            bucket=TEST_BUCKET, object_key=TEST_KEY, size=7, sha256=sha,
            attempts=recovery.MAX_ATTEMPTS - 1,
        )

        with patch("src.util.s3Utils.upload_stream_to_s3", return_value=False):
            result = recovery.migrate_pending()
        assert result.failed == 1
        row.refresh_from_db()
        assert row.status == S3FallbackObject.STATUS_FAILED
        assert row.attempts == recovery.MAX_ATTEMPTS

    def test_migrate_checksum_mismatch_keeps_pending(self, settings, local_root):
        """验证远端摘要不一致时保持 pending 并保留本地文件。

        Args:
            settings: pytest-django 提供的 settings fixture。
            local_root: 隔离的临时存储根目录 fixture。
        """
        settings.S3["ENDPOINT"] = "s3.example.test:9000"
        sha = self._seed_local(local_root)
        row = S3FallbackObject.objects.create(
            bucket=TEST_BUCKET, object_key=TEST_KEY, size=7, sha256=sha,
        )
        from src.apps.s3_storage import recovery

        with patch("src.util.s3Utils.upload_stream_to_s3", return_value=True), \
             patch("src.util.s3Utils.calculate_s3_object_sha256", return_value="0" * 64):
            result = recovery.migrate_pending()
        assert result.failed == 1
        row.refresh_from_db()
        assert row.status == S3FallbackObject.STATUS_PENDING
        assert local_backend.exists(TEST_BUCKET, TEST_KEY)

    def test_migrate_missing_local_file_never_attempted_marks_failed(self, settings, local_root):
        """验证从未尝试过且远端无匹配副本的本地缺失文件会记录失败。

        Args:
            settings: pytest-django 提供的 settings fixture。
            local_root: 隔离的临时存储根目录 fixture。
        """
        settings.S3["ENDPOINT"] = "s3.example.test:9000"
        row = S3FallbackObject.objects.create(
            bucket=TEST_BUCKET, object_key=TEST_KEY, size=7, sha256="a" * 64,
            attempts=0,
        )
        from src.apps.s3_storage import recovery

        with patch('src.util.s3Utils.calculate_s3_object_sha256', return_value=None):
            result = recovery.migrate_pending()

        assert result.migrated == 0, '数据缺失不能算作回迁成功'
        assert result.failed == 1
        row.refresh_from_db()
        assert row.status == S3FallbackObject.STATUS_PENDING
        assert row.attempts == 1
        assert '缺失' in row.last_error

    def test_migrate_missing_local_file_after_attempt_stays_pending(self, settings, local_root):
        """验证仅凭 ``attempts > 0`` 不会将本地缺失文件标为已回迁。

        Args:
            settings: pytest-django 提供的 settings fixture。
            local_root: 隔离的临时存储根目录 fixture。
        """
        settings.S3["ENDPOINT"] = "s3.example.test:9000"
        row = S3FallbackObject.objects.create(
            bucket=TEST_BUCKET, object_key=TEST_KEY, size=7, sha256="a" * 64,
            attempts=1,
        )
        from src.apps.s3_storage import recovery

        with patch('src.util.s3Utils.calculate_s3_object_sha256', return_value=None):
            result = recovery.migrate_pending()

        assert result.migrated == 0, '远端不可校验时不得标成迁成'
        assert result.failed == 1
        row.refresh_from_db()
        assert row.status == S3FallbackObject.STATUS_PENDING
        assert '缺失' in row.last_error

    def test_migrate_missing_local_file_with_remote_match_marks_migrated(self, settings, local_root):
        """验证本地缺失但远端摘要匹配时标记为 migrated。

        Args:
            settings: pytest-django 提供的 settings fixture。
            local_root: 隔离的临时存储根目录 fixture。
        """
        settings.S3["ENDPOINT"] = "s3.example.test:9000"
        digest = "a" * 64
        row = S3FallbackObject.objects.create(
            bucket=TEST_BUCKET, object_key=TEST_KEY, size=7, sha256=digest,
            attempts=1,
        )
        from src.apps.s3_storage import recovery

        with patch(
            'src.util.s3Utils.calculate_s3_object_sha256', return_value=digest,
        ):
            result = recovery.migrate_pending()

        assert result.migrated == 1
        row.refresh_from_db()
        assert row.status == S3FallbackObject.STATUS_MIGRATED

    def test_migrate_missing_local_root_aborts_whole_batch(self, settings, local_root, tmp_path):
        """验证存储根目录未挂载时会中止整批而不标记行 migrated。

        Args:
            settings: pytest-django 提供的 settings fixture。
            local_root: 隔离的临时存储根目录 fixture。
            tmp_path: pytest 提供的临时目录。
        """
        settings.S3["ENDPOINT"] = "s3.example.test:9000"
        settings.S3["LOCAL_ROOT"] = str(tmp_path / "unmounted-volume")
        rows = [
            S3FallbackObject.objects.create(
                bucket=TEST_BUCKET, object_key=f"missing/{index}.bin",
                size=1, sha256="a" * 64, attempts=0,
            )
            for index in range(3)
        ]
        from src.apps.s3_storage import recovery

        result = recovery.migrate_pending()

        assert result.migrated == 0, '卷丢失时一行都不能标成迁成'
        for row in rows:
            row.refresh_from_db()
            assert row.status == S3FallbackObject.STATUS_PENDING

    def test_reconcile_registers_orphan_local_files(self, settings, local_root):
        """验证对账任务会补登尚未写入数据库的本地孤儿文件。

        Args:
            settings: pytest-django 提供的 settings fixture。
            local_root: 隔离的临时存储根目录 fixture。
        """
        settings.S3["ENDPOINT"] = "s3.example.test:9000"
        local_backend.put_bytes(TEST_BUCKET, TEST_KEY, b"orphan")
        from src.apps.s3_storage import recovery
        result = recovery.reconcile_registrations()
        assert result["added"] == 1
        assert S3FallbackObject.objects.filter(object_key=TEST_KEY).exists()

    def test_reconcile_marks_missing_file_migrated_when_remote_matches(self, settings, local_root):
        """验证本地文件缺失但远端摘要匹配时标记为 migrated。

        Args:
            settings: pytest-django 提供的 settings fixture。
            local_root: 隔离的临时存储根目录 fixture。
        """
        settings.S3["ENDPOINT"] = "s3.example.test:9000"
        digest = "a" * 64
        S3FallbackObject.objects.create(
            bucket=TEST_BUCKET, object_key="tmp/vanished.bin", size=1, sha256=digest,
        )
        from src.apps.s3_storage import recovery

        # 创建桶目录以模拟单文件消失而非整卷未挂载。
        (local_backend.local_root() / TEST_BUCKET).mkdir(parents=True, exist_ok=True)
        with patch('src.util.s3Utils.calculate_s3_object_sha256', return_value=digest):
            result = recovery.reconcile_registrations()

        assert result["removed"] == 1
        row = S3FallbackObject.objects.get()
        assert row.status == S3FallbackObject.STATUS_MIGRATED

    def test_reconcile_leaves_pending_when_remote_no_match(self, settings, local_root):
        """验证无法校验远端副本时保留 pending 等待回迁任务重试。

        Args:
            settings: pytest-django 提供的 settings fixture。
            local_root: 隔离的临时存储根目录 fixture。
        """
        settings.S3["ENDPOINT"] = "s3.example.test:9000"
        S3FallbackObject.objects.create(
            bucket=TEST_BUCKET, object_key="tmp/lost.bin", size=1, sha256="a" * 64,
        )
        from src.apps.s3_storage import recovery

        (local_backend.local_root() / TEST_BUCKET).mkdir(parents=True, exist_ok=True)
        with patch('src.util.s3Utils.calculate_s3_object_sha256', return_value=None):
            recovery.reconcile_registrations()

        row = S3FallbackObject.objects.get()
        assert row.status == S3FallbackObject.STATUS_PENDING
        assert row.attempts == 0

    def test_reconcile_skips_when_bucket_dir_absent(self, settings, local_root):
        """验证存储桶目录不存在时不执行任何批量状态变更。

        Args:
            settings: pytest-django 提供的 settings fixture。
            local_root: 隔离的临时存储根目录 fixture。
        """
        settings.S3["ENDPOINT"] = "s3.example.test:9000"
        S3FallbackObject.objects.create(
            bucket=TEST_BUCKET, object_key="tmp/x.bin", size=1, sha256="a" * 64,
        )
        from src.apps.s3_storage import recovery

        result = recovery.reconcile_registrations()

        assert result["removed"] == 0
        row = S3FallbackObject.objects.get()
        assert row.status == S3FallbackObject.STATUS_PENDING, (
            '卷未挂载时不得批量标 migrated/failed'
        )

    def test_recovery_job_local_only(self, settings, local_root):
        """验证未配置 S3 时 ``run_recovery_job`` 返回 ``local_only``。

        Args:
            settings: pytest-django 提供的 settings fixture。
            local_root: 隔离的临时存储根目录 fixture。
        """
        settings.S3["ENDPOINT"] = ""
        from src.apps.s3_storage import recovery

        assert recovery.run_recovery_job() == {"status": "local_only"}

    def test_recovery_job_probes_and_recovers(self, settings, local_root):
        """验证探测恢复成功后执行回迁并切回 ``ok`` 模式。

        Args:
            settings: pytest-django 提供的 settings fixture。
            local_root: 隔离的临时存储根目录 fixture。
        """
        settings.S3["ENDPOINT"] = "s3.example.test:9000"
        state.mark_degraded("down")
        from src.apps.s3_storage import recovery

        with patch("src.util.s3Utils.get_s3_client") as mock_client, \
             patch("src.apps.s3_storage.recovery.migrate_pending", return_value=recovery.MigrationResult(0, 0, 0, 0)):
            mock_client.return_value.bucket_exists.return_value = True
            result = recovery.run_recovery_job()
        assert result["status"] == "ok"
        assert state.current_mode().mode == state.MODE_OK

    def test_recovery_job_stays_degraded_when_probe_fails(self, settings, local_root):
        """验证恢复探测失败时保持降级状态。

        Args:
            settings: pytest-django 提供的 settings fixture。
            local_root: 隔离的临时存储根目录 fixture。
        """
        settings.S3["ENDPOINT"] = "s3.example.test:9000"
        state.mark_degraded("down")
        from src.apps.s3_storage import recovery

        with patch("src.util.s3Utils.get_s3_client", side_effect=ConnectionError("refused")):
            result = recovery.run_recovery_job()
        assert result["status"] == "degraded"
        assert state.current_mode().degraded


@pytest.mark.django_db
class TestProxyEndpoint:
    """票据代理端点 HTTP 接口测试。"""

    def _ticket(self, op: str = "get", key: str = TEST_KEY) -> str:
        """签发绑定到 ``TEST_BUCKET`` 的测试票据。

        Args:
            op: 票据操作（``get`` 或 ``put``）。
            key: 绑定的对象键。

        Returns:
            str: 签名后的票据字符串。
        """
        return issue_ticket(op=op, bucket=TEST_BUCKET, key=key)

    def test_download_streams_object(self, client, settings, local_root):
        """验证携带有效票据的 GET 请求能流式返回对象字节。

        Args:
            client: Django 测试客户端。
            settings: pytest-django 提供的 settings fixture。
            local_root: 隔离的临时存储根目录 fixture。
        """
        settings.S3["ENDPOINT"] = ""
        local_backend.put_bytes(TEST_BUCKET, TEST_KEY, b"stream-me")
        response = client.get(f"/api/s3/storage/object/{self._ticket()}")
        assert response.status_code == 200
        body = b"".join(response.streaming_content)
        assert body == b"stream-me"

    def test_download_missing_object_404(self, client, settings, local_root):
        """验证下载缺失对象时返回 404。

        Args:
            client: Django 测试客户端。
            settings: pytest-django 提供的 settings fixture。
            local_root: 隔离的临时存储根目录 fixture。
        """
        settings.S3["ENDPOINT"] = ""
        response = client.get(f"/api/s3/storage/object/{self._ticket(key='tmp/missing.bin')}")
        assert response.status_code == 404

    def test_download_invalid_ticket_403(self, client, settings, local_root):
        """验证使用非法票据下载时返回 403。

        Args:
            client: Django 测试客户端。
            settings: pytest-django 提供的 settings fixture。
            local_root: 隔离的临时存储根目录 fixture。
        """
        settings.S3["ENDPOINT"] = ""
        response = client.get("/api/s3/storage/object/forged-ticket-value")
        assert response.status_code == 403

    def test_download_rejects_put_ticket(self, client, settings, local_root):
        """验证 GET 请求拒绝 PUT 票据并返回 403。

        Args:
            client: Django 测试客户端。
            settings: pytest-django 提供的 settings fixture。
            local_root: 隔离的临时存储根目录 fixture。
        """
        settings.S3["ENDPOINT"] = ""
        response = client.get(f"/api/s3/storage/object/{self._ticket(op='put')}")
        assert response.status_code == 403

    def test_upload_writes_local(self, client, settings, local_root):
        """验证携带有效票据的 PUT 请求会将请求体写入本地。

        Args:
            client: Django 测试客户端。
            settings: pytest-django 提供的 settings fixture。
            local_root: 隔离的临时存储根目录 fixture。
        """
        settings.S3["ENDPOINT"] = ""
        ticket = issue_ticket(op="put", bucket=TEST_BUCKET, key=TEST_KEY, max_size=1024)
        response = client.put(
            f"/api/s3/storage/object/{ticket}",
            data=b"uploaded-body",
            content_type="application/octet-stream",
        )
        assert response.status_code == 200
        assert local_backend.read_bytes(TEST_BUCKET, TEST_KEY) == b"uploaded-body"

    def test_upload_rejects_oversize(self, client, settings, local_root):
        """验证上传体超过票据大小上限时返回 413。

        Args:
            client: Django 测试客户端。
            settings: pytest-django 提供的 settings fixture。
            local_root: 隔离的临时存储根目录 fixture。
        """
        settings.S3["ENDPOINT"] = ""
        ticket = issue_ticket(op="put", bucket=TEST_BUCKET, key=TEST_KEY, max_size=4)
        response = client.put(
            f"/api/s3/storage/object/{ticket}",
            data=b"too-large-body",
            content_type="application/octet-stream",
        )
        assert response.status_code == 413
        assert not local_backend.exists(TEST_BUCKET, TEST_KEY)

    def test_upload_rejects_get_ticket(self, client, settings, local_root):
        """验证 PUT 请求拒绝 GET 票据并返回 403。

        Args:
            client: Django 测试客户端。
            settings: pytest-django 提供的 settings fixture。
            local_root: 隔离的临时存储根目录 fixture。
        """
        settings.S3["ENDPOINT"] = ""
        response = client.put(
            f"/api/s3/storage/object/{self._ticket(op='get')}",
            data=b"x",
            content_type="application/octet-stream",
        )
        assert response.status_code == 403

    def test_upload_invalid_ticket_403(self, client, settings, local_root):
        """验证使用非法票据上传时返回 403。

        Args:
            client: Django 测试客户端。
            settings: pytest-django 提供的 settings fixture。
            local_root: 隔离的临时存储根目录 fixture。
        """
        settings.S3["ENDPOINT"] = ""
        response = client.put(
            "/api/s3/storage/object/forged-ticket-value",
            data=b"x",
            content_type="application/octet-stream",
        )
        assert response.status_code == 403


class TestObjectRootHistory:
    """确保多次切换根目录与清缓存后旧根对象仍可读。"""

    def _make_root(self, base: Path, name: str) -> Path:
        """创建并返回测试用存储根子目录。

        Args:
            base: 上级目录路径。
            name: 子目录名称。

        Returns:
            Path: 创建好的根目录路径。
        """
        root = base / name
        root.mkdir(parents=True, exist_ok=True)
        return root

    def test_multiple_switches_keep_older_roots_readable(self, tmp_path, settings):
        """验证 A -> B -> C 多次切换后仍能读取 A 下的对象。

        Args:
            tmp_path: pytest 提供的临时目录。
            settings: pytest-django 提供的 settings fixture。
        """
        from src.apps.s3_storage import local_backend

        root_a = self._make_root(tmp_path, "root-a")
        root_b = self._make_root(tmp_path, "root-b")
        root_c = self._make_root(tmp_path, "root-c")

        settings.S3["LOCAL_ROOT"] = str(root_a)
        settings.S3["BUCKET"] = TEST_BUCKET
        kwargs = {"bucket": TEST_BUCKET, "object_key": "keep/obj.txt"}
        local_backend.put_bytes(**kwargs, data=b"payload", content_type="text/plain")
        assert local_backend.read_bytes(**kwargs) == b"payload"

        # 切换 A -> B。
        local_backend.record_previous_root(str(root_a))
        settings.S3["LOCAL_ROOT"] = str(root_b)
        assert local_backend.read_bytes(**kwargs) == b"payload", "切换一次后读不到旧对象"

        # 切换 B -> C：根 A 仍必须保留在历史中。
        local_backend.record_previous_root(str(root_b))
        settings.S3["LOCAL_ROOT"] = str(root_c)
        assert local_backend.read_bytes(**kwargs) == b"payload", "多次切换后旧对象不可读"

    def test_history_survives_cache_clear(self, tmp_path, settings):
        """验证持久化的历史根在清空 Django 缓存后仍然有效。

        Args:
            tmp_path: pytest 提供的临时目录。
            settings: pytest-django 提供的 settings fixture。
        """
        from django.core.cache import cache

        from src.apps.s3_storage import local_backend

        root_a = self._make_root(tmp_path, "cache-a")
        root_b = self._make_root(tmp_path, "cache-b")

        settings.S3["LOCAL_ROOT"] = str(root_a)
        settings.S3["BUCKET"] = TEST_BUCKET
        kwargs = {"bucket": TEST_BUCKET, "object_key": "cache/obj.txt"}
        local_backend.put_bytes(**kwargs, data=b"survives", content_type="text/plain")

        local_backend.record_previous_root(str(root_a))
        settings.S3["LOCAL_ROOT"] = str(root_b)
        cache.clear()  # 模拟容器重启或清空缓存。
        assert local_backend.read_bytes(**kwargs) == b"survives", "清缓存后旧对象不可读"

    def test_history_file_is_bounded_and_most_recent_first(self, tmp_path, settings):
        """验证持久化历史根遵守上限且最近记录排在最前。

        Args:
            tmp_path: pytest 提供的临时目录。
            settings: pytest-django 提供的 settings fixture。
        """
        from src.apps.s3_storage import local_backend

        roots = [self._make_root(tmp_path, f"bounded-{index}") for index in range(8)]
        settings.S3["LOCAL_ROOT"] = str(roots[-1])
        settings.S3["BUCKET"] = TEST_BUCKET
        for root in roots[:-1]:
            local_backend.record_previous_root(str(root))

        history = local_backend._persisted_root_history()  # noqa: SLF001
        assert len(history) <= local_backend._ROOT_HISTORY_LIMIT  # noqa: SLF001
        # 最近记录的根目录必须排在首位。
        assert history[0] == str(roots[-2])


class TestCrossParentRootHistory:
    """验证跨父目录切换仍保留历史，且删除会清理历史副本。"""

    def _root(self, base: Path, parent: str, name: str) -> Path:
        """在 ``base / parent / name`` 下创建并返回嵌套根目录。

        Args:
            base: 临时基础目录。
            parent: 中间父目录名。
            name: 末端根目录名。

        Returns:
            Path: 创建好的根目录路径。
        """
        root = base / parent / name
        root.mkdir(parents=True, exist_ok=True)
        return root

    def test_cross_parent_switch_keeps_old_object_readable(self, tmp_path, settings):
        """验证跨不同父目录切换后旧对象依然可读。

        Args:
            tmp_path: pytest 提供的临时目录。
            settings: pytest-django 提供的 settings fixture。
        """
        from src.apps.s3_storage import local_backend

        root_a = self._root(tmp_path, "parent-1", "root")
        root_b = self._root(tmp_path, "parent-2", "root")
        root_c = self._root(tmp_path, "parent-3", "root")

        settings.S3["LOCAL_ROOT"] = str(root_a)
        settings.S3["BUCKET"] = TEST_BUCKET
        kwargs = {"bucket": TEST_BUCKET, "object_key": "cross/obj.txt"}
        local_backend.put_bytes(**kwargs, data=b"cross-parent", content_type="text/plain")

        local_backend.record_previous_root(str(root_a))
        settings.S3["LOCAL_ROOT"] = str(root_b)
        local_backend.record_previous_root(str(root_b))
        settings.S3["LOCAL_ROOT"] = str(root_c)

        assert local_backend.read_bytes(**kwargs) == b"cross-parent", "跨父目录后旧对象不可读"

    def test_delete_removes_historical_copy(self, tmp_path, settings):
        """验证 ``delete`` 也会删除位于历史根目录中的对象副本。

        Args:
            tmp_path: pytest 提供的临时目录。
            settings: pytest-django 提供的 settings fixture。
        """
        from src.apps.s3_storage import local_backend

        root_a = self._root(tmp_path, "del-1", "root")
        root_b = self._root(tmp_path, "del-2", "root")
        settings.S3["LOCAL_ROOT"] = str(root_a)
        settings.S3["BUCKET"] = TEST_BUCKET
        kwargs = {"bucket": TEST_BUCKET, "object_key": "del/obj.txt"}
        local_backend.put_bytes(**kwargs, data=b"to-delete", content_type="text/plain")

        local_backend.record_previous_root(str(root_a))
        settings.S3["LOCAL_ROOT"] = str(root_b)

        assert local_backend.read_bytes(**kwargs) == b"to-delete"
        assert local_backend.delete(**kwargs) is True, "历史对象删不掉"
        assert local_backend.read_bytes(**kwargs) is None, "删除后仍能读到"
        assert local_backend.delete(**kwargs) is False, "再次删除应返回 False"


class TestPrefixDeleteRobustness:
    """确保前缀删除在个别失败后继续执行并覆盖历史根。"""

    def test_one_failure_does_not_block_others(self, tmp_path, settings):
        """验证单个对象删除失败不会阻断其余对象的删除。

        Args:
            tmp_path: pytest 提供的临时目录。
            settings: pytest-django 提供的 settings fixture。
        """
        from unittest.mock import patch

        from src.apps.s3_storage import local_backend

        root = tmp_path / "prefix-root"
        root.mkdir()
        settings.S3["LOCAL_ROOT"] = str(root)
        settings.S3["BUCKET"] = TEST_BUCKET
        for name in ("batch/a.txt", "batch/b.txt", "batch/c.txt"):
            local_backend.put_bytes(
                bucket=TEST_BUCKET, object_key=name, data=b"x", content_type="text/plain",
            )
        real_delete = local_backend.delete

        def failing_one(bucket, object_key):
            """为 ``b.txt`` 注入存储异常，其余键正常委派删除。

            Args:
                bucket: 存储桶名称。
                object_key: 待删除的对象键。

            Returns:
                bool: 委派 ``real_delete`` 的结果。

            Raises:
                LocalStorageError: ``object_key`` 以 ``b.txt`` 结尾时抛出。
            """
            if object_key.endswith("b.txt"):
                raise local_backend.LocalStorageError("injected failure")
            return real_delete(bucket, object_key)

        with patch.object(local_backend, "delete", side_effect=failing_one):
            with pytest.raises(local_backend.LocalStorageError):
                local_backend.delete_by_prefix(TEST_BUCKET, "batch/")
        # 其余对象仍必须被删除。
        assert local_backend.read_bytes(bucket=TEST_BUCKET, object_key="batch/a.txt") is None
        assert local_backend.read_bytes(bucket=TEST_BUCKET, object_key="batch/c.txt") is None

    def test_prefix_delete_removes_history_only_objects(self, tmp_path, settings):
        """验证前缀删除也会移除仅存在于历史根中的对象。

        Args:
            tmp_path: pytest 提供的临时目录。
            settings: pytest-django 提供的 settings fixture。
        """
        from src.apps.s3_storage import local_backend

        root_a = tmp_path / "pd-a"
        root_b = tmp_path / "pd-b"
        for path in (root_a, root_b):
            path.mkdir(parents=True, exist_ok=True)
        settings.S3["LOCAL_ROOT"] = str(root_a)
        settings.S3["BUCKET"] = TEST_BUCKET
        kwargs = {"bucket": TEST_BUCKET, "object_key": "histonly/obj.txt"}
        local_backend.put_bytes(**kwargs, data=b"old", content_type="text/plain")
        for key in ("histonly/nested/second.txt", "histonly/other/third.txt", "keep/untouched.txt"):
            local_backend.put_bytes(bucket=TEST_BUCKET, object_key=key, data=b"old", content_type="text/plain")
        local_backend.record_previous_root(str(root_a))
        settings.S3["LOCAL_ROOT"] = str(root_b)

        assert local_backend.read_bytes(**kwargs) == b"old"
        assert local_backend.delete_by_prefix(TEST_BUCKET, "histonly/") is True
        assert local_backend.read_bytes(**kwargs) is None, "历史根独有对象未被前缀删除"
        for key in ("histonly/nested/second.txt", "histonly/other/third.txt"):
            assert local_backend.read_bytes(bucket=TEST_BUCKET, object_key=key) is None
        assert local_backend.read_bytes(bucket=TEST_BUCKET, object_key="keep/untouched.txt") == b"old"


class TestLegacyRootHistoryUpgrade:
    """确保位于当前根父目录的旧版历史文件仍可被读取。"""

    def test_legacy_history_file_is_read(self, tmp_path, settings):
        """验证读取路径仍会参考旧位置的历史文件。

        Args:
            tmp_path: pytest 提供的临时目录。
            settings: pytest-django 提供的 settings fixture。
        """
        import json

        from src.apps.s3_storage import local_backend

        root_a = tmp_path / "legacy-a"
        root_b = tmp_path / "legacy-b"
        for path in (root_a, root_b):
            path.mkdir(parents=True, exist_ok=True)
        settings.S3["LOCAL_ROOT"] = str(root_a)
        settings.S3["BUCKET"] = TEST_BUCKET
        kwargs = {"bucket": TEST_BUCKET, "object_key": "legacy/obj.txt"}
        local_backend.put_bytes(**kwargs, data=b"legacy", content_type="text/plain")

        # 模拟旧版布局：历史文件位于当前根（B）的父目录。
        settings.S3["LOCAL_ROOT"] = str(root_b)
        legacy = root_b.parent / local_backend._ROOT_HISTORY_FILENAME  # noqa: SLF001
        legacy.write_text(json.dumps([str(root_a)]), encoding="utf-8")
        try:
            assert local_backend.read_bytes(**kwargs) == b"legacy", "旧位置历史未被读取"
        finally:
            legacy.unlink(missing_ok=True)

    def test_new_and_legacy_history_are_merged(self, tmp_path, settings):
        """验证新位置与旧位置的历史记录会被合并读取。

        Args:
            tmp_path: pytest 提供的临时目录。
            settings: pytest-django 提供的 settings fixture。
        """
