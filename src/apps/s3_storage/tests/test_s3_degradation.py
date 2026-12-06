"""S3 存储降级与回迁的单元测试。

覆盖：
- 本地后端：写入/读取/复制/删除/列目录 + 路径穿越/符号链接防护；
- 票据：签发/校验/篡改/过期/跨对象重用/大小上限；
- 状态机：三态转换、事件发布、缓存容错；
- 门面分流：未配置模式全本地、S3 失败降级重试本地、STS 拒绝；
- 回迁：migrate_pending 上传校验删本地、失败保留、登记自愈；
- 票据代理端点：GET/PUT、票据绑定、大小上限。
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
    """每个用例前清除 Redis 中的 S3 降级状态键，并快照还原 settings.S3。

    两个目的：
    1. 与 TDengine 降级状态同理：并发 dev server 在 S3 不可用时会持续置位，
       导致用例误走本地分支；
    2. pytest-django 的 ``settings`` fixture 只还原顶层属性、不还原可变 dict
       的内部项，用例里 ``settings.S3["ENDPOINT"] = ""`` 会跨测试泄漏，
       令后续 util/tests.py 的门面用例改道本地。这里显式快照/还原整份 dict。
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
    """隔离的本地存储根目录（临时目录），并固定测试 bucket。"""
    settings.S3["LOCAL_ROOT"] = str(tmp_path / "objectstore")
    settings.S3["BUCKET"] = TEST_BUCKET
    return Path(settings.S3["LOCAL_ROOT"])


class TestLocalBackend:
    """本地文件系统后端的读写与安全防护。"""

    def test_put_and_read_bytes(self, local_root):
        info = local_backend.put_bytes(TEST_BUCKET, TEST_KEY, b"hello", "text/plain")
        assert info.size == 5
        assert info.sha256 == hashlib.sha256(b"hello").hexdigest()
        assert local_backend.read_bytes(TEST_BUCKET, TEST_KEY) == b"hello"
        assert local_backend.exists(TEST_BUCKET, TEST_KEY)

    def test_put_file_streams(self, local_root, tmp_path):
        source = tmp_path / "src.bin"
        source.write_bytes(b"x" * 5000)
        info = local_backend.put_file(TEST_BUCKET, "tmp/src.bin", str(source))
        assert info.size == 5000
        assert local_backend.stat(TEST_BUCKET, "tmp/src.bin").size == 5000

    def test_read_missing_returns_none(self, local_root):
        assert local_backend.read_bytes(TEST_BUCKET, "tmp/missing.bin") is None
        assert local_backend.stat(TEST_BUCKET, "tmp/missing.bin") is None
        assert not local_backend.exists(TEST_BUCKET, "tmp/missing.bin")

    def test_read_bytes_over_limit_returns_none(self, local_root):
        local_backend.put_bytes(TEST_BUCKET, TEST_KEY, b"x" * 100)
        assert local_backend.read_bytes(TEST_BUCKET, TEST_KEY, max_bytes=10) is None

    def test_delete_removes_object(self, local_root):
        local_backend.put_bytes(TEST_BUCKET, TEST_KEY, b"data")
        assert local_backend.delete(TEST_BUCKET, TEST_KEY)
        assert not local_backend.exists(TEST_BUCKET, TEST_KEY)
        assert not local_backend.delete(TEST_BUCKET, TEST_KEY)

    def test_copy_within_bucket(self, local_root):
        local_backend.put_bytes(TEST_BUCKET, TEST_KEY, b"payload")
        assert local_backend.copy(TEST_BUCKET, TEST_KEY, "tmp/copy.bin")
        assert local_backend.read_bytes(TEST_BUCKET, "tmp/copy.bin") == b"payload"

    def test_delete_by_prefix(self, local_root):
        local_backend.put_bytes(TEST_BUCKET, "tmp/a/1.bin", b"1")
        local_backend.put_bytes(TEST_BUCKET, "tmp/a/2.bin", b"2")
        local_backend.put_bytes(TEST_BUCKET, "tmp/b/1.bin", b"3")
        assert local_backend.delete_by_prefix(TEST_BUCKET, "tmp/a")
        assert not local_backend.exists(TEST_BUCKET, "tmp/a/1.bin")
        assert local_backend.exists(TEST_BUCKET, "tmp/b/1.bin")

    def test_list_flat_and_recursive(self, local_root):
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
        assert local_backend.list_objects(TEST_BUCKET, "nope/") == []

    def test_path_traversal_rejected(self, local_root):
        for bad_key in ("../escape.txt", "tmp/../../escape.txt", "/absolute.txt"):
            with pytest.raises(local_backend.LocalStorageError):
                local_backend._resolve_object_path(TEST_BUCKET, bad_key)

    def test_path_traversal_in_prefix_rejected(self, local_root):
        with pytest.raises(local_backend.LocalStorageError):
            local_backend.delete_by_prefix(TEST_BUCKET, "../other-bucket")

    def test_bucket_name_validated(self, local_root):
        with pytest.raises(local_backend.LocalStorageError):
            local_backend._bucket_root("../evil")

    def test_symlink_escape_rejected(self, local_root, tmp_path):
        # 桶内符号链接指向桶外：resolve 后越界必须拒绝。
        outside = tmp_path / "outside.txt"
        outside.write_bytes(b"secret")
        bucket_root = local_backend._bucket_root(TEST_BUCKET)
        bucket_root.mkdir(parents=True, exist_ok=True)
        link = bucket_root / "link.txt"
        link.symlink_to(outside)
        with pytest.raises(local_backend.LocalStorageError):
            local_backend._resolve_object_path(TEST_BUCKET, "link.txt")

    def test_object_sha256(self, local_root):
        local_backend.put_bytes(TEST_BUCKET, TEST_KEY, b"digest-me")
        assert local_backend.object_sha256(TEST_BUCKET, TEST_KEY) == hashlib.sha256(b"digest-me").hexdigest()
        assert local_backend.object_sha256(TEST_BUCKET, "tmp/missing.bin") is None

    def test_iter_prefix_files(self, local_root):
        local_backend.put_bytes(TEST_BUCKET, "tmp/a.bin", b"a")
        local_backend.put_bytes(TEST_BUCKET, "tmp/b.bin", b"b")
        files = list(local_backend.iter_prefix_files(TEST_BUCKET, "tmp/"))
        assert len(files) == 2


class TestTickets:
    """票据签发与校验。"""

    def test_issue_and_verify_roundtrip(self):
        ticket = issue_ticket(op="get", bucket=TEST_BUCKET, key=TEST_KEY)
        parsed = verify_ticket(ticket)
        assert parsed.op == "get"
        assert parsed.bucket == TEST_BUCKET
        assert parsed.key == TEST_KEY
        assert parsed.max_size > 0

    def test_ticket_binds_bucket_and_key(self):
        ticket = issue_ticket(op="get", bucket=TEST_BUCKET, key="tmp/a.bin")
        parsed = verify_ticket(ticket)
        assert parsed.bucket == TEST_BUCKET
        assert parsed.key == "tmp/a.bin"

    def test_tampered_signature_rejected(self):
        ticket = issue_ticket(op="get", bucket=TEST_BUCKET, key=TEST_KEY)
        body, signature = ticket.split(".", 1)
        forged = f"{body}.{signature[:-4]}AAAA"
        with pytest.raises(TicketError):
            verify_ticket(forged)

    def test_tampered_payload_rejected(self):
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
        ticket = issue_ticket(op="get", bucket=TEST_BUCKET, key=TEST_KEY, expires=1)
        time.sleep(2.1)
        with pytest.raises(TicketError):
            verify_ticket(ticket)

    def test_ttl_over_limit_rejected(self):
        with pytest.raises(TicketError):
            issue_ticket(op="get", bucket=TEST_BUCKET, key=TEST_KEY, expires=MAX_TICKET_TTL + 1)

    def test_invalid_op_rejected(self):
        with pytest.raises(TicketError):
            issue_ticket(op="delete", bucket=TEST_BUCKET, key=TEST_KEY)

    def test_malformed_ticket_rejected(self):
        for bad in ("", "no-dot", "a.b.c", "only-one-part"):
            with pytest.raises(TicketError):
                verify_ticket(bad)

    def test_empty_binding_rejected(self):
        with pytest.raises(TicketError):
            issue_ticket(op="get", bucket="", key=TEST_KEY)


class TestStateMachine:
    """S3 运行模式三态。"""

    def test_local_only_when_unconfigured(self, settings):
        settings.S3["ENDPOINT"] = ""
        mode = state.current_mode()
        assert mode.mode == state.MODE_LOCAL_ONLY
        assert mode.use_local

    def test_ok_when_configured(self, settings):
        settings.S3["ENDPOINT"] = "s3.example.test:9000"
        mode = state.current_mode()
        assert mode.mode == state.MODE_OK
        assert not mode.use_local

    def test_degraded_after_mark(self, settings):
        settings.S3["ENDPOINT"] = "s3.example.test:9000"
        state.mark_degraded("probe failed")
        mode = state.current_mode()
        assert mode.mode == state.MODE_DEGRADED
        assert mode.use_local

    def test_mark_ok_restores(self, settings):
        settings.S3["ENDPOINT"] = "s3.example.test:9000"
        state.mark_degraded("x")
        state.mark_ok()
        assert state.current_mode().mode == state.MODE_OK

    def test_mark_degraded_publishes_once(self, settings):
        settings.S3["ENDPOINT"] = "s3.example.test:9000"
        with patch.object(state, "_publish_state_event") as publish:
            state.mark_degraded("first")
            state.mark_degraded("second")
        publish.assert_called_once()
        assert publish.call_args[0][0] == state.S3_EVENT_DEGRADED

    def test_mark_ok_publishes_recovered(self, settings):
        settings.S3["ENDPOINT"] = "s3.example.test:9000"
        with patch.object(state, "_publish_state_event") as publish:
            state.mark_degraded("first")
            state.mark_ok()
            state.mark_ok()
        assert publish.call_count == 2
        assert publish.call_args[0][0] == state.S3_EVENT_RECOVERED

    def test_cache_failure_degrades_to_not_degraded(self, settings):
        """缓存不可用（如隔离环境）时视为未降级，行为回退 S3 路径。"""
        settings.S3["ENDPOINT"] = "s3.example.test:9000"
        with patch("src.apps.s3_storage.state.cache") as mock_cache:
            mock_cache.get.side_effect = RuntimeError("cache down")
            assert state.current_mode().degraded is False


@pytest.mark.django_db
class TestFacadeRouting:
    """util.s3Utils 的分流行为。"""

    def test_unconfigured_writes_local(self, settings, local_root):
        settings.S3["ENDPOINT"] = ""
        from src.util import s3Utils

        assert s3Utils.upload_bytes_to_s3(b"payload", TEST_KEY)
        assert local_backend.read_bytes(TEST_BUCKET, TEST_KEY) == b"payload"
        assert s3Utils.file_exists_in_s3(TEST_KEY)
        # 纯本地模式不登记降级行。
        assert S3FallbackObject.objects.count() == 0

    def test_unconfigured_does_not_touch_s3(self, settings, local_root):
        settings.S3["ENDPOINT"] = ""
        from src.util import s3Utils

        with patch("src.util.s3Utils.get_s3_client") as mock_client:
            s3Utils.upload_bytes_to_s3(b"x", TEST_KEY)
            s3Utils.file_exists_in_s3(TEST_KEY)
            s3Utils.list_s3_objects("tmp/")
        mock_client.assert_not_called()

    def test_s3_failure_degrades_and_retries_local(self, settings, local_root):
        """已配置但 S3 连不上：标记降级并把数据补写本地。"""
        settings.S3["ENDPOINT"] = "s3.example.test:9000"
        from src.util import s3Utils

        with patch("src.util.s3Utils.get_s3_client", side_effect=ConnectionError("refused")), \
             patch("src.util.s3Utils.ensure_bucket_exists", side_effect=ConnectionError("refused")):
            ok = s3Utils.upload_bytes_to_s3(b"fallback-payload", TEST_KEY)
        assert ok
        assert state.current_mode().degraded
        assert local_backend.read_bytes(TEST_BUCKET, TEST_KEY) == b"fallback-payload"
        # 降级期写入登记回迁行。
        assert S3FallbackObject.objects.filter(object_key=TEST_KEY).exists()

    def test_s3_failure_marks_degraded_even_without_payload(self, settings, local_root):
        settings.S3["ENDPOINT"] = "s3.example.test:9000"
        from src.util import s3Utils

        with patch("src.util.s3Utils.get_s3_client", side_effect=ConnectionError("refused")):
            assert s3Utils.file_exists_in_s3(TEST_KEY) is False
        assert state.current_mode().degraded

    def test_presigned_url_becomes_ticket_in_local_mode(self, settings, local_root):
        settings.S3["ENDPOINT"] = ""
        from src.util import s3Utils

        url = s3Utils.get_presigned_url(TEST_KEY, expires=600)
        assert url and url.startswith("/api/s3/storage/object/") or url.startswith("http")
        ticket = url.rsplit("/", 1)[-1]
        parsed = verify_ticket(ticket)
        assert parsed.op == "get"
        assert parsed.key == TEST_KEY

    def test_presigned_put_url_becomes_ticket_in_local_mode(self, settings, local_root):
        settings.S3["ENDPOINT"] = ""
        from src.util import s3Utils

        url = s3Utils.get_presigned_put_url(TEST_KEY)
        ticket = url.rsplit("/", 1)[-1]
        parsed = verify_ticket(ticket)
        assert parsed.op == "put"
        assert parsed.key == TEST_KEY

    def test_sts_rejected_in_local_mode(self, settings, local_root):
        settings.S3["ENDPOINT"] = ""
        from src.util import s3Utils

        with pytest.raises(s3Utils.S3StorageUnavailable):
            s3Utils.get_s3_sts_credentials("{}")

    def test_object_info_in_local_mode(self, settings, local_root):
        settings.S3["ENDPOINT"] = ""
        from src.util import s3Utils

        s3Utils.upload_bytes_to_s3(b"12345", TEST_KEY)
        info = s3Utils.get_s3_object_info(TEST_KEY)
        assert info is not None
        assert info.size == 5
        assert s3Utils.get_s3_object_info("tmp/missing.bin") is None

    def test_copy_and_delete_in_local_mode(self, settings, local_root):
        settings.S3["ENDPOINT"] = ""
        from src.util import s3Utils

        s3Utils.upload_bytes_to_s3(b"data", TEST_KEY)
        assert s3Utils.copy_s3_object(TEST_KEY, "tmp/copy.bin")
        assert s3Utils.file_exists_in_s3("tmp/copy.bin")
        assert s3Utils.delete_file_from_s3(TEST_KEY)
        assert not s3Utils.file_exists_in_s3(TEST_KEY)

    def test_digest_in_local_mode(self, settings, local_root):
        settings.S3["ENDPOINT"] = ""
        from src.util import s3Utils

        s3Utils.upload_bytes_to_s3(b"digest", TEST_KEY)
        assert s3Utils.calculate_s3_object_sha256(TEST_KEY) == hashlib.sha256(b"digest").hexdigest()
        assert s3Utils.calculate_s3_object_sha256("tmp/missing.bin") is None

    def test_read_text_in_local_mode(self, settings, local_root):
        settings.S3["ENDPOINT"] = ""
        from src.util import s3Utils

        s3Utils.upload_bytes_to_s3(b"  text-object  ", TEST_KEY, "text/plain")
        assert s3Utils.read_s3_object_text(TEST_KEY) == "text-object"


@pytest.mark.django_db
class TestRecovery:
    """降级对象回迁。"""

    def _seed_local(self, local_root, key: str = TEST_KEY, data: bytes = b"payload") -> str:
        return local_backend.put_bytes(TEST_BUCKET, key, data).sha256

    def test_migrate_pending_uploads_and_deletes(self, settings, local_root):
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
        # 本地文件保留，等待下轮重试。
        assert local_backend.exists(TEST_BUCKET, TEST_KEY)

    def test_migrate_force_remote_when_s3_unavailable(self, settings, local_root):
        """P0 回归：回迁期间 S3 不可用时禁止把对象写回本地后删除。

        降级态下若 ``upload_stream_to_s3`` 分流到本地同一路径，随后校验
        通过并删本地，对象既不在 S3 也不在本地。回迁路径必须
        ``force_remote=True`` 且失败即保留。
        """
        settings.S3["ENDPOINT"] = "s3.example.test:9000"
        sha = self._seed_local(local_root)
        row = S3FallbackObject.objects.create(
            bucket=TEST_BUCKET, object_key=TEST_KEY, size=7, sha256=sha,
        )
        from src.apps.s3_storage import recovery

        # 运行期降级（S3 不可用）——入口复检即中止本轮，对象原样保留。
        state.mark_degraded("probe down")
        result = recovery.migrate_pending()
        assert result.migrated == 0
        row.refresh_from_db()
        assert row.status == S3FallbackObject.STATUS_PENDING
        # 本地对象仍在（没有被"上传回本地再删除"）。
        assert local_backend.exists(TEST_BUCKET, TEST_KEY)

    def test_migrate_aborts_when_degraded_midway(self, settings, local_root):
        """P0 回归：本轮回迁中再次降级时中止，保留剩余待迁对象。"""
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

        # 第一个对象回迁成功后立即再次降级 → 第二个对象应被保留。
        calls = {"n": 0}

        def _upload(*args, **kwargs):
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
        """从未尝试过回迁、本地文件就没了 → 数据可能已丢失，必须标 failed。

        旧实现把这种情况直接标成 MIGRATED 并计入"回迁成功"，会把数据丢失
        伪装成成功（``S3_LOCAL_ROOT`` 卷丢失时一轮清空全部积压）。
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
        """attempts>0 不再是"已上传"的证据：远端校验不通过就必须失败。

        旧实现用 ``attempts > 0`` 推断"上一轮已上传、只是状态没落库"，
        这会自毒：第一轮因"文件缺失"失败让 attempts+1，第二轮就被误判成
        已上传而标 migrated，把真实的数据丢失伪装成成功。
        新口径只认远端 sha 校验通过。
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
        """本地缺失但**远端校验通过** → 良性（上传后删遗留），标 migrated。"""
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
        """整个桶目录不存在（卷未挂载）→ 不得逐行标 migrated。

        这是最危险的场景：一次部署事故会让全部 pending 行同时命中
        "本地文件缺失"，若逐行标成功就等于静默清空整个降级积压。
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
        settings.S3["ENDPOINT"] = "s3.example.test:9000"
        local_backend.put_bytes(TEST_BUCKET, TEST_KEY, b"orphan")
        from src.apps.s3_storage import recovery
        result = recovery.reconcile_registrations()
        assert result["added"] == 1
        assert S3FallbackObject.objects.filter(object_key=TEST_KEY).exists()

    def test_reconcile_marks_missing_file_migrated_when_remote_matches(self, settings, local_root):
        """本地没了但远端校验通过 → 良性，标 migrated 并计入 removed。"""
        settings.S3["ENDPOINT"] = "s3.example.test:9000"
        digest = "a" * 64
        S3FallbackObject.objects.create(
            bucket=TEST_BUCKET, object_key="tmp/vanished.bin", size=1, sha256=digest,
        )
        from src.apps.s3_storage import recovery

        # 让桶目录存在（模拟"目录在、单个文件没了"），并让远端校验通过。
        (local_backend.local_root() / TEST_BUCKET).mkdir(parents=True, exist_ok=True)
        with patch('src.util.s3Utils.calculate_s3_object_sha256', return_value=digest):
            result = recovery.reconcile_registrations()

        assert result["removed"] == 1
        row = S3FallbackObject.objects.get()
        assert row.status == S3FallbackObject.STATUS_MIGRATED

    def test_reconcile_leaves_pending_when_remote_no_match(self, settings, local_root):
        """无法核验远端副本时，由回迁任务保留并重试待迁登记。"""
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
        """整桶目录不存在（卷未挂载）→ 不做任何批量标记。"""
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
        settings.S3["ENDPOINT"] = ""
        from src.apps.s3_storage import recovery

        assert recovery.run_recovery_job() == {"status": "local_only"}

    def test_recovery_job_probes_and_recovers(self, settings, local_root):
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
        settings.S3["ENDPOINT"] = "s3.example.test:9000"
        state.mark_degraded("down")
        from src.apps.s3_storage import recovery

        with patch("src.util.s3Utils.get_s3_client", side_effect=ConnectionError("refused")):
            result = recovery.run_recovery_job()
        assert result["status"] == "degraded"
        assert state.current_mode().degraded


@pytest.mark.django_db
class TestProxyEndpoint:
    """票据代理端点。"""

    def _ticket(self, op: str = "get", key: str = TEST_KEY) -> str:
        return issue_ticket(op=op, bucket=TEST_BUCKET, key=key)

    def test_download_streams_object(self, client, settings, local_root):
        settings.S3["ENDPOINT"] = ""
        local_backend.put_bytes(TEST_BUCKET, TEST_KEY, b"stream-me")
        response = client.get(f"/api/s3/storage/object/{self._ticket()}")
        assert response.status_code == 200
        body = b"".join(response.streaming_content)
        assert body == b"stream-me"

    def test_download_missing_object_404(self, client, settings, local_root):
        settings.S3["ENDPOINT"] = ""
        response = client.get(f"/api/s3/storage/object/{self._ticket(key='tmp/missing.bin')}")
        assert response.status_code == 404

    def test_download_invalid_ticket_403(self, client, settings, local_root):
        settings.S3["ENDPOINT"] = ""
        response = client.get("/api/s3/storage/object/forged-ticket-value")
        assert response.status_code == 403

    def test_download_rejects_put_ticket(self, client, settings, local_root):
        settings.S3["ENDPOINT"] = ""
        response = client.get(f"/api/s3/storage/object/{self._ticket(op='put')}")
        assert response.status_code == 403

    def test_upload_writes_local(self, client, settings, local_root):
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
        settings.S3["ENDPOINT"] = ""
        response = client.put(
            f"/api/s3/storage/object/{self._ticket(op='get')}",
            data=b"x",
            content_type="application/octet-stream",
        )
        assert response.status_code == 403

    def test_upload_invalid_ticket_403(self, client, settings, local_root):
        settings.S3["ENDPOINT"] = ""
        response = client.put(
            "/api/s3/storage/object/forged-ticket-value",
            data=b"x",
            content_type="application/octet-stream",
        )
        assert response.status_code == 403


class TestObjectRootHistory:
    """多次切换根目录与清缓存后，旧根的对象仍必须可读。

    审查者复现：只保留一条历史根且只存缓存时，A→B 能读 A 的对象，B→C
    之后读不到；单次切换后清空缓存也读不到，而原文件其实一直在盘上。
    """

    def _make_root(self, base: Path, name: str) -> Path:
        root = base / name
        root.mkdir(parents=True, exist_ok=True)
        return root

    def test_multiple_switches_keep_older_roots_readable(self, tmp_path, settings):
        from src.apps.s3_storage import local_backend

        root_a = self._make_root(tmp_path, "root-a")
        root_b = self._make_root(tmp_path, "root-b")
        root_c = self._make_root(tmp_path, "root-c")

        settings.S3["LOCAL_ROOT"] = str(root_a)
        settings.S3["BUCKET"] = TEST_BUCKET
        kwargs = {"bucket": TEST_BUCKET, "object_key": "keep/obj.txt"}
        local_backend.put_bytes(**kwargs, data=b"payload", content_type="text/plain")
        assert local_backend.read_bytes(**kwargs) == b"payload"

        # A → B
        local_backend.record_previous_root(str(root_a))
        settings.S3["LOCAL_ROOT"] = str(root_b)
        assert local_backend.read_bytes(**kwargs) == b"payload", "切换一次后读不到旧对象"

        # B → C：A 必须仍在历史里
        local_backend.record_previous_root(str(root_b))
        settings.S3["LOCAL_ROOT"] = str(root_c)
        assert local_backend.read_bytes(**kwargs) == b"payload", "多次切换后旧对象不可读"

    def test_history_survives_cache_clear(self, tmp_path, settings):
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
        cache.clear()  # 模拟容器重启/清缓存
        assert local_backend.read_bytes(**kwargs) == b"survives", "清缓存后旧对象不可读"

    def test_history_file_is_bounded_and_most_recent_first(self, tmp_path, settings):
        from src.apps.s3_storage import local_backend

        roots = [self._make_root(tmp_path, f"bounded-{index}") for index in range(8)]
        settings.S3["LOCAL_ROOT"] = str(roots[-1])
        settings.S3["BUCKET"] = TEST_BUCKET
        for root in roots[:-1]:
            local_backend.record_previous_root(str(root))

        history = local_backend._persisted_root_history()  # noqa: SLF001
        assert len(history) <= local_backend._ROOT_HISTORY_LIMIT  # noqa: SLF001
        # 最近记录的在前。
        assert history[0] == str(roots[-2])


class TestCrossParentRootHistory:
    """换父目录也必须保住历史；历史对象要能被删除（31-08 跨父 / 32-04）。

    审查者复现：历史写在"当前根的父目录"里，A→B→C 跨父目录时 A 不可读；
    且 delete 只看当前根，历史对象"读得到却删不掉"。
    """

    def _root(self, base: Path, parent: str, name: str) -> Path:
        root = base / parent / name
        root.mkdir(parents=True, exist_ok=True)
        return root

    def test_cross_parent_switch_keeps_old_object_readable(self, tmp_path, settings):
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
    """前缀删除：单对象失败不得中断整批（本轮自查发现）。"""

    def test_one_failure_does_not_block_others(self, tmp_path, settings):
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
            if object_key.endswith("b.txt"):
                raise local_backend.LocalStorageError("injected failure")
            return real_delete(bucket, object_key)

        with patch.object(local_backend, "delete", side_effect=failing_one):
            with pytest.raises(local_backend.LocalStorageError):
                local_backend.delete_by_prefix(TEST_BUCKET, "batch/")
        # 其余对象仍必须被删掉。
        assert local_backend.read_bytes(bucket=TEST_BUCKET, object_key="batch/a.txt") is None
        assert local_backend.read_bytes(bucket=TEST_BUCKET, object_key="batch/c.txt") is None

    def test_prefix_delete_removes_history_only_objects(self, tmp_path, settings):
        from src.apps.s3_storage import local_backend

        root_a = tmp_path / "pd-a"
        root_b = tmp_path / "pd-b"
        for path in (root_a, root_b):
            path.mkdir(parents=True, exist_ok=True)
        settings.S3["LOCAL_ROOT"] = str(root_a)
        settings.S3["BUCKET"] = TEST_BUCKET
        kwargs = {"bucket": TEST_BUCKET, "object_key": "histonly/obj.txt"}
        local_backend.put_bytes(**kwargs, data=b"old", content_type="text/plain")
        local_backend.record_previous_root(str(root_a))
        settings.S3["LOCAL_ROOT"] = str(root_b)

        assert local_backend.read_bytes(**kwargs) == b"old"
        assert local_backend.delete_by_prefix(TEST_BUCKET, "histonly/") is True
        assert local_backend.read_bytes(**kwargs) is None, "历史根独有对象未被前缀删除"


class TestLegacyRootHistoryUpgrade:
    """升级兼容：旧位置（当前根父目录）的历史文件必须仍被读取（33-03）。

    Codex 复现：旧版把历史写在 ``local_root().parent``，升级后新位置为空，
    旧根独有对象读不到（文件其实还在盘上）。
    """

    def test_legacy_history_file_is_read(self, tmp_path, settings):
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

        # 模拟旧版本：历史文件写在当前根的父目录（此时根是 B）。
        settings.S3["LOCAL_ROOT"] = str(root_b)
        legacy = root_b.parent / local_backend._ROOT_HISTORY_FILENAME  # noqa: SLF001
        legacy.write_text(json.dumps([str(root_a)]), encoding="utf-8")
        try:
            assert local_backend.read_bytes(**kwargs) == b"legacy", "旧位置历史未被读取"
        finally:
            legacy.unlink(missing_ok=True)

    def test_new_and_legacy_history_are_merged(self, tmp_path, settings):
        import json

        from src.apps.s3_storage import local_backend

        root_a = tmp_path / "merge-a"
        root_b = tmp_path / "merge-b"
        root_c = tmp_path / "merge-c"
        for path in (root_a, root_b, root_c):
            path.mkdir(parents=True, exist_ok=True)
        settings.S3["LOCAL_ROOT"] = str(root_c)
        settings.S3["BUCKET"] = TEST_BUCKET
        legacy = root_c.parent / local_backend._ROOT_HISTORY_FILENAME  # noqa: SLF001
        legacy.write_text(json.dumps([str(root_a)]), encoding="utf-8")
        local_backend.record_previous_root(str(root_b))
        try:
            history = local_backend._persisted_root_history()  # noqa: SLF001
            assert str(root_b) in history and str(root_a) in history, history
        finally:
            legacy.unlink(missing_ok=True)
