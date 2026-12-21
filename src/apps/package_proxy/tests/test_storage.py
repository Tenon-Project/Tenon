"""T07 catalog / storage / leases 验收：文件发布、并发与恢复。

任务单点名场景：双请求同文件只发布一次、Redis 丢失不卡死、
上传中断不暴露半成品、旧代次回写被拒、S3 已写但发布失败可收敛、
数据库唯一约束防重复发布。
"""

from __future__ import annotations

from datetime import timedelta
from unittest import mock

from django.core.cache import cache
from django.test import TestCase
from django.utils import timezone

from src.apps.package_proxy.models import (
    Artifact,
    DownloadAttempt,
    ProjectSnapshot,
    SourceGroup,
)
from src.apps.package_proxy.services import catalog, leases, storage
from src.apps.package_proxy.services.catalog import CatalogError
from src.apps.package_proxy.services.storage import StorageError


def _group(group_id: str = "g1") -> SourceGroup:
    """构造启用源组。"""
    return SourceGroup.objects.create(
        group_id=group_id, name=group_id, index_hosts=[], file_hosts=[]
    )


def _artifact(group: SourceGroup | None = None, name: str = "demo-1.0-py3-none-any.whl") -> Artifact:
    """构造 missing 态文件登记。"""
    group = group or _group()
    snapshot = catalog.ensure_snapshot(group, "demo")
    return catalog.ensure_artifact(snapshot, kind=Artifact.KIND_WHEEL, original_filename=name)


class CatalogClaimTests(TestCase):
    """申领互斥与状态机。"""

    def test_claim_transitions_to_fetching_with_generation(self) -> None:
        """申领把 missing → fetching 且代次递增。"""
        artifact = _artifact()
        claim = catalog.claim_download(artifact, holder="worker-1")
        self.assertIsNotNone(claim)
        self.assertEqual(claim.generation, 1)
        artifact.refresh_from_db()
        self.assertEqual(artifact.status, Artifact.STATUS_FETCHING)

    def test_second_claimer_rejected_while_active(self) -> None:
        """活跃租约期内第二个申领者被拒（双请求去重）。"""
        artifact = _artifact()
        first = catalog.claim_download(artifact, holder="w1")
        self.assertIsNotNone(first)
        leases.refresh_attempt_lease(first.attempt)
        second = catalog.claim_download(artifact, holder="w2")
        self.assertIsNone(second)

    def test_ready_artifact_short_circuits(self) -> None:
        """ready 文件直接返回 already_ready，不重复申领。"""
        artifact = _artifact()
        claim = catalog.claim_download(artifact, holder="w1")
        catalog.publish_artifact(
            artifact,
            generation=claim.generation,
            object_key="pip-cache/g1/demo/x.whl",
            sha256="a" * 64,
            size_bytes=10,
        )
        again = catalog.claim_download(artifact, holder="w2")
        self.assertIsNotNone(again)
        self.assertTrue(again.already_ready)
        artifact.refresh_from_db()
        self.assertEqual(artifact.download_generation, 1)

    def test_expired_lease_allows_takeover(self) -> None:
        """租约过期（或 Redis 丢失）后新一代次接管，不永久卡死。"""
        artifact = _artifact()
        first = catalog.claim_download(artifact, holder="w1")
        self.assertIsNotNone(first)
        # Redis 清空 + 申领时间拨过租约窗
        cache.clear()
        DownloadAttempt.objects.filter(pk=first.attempt.pk).update(
            claimed_at=timezone.now() - timedelta(seconds=leases.ATTEMPT_LEASE_SECONDS + 10)
        )
        takeover = catalog.claim_download(artifact, holder="w2")
        self.assertIsNotNone(takeover)
        self.assertEqual(takeover.generation, 2)

    def test_attempt_unique_constraint_blocks_double_claim(self) -> None:
        """同文件同代次唯一约束防重复申领（持久互斥）。"""
        artifact = _artifact()
        claim = catalog.claim_download(artifact, holder="w1")
        with self.assertRaises(Exception):
            DownloadAttempt.objects.create(
                artifact=artifact, generation=claim.generation, holder="cheat"
            )


class CatalogPublishTests(TestCase):
    """条件发布与旧代次保护。"""

    def test_publish_marks_ready_with_facts(self) -> None:
        """发布写回对象键、摘要、大小与 ready。"""
        artifact = _artifact()
        claim = catalog.claim_download(artifact, holder="w1")
        ok = catalog.publish_artifact(
            artifact, generation=claim.generation,
            object_key="pip-cache/g1/demo/x.whl", sha256="a" * 64, size_bytes=42,
        )
        self.assertTrue(ok)
        artifact.refresh_from_db()
        self.assertEqual(artifact.status, Artifact.STATUS_READY)
        self.assertEqual(artifact.sha256, "a" * 64)
        self.assertEqual(artifact.size_bytes, 42)
        attempt = DownloadAttempt.objects.get(pk=claim.attempt.pk)
        self.assertEqual(attempt.result, DownloadAttempt.RESULT_SUCCEEDED)

    def test_stale_generation_cannot_overwrite(self) -> None:
        """旧持有者不能覆盖新结果（旧代次回写被拒）。"""
        artifact = _artifact()
        first = catalog.claim_download(artifact, holder="w1")
        # 租约过期，新一代次接管并发布
        cache.clear()
        DownloadAttempt.objects.filter(pk=first.attempt.pk).update(
            claimed_at=timezone.now() - timedelta(seconds=leases.ATTEMPT_LEASE_SECONDS + 10)
        )
        takeover = catalog.claim_download(artifact, holder="w2")
        catalog.publish_artifact(
            artifact, generation=takeover.generation,
            object_key="pip-cache/g1/demo/new.whl", sha256="b" * 64, size_bytes=7,
        )
        # 旧持有者带着陈旧代次回写：必须被拒
        stale_ok = catalog.publish_artifact(
            artifact, generation=first.generation,
            object_key="pip-cache/g1/demo/old.whl", sha256="c" * 64, size_bytes=999,
        )
        self.assertFalse(stale_ok)
        artifact.refresh_from_db()
        self.assertEqual(artifact.object_key, "pip-cache/g1/demo/new.whl")
        self.assertEqual(artifact.sha256, "b" * 64)

    def test_failed_attempt_reverts_to_missing(self) -> None:
        """失败尝试回落 missing，可重新申领。"""
        artifact = _artifact()
        claim = catalog.claim_download(artifact, holder="w1")
        catalog.fail_attempt(artifact, generation=claim.generation, reason="boom")
        artifact.refresh_from_db()
        self.assertEqual(artifact.status, Artifact.STATUS_MISSING)
        retry = catalog.claim_download(artifact, holder="w2")
        self.assertIsNotNone(retry)


class StorageObjectKeyTests(TestCase):
    """对象键隔离与身份。"""

    def test_object_keys_grouped_by_scope(self) -> None:
        """正式与临时对象键都按授权域前缀隔离。"""
        group_a = _group("group-a")
        artifact_a = _artifact(group_a, "x-1.0.whl")
        self.assertTrue(artifact_object_key_of(artifact_a).startswith("pip-cache/group-a/demo/"))
        self.assertTrue(
            storage.temp_object_key(artifact_a, generation=1).startswith(
                "pip-cache/.staging/group-a/demo/"
            )
        )

    def test_sha256_of(self) -> None:
        """摘要计算正确。"""
        self.assertEqual(storage.sha256_of(b""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")


class StoragePublishBytesTests(TestCase):
    """publish_bytes 与 S3 的交互（mock 客户端）。"""

    def test_digest_mismatch_rejected_before_write(self) -> None:
        """期望摘要不符在写 S3 前拒绝。"""
        artifact = _artifact()
        claim = catalog.claim_download(artifact, holder="w1")
        with self.assertRaises(StorageError):
            storage.publish_bytes(
                artifact, generation=claim.generation, data=b"payload",
                expected_sha256="f" * 64,
            )

    def test_s3_unavailable_explicit_error(self) -> None:
        """S3 不可用（本地降级态）显式报错，不静默落本地。"""
        from src.util.s3Utils import S3StorageUnavailable

        artifact = _artifact()
        claim = catalog.claim_download(artifact, holder="w1")
        with mock.patch("src.util.s3Utils.get_s3_client", side_effect=S3StorageUnavailable("degraded")):
            with self.assertRaises(StorageError):
                storage.publish_bytes(
                    artifact, generation=claim.generation, data=b"payload",
                )

    def test_successful_publish_via_staging(self) -> None:
        """正常路径：临时对象 → 复制正式 → 条件发布 ready。"""
        artifact = _artifact()
        claim = catalog.claim_download(artifact, holder="w1")
        fake_client = mock.MagicMock()
        with mock.patch("src.util.s3Utils.get_s3_client", return_value=fake_client), \
                mock.patch("src.util.s3Utils.get_s3_bucket", return_value="bucket"):
            ok = storage.publish_bytes(artifact, generation=claim.generation, data=b"payload")
        self.assertTrue(ok)
        artifact.refresh_from_db()
        self.assertEqual(artifact.status, Artifact.STATUS_READY)
        self.assertEqual(artifact.size_bytes, 7)
        # 先写临时键，再以 CopySource 对象复制正式键（Minio SDK 契约）
        put_keys = [c.args[1] for c in fake_client.put_object.call_args_list]
        copy_sources = [c.args[2] for c in fake_client.copy_object.call_args_list]
        self.assertTrue(any(".staging/" in k for k in put_keys))
        self.assertTrue(any(".staging/" in str(getattr(s, "object_name", "")) for s in copy_sources))

    def test_publish_failure_cleans_staging(self) -> None:
        """S3 写入中途失败：临时对象被清理，不暴露半成品。"""
        artifact = _artifact()
        claim = catalog.claim_download(artifact, holder="w1")
        fake_client = mock.MagicMock()
        fake_client.copy_object.side_effect = RuntimeError("copy boom")
        with mock.patch("src.util.s3Utils.get_s3_client", return_value=fake_client), \
                mock.patch("src.util.s3Utils.get_s3_bucket", return_value="bucket"):
            with self.assertRaises(StorageError):
                storage.publish_bytes(artifact, generation=claim.generation, data=b"payload")
        removed_keys = [c.args[1] for c in fake_client.remove_object.call_args_list]
        self.assertTrue(any(".staging/" in k for k in removed_keys))
        artifact.refresh_from_db()
        self.assertEqual(artifact.status, Artifact.STATUS_FETCHING)


class LeaseWindowTests(TestCase):
    """租约窗口兜底（Redis 丢失）。"""

    def test_lease_lost_falls_back_to_time_window(self) -> None:
        """Redis 清空后按 claimed_at 窗口判死，不卡死。"""
        artifact = _artifact()
        claim = catalog.claim_download(artifact, holder="w1")
        leases.refresh_attempt_lease(claim.attempt)
        # 租约在：活跃
        self.assertFalse(leases.attempt_expired(claim.attempt))
        cache.clear()
        # 无租约但申领未超时：仍算活跃（短窗口容忍）
        self.assertFalse(leases.attempt_expired(claim.attempt))
        # 超窗：判死
        DownloadAttempt.objects.filter(pk=claim.attempt.pk).update(
            claimed_at=timezone.now() - timedelta(seconds=leases.ATTEMPT_LEASE_SECONDS + 1)
        )
        claim.attempt.refresh_from_db()
        self.assertTrue(leases.attempt_expired(claim.attempt))


def artifact_object_key_of(artifact: Artifact) -> str:
    """测试侧直接引用 storage 的键构造。"""
    return storage.artifact_object_key(artifact)
