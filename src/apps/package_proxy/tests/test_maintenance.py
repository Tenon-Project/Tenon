"""T11 清理、锁定与恢复验收。

任务单点名场景：模拟满额、并发加锁、删除失败、只剩锁定文件、
在线流量仍可回源、预热提示容量不足、重复调度不重复清理。
"""

from __future__ import annotations

from datetime import timedelta
from unittest import mock

from django.test import TestCase
from django.utils import timezone

from src.apps.package_proxy.models import (
    Artifact,
    ArtifactLock,
    CachePolicy,
    PreheatJob,
    ProjectSnapshot,
    SourceGroup,
)
from src.apps.package_proxy.services import catalog, locks, maintenance, preheats
from src.apps.package_proxy.services.locks import LockError
from src.apps.package_proxy.services.maintenance import CapacityError


def _group() -> SourceGroup:
    """取或建启用源组（同测试内幂等）。"""
    existing = SourceGroup.objects.filter(group_id="g1").first()
    if existing is not None:
        return existing
    return SourceGroup.objects.create(group_id="g1", name="g1", index_hosts=[], file_hosts=[])


def _ready_artifact(
    group: SourceGroup | None = None,
    name: str = "x-1.0.whl",
    size: int = 100,
    accessed_days_ago: int = 0,
) -> Artifact:
    """构造 ready 态文件（带最近访问时间）。"""
    group = group or _group()
    snapshot = catalog.ensure_snapshot(group, "demo")
    artifact = catalog.ensure_artifact(snapshot, kind=Artifact.KIND_WHEEL, original_filename=name)
    Artifact.objects.filter(pk=artifact.pk).update(
        status=Artifact.STATUS_READY,
        object_key=f"pip-cache/g1/demo/{name}",
        size_bytes=size,
        sha256="a" * 64,
        last_accessed_at=timezone.now() - timedelta(days=accessed_days_ago),
    )
    artifact.refresh_from_db()
    return artifact


class LockTests(TestCase):
    """锁定语义。"""

    def test_lock_idempotent_same_holder(self) -> None:
        """同主体同资源加锁幂等。"""
        artifact = _ready_artifact(name="lock-1.whl")
        first = locks.lock_artifact(artifact, holder_kind="admin", holder_id="u1")
        second = locks.lock_artifact(artifact, holder_kind="admin", holder_id="u1")
        self.assertEqual(first.pk, second.pk)
        self.assertEqual(ArtifactLock.objects.count(), 1)

    def test_multiple_holders_allowed(self) -> None:
        """多主体可各持一锁；释放自己的不影响他人。"""
        artifact = _ready_artifact(name="lock-2.whl")
        locks.lock_artifact(artifact, holder_kind="admin", holder_id="u1")
        locks.lock_artifact(artifact, holder_kind="plugin", holder_id="training")
        self.assertEqual(ArtifactLock.objects.filter(artifact=artifact).count(), 2)
        with self.assertRaises(locks.LockError):
            locks.unlock_artifact(artifact, holder_kind="admin", holder_id="u1")
        self.assertTrue(locks.unlock_artifact(artifact, holder_kind="plugin", holder_id="training"))
        self.assertEqual(ArtifactLock.objects.filter(artifact=artifact).count(), 1)

    def test_plugin_reinstall_restores_only_own_locks_and_purge_forgets(self):
        from src.apps.plugin.models import Plugin
        from src.apps.plugin.core.manager import plugin_manager

        artifact = _ready_artifact()
        first = Plugin.objects.create(name="owner-one", version="1")
        Plugin.objects.create(name="owner-two", version="1")
        for owner in ("owner-one", "owner-one:preheat:abc", "owner-two"):
            locks.lock_artifact(artifact, holder_kind="plugin", holder_id=owner)
        first.delete()
        self.assertEqual(list(artifact.locks.values_list("holder_id", flat=True)), ["owner-two"])
        self.assertEqual(artifact.plugin_lock_intents.count(), 2)
        again = Plugin.objects.create(name="owner-one", version="2")
        self.assertEqual(artifact.locks.count(), 3)
        self.assertFalse(artifact.plugin_lock_intents.exists())
        with mock.patch.object(plugin_manager, "_collect_plugin_database_tables", return_value=[]):
            plugin_manager._delete_plugin_database_tables(again.name, again)
        again.delete()
        Plugin.objects.create(name="owner-one", version="3")
        self.assertEqual(list(artifact.locks.values_list("holder_id", flat=True)), ["owner-two"])

    def test_evicted_plugin_file_only_restores_on_use(self):
        from src.apps.plugin.models import Plugin
        from src.apps.package_proxy.models import PreheatJob
        from src.apps.package_proxy.services.preheat_files import preheat_files

        _over_capacity()
        artifact = _ready_artifact()
        artifact.source_url = "https://source.example/demo.whl"
        artifact.save(update_fields=["source_url"])
        plugin = Plugin.objects.create(name="owner", version="1")
        job = PreheatJob.objects.create(requested_by="plugin:owner", plugin_id="owner",
            status="succeeded", idempotency_key="owner:1", requirements_text="demo==1.0")
        job.items.create(artifact=artifact, filename=artifact.original_filename, canonical_name="demo",
                         result="succeeded")
        locked = preheat_files(job, "lock")
        plugin.delete()
        with mock.patch.object(maintenance.storage, "delete_artifact_object", return_value=True):
            self.assertEqual(maintenance.run_lru_cleanup().evicted, 1)
        with mock.patch("src.apps.workers.task_queue.TaskQueue.enqueue") as enqueue:
            with self.captureOnCommitCallbacks(execute=True):
                Plugin.objects.create(name="owner", version="2")
            self.assertFalse(artifact.locks.exists())
            self.assertFalse(artifact.attempts.exists())
            enqueue.assert_not_called()
            with self.captureOnCommitCallbacks(execute=True):
                for _ in range(2):
                    self.assertEqual(preheat_files(job, "sign")["status"], "restoring")
            enqueue.assert_called_once()
        attempt = artifact.attempts.get()
        artifact.refresh_from_db()
        catalog.publish_artifact(artifact, generation=attempt.generation, object_key="pip-cache/a.whl",
                                 sha256="a" * 64, size_bytes=100)
        self.assertEqual(artifact.locks.count(), 1)
        with mock.patch("src.util.s3Utils.get_presigned_url", return_value="https://objects.test/file"):
            self.assertEqual(preheat_files(job, "sign")["sha256"], locked["sha256"])

    def test_failed_uninstall_transaction_restores_locks(self):
        from django.db import transaction
        from src.apps.plugin.models import Plugin

        artifact = _ready_artifact()
        plugin = Plugin.objects.create(name="owner", version="1")
        locks.lock_artifact(artifact, holder_kind="plugin", holder_id=plugin.name)
        with self.assertRaises(RuntimeError), transaction.atomic():
            plugin.delete()
            raise RuntimeError("rollback")
        self.assertEqual(artifact.locks.count(), 1)
        self.assertFalse(artifact.plugin_lock_intents.exists())

    def test_cannot_unlock_others(self) -> None:
        """越权解除他人锁拒绝。"""
        artifact = _ready_artifact(name="lock-3.whl")
        locks.lock_artifact(artifact, holder_kind="plugin", holder_id="owner-plugin")
        with self.assertRaises(LockError):
            locks.unlock_artifact(artifact, holder_kind="admin", holder_id="attacker")
        self.assertEqual(ArtifactLock.objects.filter(artifact=artifact).count(), 1)

    def test_concurrent_lock_converges(self) -> None:
        """并发同主体加锁收敛为一把（唯一约束）。"""
        artifact = _ready_artifact(name="lock-4.whl")
        from django.db import IntegrityError, transaction

        lock_a = locks.lock_artifact(artifact, holder_kind="admin", holder_id="u1")
        try:
            with transaction.atomic():
                ArtifactLock.objects.create(
                    artifact=artifact, holder_kind="admin", holder_id="u1"
                )
        except IntegrityError:
            pass  # 预期：唯一约束拦截
        self.assertEqual(ArtifactLock.objects.count(), 1)
        self.assertIsNotNone(lock_a)


def _over_capacity() -> None:
    """把容量上限压到当前用量之下，触发清理前提。"""
    policy = CachePolicy.load()
    policy.max_cache_bytes = 1
    policy.save()


class LRUCleanupTests(TestCase):
    """LRU 清理语义。"""

    def test_evicts_oldest_first(self) -> None:
        """超容量时最久未使用的先清；腾够即止较新的保留。"""
        old = _ready_artifact(name="old.whl", size=300, accessed_days_ago=30)
        new = _ready_artifact(name="new.whl", size=100, accessed_days_ago=0)
        policy = CachePolicy.load()
        policy.max_cache_bytes = 150  # 超出 250：清 old(300) 即满足
        policy.save()
        with mock.patch.object(maintenance.storage, "delete_artifact_object", return_value=True):
            outcome = maintenance.run_lru_cleanup()
        self.assertEqual(outcome.evicted, 1)
        self.assertFalse(Artifact.objects.filter(pk=old.pk).exists())
        self.assertTrue(Artifact.objects.filter(pk=new.pk).exists())

    def test_no_cleanup_within_capacity(self) -> None:
        """未超容量：巡检零清理（重复调度不重复清理）。"""
        policy = CachePolicy.load()
        policy.max_cache_bytes = 10**9
        policy.save()
        _ready_artifact(name="kept.whl", accessed_days_ago=30)
        with mock.patch.object(maintenance.storage, "delete_artifact_object", return_value=True):
            outcome = maintenance.run_lru_cleanup()
        self.assertEqual(outcome.evicted, 0)
        self.assertEqual(Artifact.objects.filter(status=Artifact.STATUS_READY).count(), 1)

    def test_locked_artifacts_skipped(self) -> None:
        """锁定文件不被清理。"""
        _over_capacity()
        artifact = _ready_artifact(name="locked.whl")
        locks.lock_artifact(artifact, holder_kind="admin", holder_id="u1")
        with mock.patch.object(maintenance.storage, "delete_artifact_object", return_value=True):
            outcome = maintenance.run_lru_cleanup()
        self.assertEqual(outcome.locked_skipped, 1)
        self.assertEqual(outcome.evicted, 0)
        self.assertTrue(Artifact.objects.filter(pk=artifact.pk).exists())

    def test_protected_window_does_not_hide_reclaimable_objects(self) -> None:
        old = [_ready_artifact(name=f"locked-{i}.whl", accessed_days_ago=10) for i in range(8)]
        ArtifactLock.objects.bulk_create([
            ArtifactLock(artifact=item, holder_kind="admin", holder_id="u1") for item in old[:4]
        ])
        Artifact.objects.filter(pk__in=[item.pk for item in old[4:]]).update(
            read_until=timezone.now() + timedelta(minutes=5)
        )
        free = _ready_artifact(name="free.whl", size=100)
        with mock.patch.object(maintenance, "CLEANUP_BATCH_SIZE", 2), \
             mock.patch.object(maintenance.storage, "delete_artifact_object") as delete:
            outcome = maintenance.run_lru_cleanup(target_free_bytes=100)
        self.assertEqual(outcome.locked_skipped, 4)
        self.assertEqual(outcome.active_skipped, 4)
        self.assertEqual(outcome.evicted, 1)
        self.assertFalse(outcome.budget_exhausted)
        delete.assert_called_once_with(free)
        self.assertEqual(Artifact.objects.filter(pk__in=[item.pk for item in old]).count(), 8)

    def test_cleanup_rechecks_new_reader_before_object_delete(self) -> None:
        artifact = _ready_artifact(name="race-reader.whl")
        def new_reader(batch):
            Artifact.objects.filter(pk=artifact.pk).update(read_until=timezone.now() + timedelta(minutes=5))
            return set()
        with mock.patch.object(maintenance, "_locked_candidates", side_effect=new_reader), \
             mock.patch.object(maintenance.storage, "delete_artifact_object") as delete:
            outcome = maintenance.run_lru_cleanup(target_free_bytes=1)
        self.assertEqual(outcome.active_skipped, 1)
        self.assertEqual(outcome.evicted, 0)
        delete.assert_not_called()

    def test_eligible_batch_budget_is_explicit(self) -> None:
        for i in range(4):
            _ready_artifact(name=f"eligible-{i}.whl", size=100)
        with mock.patch.object(maintenance, "CLEANUP_BATCH_SIZE", 2), \
             mock.patch.object(maintenance.storage, "delete_artifact_object"):
            outcome = maintenance.run_lru_cleanup(target_free_bytes=400)
        self.assertEqual(outcome.evicted, 2)
        self.assertTrue(outcome.budget_exhausted)
        self.assertEqual(Artifact.objects.filter(status=Artifact.STATUS_READY).count(), 2)

    def test_fetching_artifacts_skipped(self) -> None:
        """下载中的文件不清（在用引用）。"""
        _over_capacity()
        artifact = _ready_artifact(name="busy.whl")
        Artifact.objects.filter(pk=artifact.pk).update(status=Artifact.STATUS_FETCHING)
        with mock.patch.object(maintenance.storage, "delete_artifact_object", return_value=True):
            outcome = maintenance.run_lru_cleanup()
        self.assertEqual(outcome.evicted, 0)
        self.assertTrue(Artifact.objects.filter(pk=artifact.pk).exists())

    def test_cleanup_rechecks_new_lock_before_object_delete(self) -> None:
        """候选选定后新加的锁必须阻止对象删除。"""
        _over_capacity()
        artifact = _ready_artifact(name="race-lock.whl")
        def lock_during_scan(batch):
            """桩函数：扫描期间为候选加锁并返回过期的旧检查结果。"""
            locks.lock_artifact(batch[0], holder_kind="admin", holder_id="race-user")
            return set()  # stale result of the initial check
        with mock.patch.object(maintenance, "_locked_candidates", side_effect=lock_during_scan), \
             mock.patch.object(maintenance.storage, "delete_artifact_object") as delete:
            outcome = maintenance.run_lru_cleanup()
        self.assertEqual(outcome.locked_skipped, 1)
        self.assertEqual(outcome.evicted, 0)
        delete.assert_not_called()
        artifact.refresh_from_db()
        self.assertEqual(artifact.status, Artifact.STATUS_READY)

    def test_cleanup_rechecks_download_generation_before_object_delete(self) -> None:
        """候选选定后下载代数变化时按在用引用跳过删除。"""
        _over_capacity()
        artifact = _ready_artifact(name="race-generation.whl")
        def generation_changed(batch):
            """桩函数：扫描期间递增下载代数并返回过期的旧检查结果。"""
            Artifact.objects.filter(pk=batch[0].pk).update(download_generation=batch[0].download_generation + 1)
            return set()
        with mock.patch.object(maintenance, "_locked_candidates", side_effect=generation_changed), \
             mock.patch.object(maintenance.storage, "delete_artifact_object") as delete:
            outcome = maintenance.run_lru_cleanup()
        self.assertEqual(outcome.active_skipped, 1)
        self.assertEqual(outcome.evicted, 0)
        delete.assert_not_called()
        artifact.refresh_from_db()
        self.assertEqual(artifact.status, Artifact.STATUS_READY)

    def test_cleanup_idempotent_rerun(self) -> None:
        """重复调度不重复清理：已删对象不再计。"""
        _over_capacity()
        _ready_artifact(name="gone.whl", accessed_days_ago=10)
        with mock.patch.object(maintenance.storage, "delete_artifact_object", return_value=True):
            first = maintenance.run_lru_cleanup()
            second = maintenance.run_lru_cleanup()
        self.assertEqual(first.evicted, 1)
        self.assertEqual(second.evicted, 0)

    def test_target_free_bytes_stops_early(self) -> None:
        """按目标腾空间提前停止，不多删。"""
        for i in range(3):
            _ready_artifact(name=f"f{i}.whl", size=100, accessed_days_ago=10 - i)
        with mock.patch.object(maintenance.storage, "delete_artifact_object", return_value=True):
            outcome = maintenance.run_lru_cleanup(target_free_bytes=150)
        self.assertLessEqual(outcome.evicted, 2)
        self.assertGreaterEqual(outcome.freed_bytes, 150)


class CapacityTests(TestCase):
    """容量判定语义。"""

    def test_capacity_ok_within_limit(self) -> None:
        """未超上限时容量判定通过。"""
        policy = CachePolicy.load()
        policy.max_cache_bytes = 1000
        policy.save()
        _ready_artifact(size=400)
        maintenance.ensure_capacity_for(100)  # 不抛错

    def test_capacity_error_after_cleanup_still_insufficient(self) -> None:
        """清理后仍不足：预热明确报错（只剩锁定文件场景）。"""
        policy = CachePolicy.load()
        policy.max_cache_bytes = 500
        policy.save()
        locked = _ready_artifact(name="locked-big.whl", size=400)
        locks.lock_artifact(locked, holder_kind="admin", holder_id="u1")
        with mock.patch.object(maintenance.storage, "delete_artifact_object", return_value=True):
            with self.assertRaises(CapacityError) as ctx:
                maintenance.ensure_capacity_for(400)
        self.assertIn("容量不足", str(ctx.exception))

    def test_capacity_error_cleared_by_cleanup(self) -> None:
        """清出足够空间后判定通过。"""
        policy = CachePolicy.load()
        policy.max_cache_bytes = 500
        policy.save()
        _ready_artifact(name="evict-me.whl", size=400, accessed_days_ago=20)
        with mock.patch.object(maintenance.storage, "delete_artifact_object", return_value=True):
            maintenance.ensure_capacity_for(300)  # 清掉旧对象后容纳

    def test_capacity_disabled_when_unconfigured(self) -> None:
        """上限为 0（未配置）时不启用容量判定。"""
        policy = CachePolicy.load()
        policy.max_cache_bytes = 0
        policy.save()
        _ready_artifact(size=10**9)
        maintenance.ensure_capacity_for(10**9)  # 不抛错

    def test_usage_bytes_counts_ready_only(self) -> None:
        """用量只计 ready 态。"""
        policy = CachePolicy.load()
        policy.max_cache_bytes = 10**12
        policy.save()
        _ready_artifact(name="counted.whl", size=100)
        fetching = _ready_artifact(name="not-counted.whl", size=999)
        Artifact.objects.filter(pk=fetching.pk).update(status=Artifact.STATUS_FETCHING)
        self.assertEqual(maintenance.current_usage_bytes(), 100)


class BlockedAlertTests(TestCase):
    """容量阻塞预热告警判定。"""

    def test_no_jobs_not_blocked(self) -> None:
        """无预热任务时不报阻塞。"""
        CachePolicy.load()
        self.assertFalse(maintenance.preheats_blocked_on_capacity())

    def test_blocked_when_over_capacity_with_jobs(self) -> None:
        """超容量且有排队任务时报阻塞（告警依据）。"""
        policy = CachePolicy.load()
        policy.max_cache_bytes = 100
        policy.save()
        _ready_artifact(size=400)
        group = _group()
        preheats.create_preheat_job(
            requested_by="a", requirements_text="requests==1.0\n",
            idempotency_key="blocked-1", group_id=group.group_id,
        )
        self.assertTrue(maintenance.preheats_blocked_on_capacity())
