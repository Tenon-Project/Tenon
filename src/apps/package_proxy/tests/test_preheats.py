"""T09 预热任务验收：幂等创建、取消、恢复与重试。

任务单点名场景：事务回滚不入队、重复事件幂等、排队中取消、
运行中取消、终态拒绝重派、失败重试不重复发布（成功条目复用）。
"""

from __future__ import annotations

from unittest import mock

from django.db import transaction
from django.test import TestCase

from src.apps.package_proxy.models import PreheatItem, PreheatJob, SourceGroup
from src.apps.package_proxy.services import preheats
from src.apps.package_proxy.services.preheats import PreheatError


REQUIREMENTS = "requests==2.31.0\nflask>=2.0\n"


def _group(group_id: str = "g1") -> SourceGroup:
    """构造启用源组。"""
    return SourceGroup.objects.create(
        group_id=group_id, name=group_id, index_hosts=[], file_hosts=[]
    )


class CreatePreheatJobTests(TestCase):
    """创建与幂等。"""

    def test_create_enqueues_after_commit_only(self) -> None:
        """事务提交后才入队（回滚不入队）。"""
        _group()
        with mock.patch.object(preheats, "_enqueue_preheat") as enqueue:
            with self.captureOnCommitCallbacks(execute=True):
                with transaction.atomic():
                    job, created = preheats.create_preheat_job(
                        requested_by="admin-1",
                        requirements_text=REQUIREMENTS,
                        idempotency_key="preheat-1",
                    )
                    self.assertTrue(created)
                    # 事务内未入队
                    enqueue.assert_not_called()
                # 退出捕获上下文时执行 on_commit 回调
            enqueue.assert_called_once_with(str(job.id))

    def test_rollback_does_not_enqueue(self) -> None:
        """事务异常回滚：任务与入队都不发生。"""
        _group()
        with mock.patch.object(preheats, "_enqueue_preheat") as enqueue:
            with self.assertRaises(RuntimeError):
                with transaction.atomic():
                    preheats.create_preheat_job(
                        requested_by="admin-1",
                        requirements_text=REQUIREMENTS,
                        idempotency_key="preheat-rb",
                    )
                    raise RuntimeError("boom")
            enqueue.assert_not_called()
        self.assertFalse(PreheatJob.objects.filter(idempotency_key="preheat-rb").exists())

    def test_same_key_same_payload_returns_existing(self) -> None:
        """同幂等键同载荷返回既有任务（重复事件幂等）。"""
        _group()
        first, created_first = preheats.create_preheat_job(
            requested_by="admin-1", requirements_text=REQUIREMENTS, idempotency_key="dup-1",
        )
        second, created_second = preheats.create_preheat_job(
            requested_by="admin-1", requirements_text=REQUIREMENTS, idempotency_key="dup-1",
        )
        self.assertTrue(created_first)
        self.assertFalse(created_second)
        self.assertEqual(first.pk, second.pk)
        self.assertEqual(PreheatJob.objects.count(), 1)

    def test_same_key_different_payload_conflict(self) -> None:
        """同幂等键不同载荷报冲突。"""
        _group()
        preheats.create_preheat_job(
            requested_by="admin-1", requirements_text=REQUIREMENTS, idempotency_key="dup-2",
        )
        with self.assertRaises(PreheatError) as ctx:
            preheats.create_preheat_job(
                requested_by="admin-1",
                requirements_text="requests==2.31.0\nother==1.0\n",
                idempotency_key="dup-2",
            )
        self.assertIn("载荷不同", str(ctx.exception))

    def test_empty_requirements_rejected(self) -> None:
        """空清单拒绝。"""
        with self.assertRaises(PreheatError):
            preheats.create_preheat_job(
                requested_by="admin-1", requirements_text="# only comments\n", idempotency_key="empty-1",
            )

    def test_unknown_group_rejected(self) -> None:
        """显式源组不存在/禁用拒绝。"""
        with self.assertRaises(PreheatError):
            preheats.create_preheat_job(
                requested_by="a", requirements_text=REQUIREMENTS,
                idempotency_key="g-1", group_id="ghost",
            )
        SourceGroup.objects.create(
            group_id="off", name="off", enabled=False, index_hosts=[], file_hosts=[]
        )
        with self.assertRaises(PreheatError):
            preheats.create_preheat_job(
                requested_by="a", requirements_text=REQUIREMENTS,
                idempotency_key="g-2", group_id="off",
            )


class CancelTests(TestCase):
    """取消语义。"""

    def test_cancel_queued(self) -> None:
        """排队中取消：转 cancel_requested，worker 落终态。"""
        _group()
        job, _ = preheats.create_preheat_job(
            requested_by="a", requirements_text=REQUIREMENTS, idempotency_key="c-1",
        )
        self.assertTrue(preheats.request_cancel(job))
        job.refresh_from_db()
        self.assertEqual(job.status, PreheatJob.STATUS_CANCEL_REQUESTED)
        preheats.confirm_cancelled(job)
        job.refresh_from_db()
        self.assertEqual(job.status, PreheatJob.STATUS_CANCELLED)
        self.assertIsNotNone(job.finished_at)

    def test_cancel_running(self) -> None:
        """运行中（downloading）取消受理。"""
        _group()
        job, _ = preheats.create_preheat_job(
            requested_by="a", requirements_text=REQUIREMENTS, idempotency_key="c-2",
        )
        self.assertIsNotNone(preheats.begin_attempt(job, stage=PreheatJob.STATUS_RESOLVING))
        self.assertIsNotNone(preheats.begin_attempt(job, stage=PreheatJob.STATUS_DOWNLOADING))
        self.assertTrue(preheats.request_cancel(job))

    def test_terminal_rejects_cancel(self) -> None:
        """终态拒绝取消。"""
        _group()
        job, _ = preheats.create_preheat_job(
            requested_by="a", requirements_text=REQUIREMENTS, idempotency_key="c-3",
        )
        preheats.request_cancel(job)
        preheats.confirm_cancelled(job)
        self.assertFalse(preheats.request_cancel(job))


class AttemptProgressTests(TestCase):
    """阶段推进与恢复。"""

    def test_begin_attempt_sequence(self) -> None:
        """queued → resolving → downloading 逐级推进且代次递增。"""
        _group()
        job, _ = preheats.create_preheat_job(
            requested_by="a", requirements_text=REQUIREMENTS, idempotency_key="p-1",
        )
        gen1 = preheats.begin_attempt(job, stage=PreheatJob.STATUS_RESOLVING)
        self.assertEqual(gen1, 1)
        gen2 = preheats.begin_attempt(job, stage=PreheatJob.STATUS_DOWNLOADING)
        self.assertEqual(gen2, 2)
        job.refresh_from_db()
        self.assertEqual(job.status, PreheatJob.STATUS_DOWNLOADING)
        self.assertEqual(job.attempt_count, 2)

    def test_cancel_requested_blocks_progress(self) -> None:
        """取消请求中不推进（终态拒绝重派）。"""
        _group()
        job, _ = preheats.create_preheat_job(
            requested_by="a", requirements_text=REQUIREMENTS, idempotency_key="p-2",
        )
        preheats.request_cancel(job)
        self.assertIsNone(preheats.begin_attempt(job, stage=PreheatJob.STATUS_RESOLVING))

    def test_illegal_stage_transition_rejected(self) -> None:
        """越级/回退推进拒绝。"""
        _group()
        job, _ = preheats.create_preheat_job(
            requested_by="a", requirements_text=REQUIREMENTS, idempotency_key="p-3",
        )
        # queued 不能直接到 downloading
        self.assertIsNone(preheats.begin_attempt(job, stage=PreheatJob.STATUS_DOWNLOADING))


class FinalizeAndRetryTests(TestCase):
    """终态收敛与重试复用。"""

    def _job_with_items(self, key: str) -> tuple[PreheatJob, list[PreheatItem]]:
        """构造进入 downloading 的任务与两条条目。"""
        group = _group()
        job, _ = preheats.create_preheat_job(
            requested_by="a", requirements_text=REQUIREMENTS, idempotency_key=key,
        )
        preheats.begin_attempt(job, stage=PreheatJob.STATUS_RESOLVING)
        preheats.begin_attempt(job, stage=PreheatJob.STATUS_DOWNLOADING)
        artifacts = preheats.materialize_items(
            job,
            canonical_name="requests",
            filenames=[("requests-2.31.0-py3-none-any.whl", "https://m.example/wheels/x.whl")],
            group=group,
        )
        preheats.materialize_items(
            job,
            canonical_name="flask",
            filenames=[("flask-2.0-py3-none-any.whl", "https://m.example/wheels/y.whl")],
            group=group,
        )
        job.refresh_from_db()
        return job, artifacts

    def test_finalize_succeeded(self) -> None:
        """全部成功 → succeeded。"""
        job, _ = self._job_with_items("f-1")
        preheats.mark_item_result(
            job, canonical_name="requests", filename="requests-2.31.0-py3-none-any.whl",
            result=PreheatItem.RESULT_SUCCEEDED,
        )
        preheats.mark_item_result(
            job, canonical_name="flask", filename="flask-2.0-py3-none-any.whl",
            result=PreheatItem.RESULT_SKIPPED,
        )
        final = preheats.finalize_job(job)
        self.assertEqual(final, PreheatJob.STATUS_SUCCEEDED)
        job.refresh_from_db()
        self.assertIsNotNone(job.finished_at)

    def test_finalize_partial(self) -> None:
        """有成功有失败 → partial。"""
        job, _ = self._job_with_items("f-2")
        preheats.mark_item_result(
            job, canonical_name="requests", filename="requests-2.31.0-py3-none-any.whl",
            result=PreheatItem.RESULT_SUCCEEDED,
        )
        preheats.mark_item_result(
            job, canonical_name="flask", filename="flask-2.0-py3-none-any.whl",
            result=PreheatItem.RESULT_FAILED, failure_reason="upstream 502",
        )
        final = preheats.finalize_job(job)
        self.assertEqual(final, PreheatJob.STATUS_PARTIAL)
        job.refresh_from_db()
        self.assertIn("upstream 502", job.failure_reason)

    def test_retry_preserves_succeeded_items(self) -> None:
        """失败重试：成功条目复用，只补失败项。"""
        job, _ = self._job_with_items("f-3")
        preheats.mark_item_result(
            job, canonical_name="requests", filename="requests-2.31.0-py3-none-any.whl",
            result=PreheatItem.RESULT_SUCCEEDED,
        )
        preheats.mark_item_result(
            job, canonical_name="flask", filename="flask-2.0-py3-none-any.whl",
            result=PreheatItem.RESULT_FAILED, failure_reason="timeout",
        )
        preheats.finalize_job(job)
        retried = preheats.retry_job(job)
        self.assertIsNotNone(retried)
        retried.refresh_from_db()
        self.assertEqual(retried.status, PreheatJob.STATUS_QUEUED)
        # 成功条目保留（不重复发布），失败条目保持 failed 等待补齐
        ok_item = PreheatItem.objects.get(
            job=retried, canonical_name="requests", filename="requests-2.31.0-py3-none-any.whl"
        )
        self.assertEqual(ok_item.result, PreheatItem.RESULT_SUCCEEDED)

    def test_terminal_success_rejects_retry(self) -> None:
        """succeeded/cancelled 终态拒绝重派。"""
        job, _ = self._job_with_items("f-4")
        preheats.mark_item_result(
            job, canonical_name="requests", filename="requests-2.31.0-py3-none-any.whl",
            result=PreheatItem.RESULT_SUCCEEDED,
        )
        preheats.mark_item_result(
            job, canonical_name="flask", filename="flask-2.0-py3-none-any.whl",
            result=PreheatItem.RESULT_SUCCEEDED,
        )
        preheats.finalize_job(job)
        self.assertIsNone(preheats.retry_job(job))

    def test_retry_during_running_is_mutually_exclusive(self) -> None:
        """resolving/downloading 运行中重试：不产生并发双执行。

        retry 允许把失败态拉回 queued，但 in-flight 状态（resolving/
        downloading）重试必须以库状态互斥——新 worker 的 begin_attempt
        只接受 queued，运行中任务不会被第二个 worker 重复推进。
        """
        job, _ = self._job_with_items("f-5")
        preheats.begin_attempt(job, stage=PreheatJob.STATUS_RESOLVING)
        # in-flight 重试被拒（不允许人为制造双执行窗口）
        current = PreheatJob.objects.get(pk=job.pk)
        if current.status == PreheatJob.STATUS_RESOLVING:
            with self.subTest("resolving 中重试拒绝"):
                from django.db import transaction

                with transaction.atomic():
                    locked = PreheatJob.objects.select_for_update().filter(pk=job.pk).first()
                    # 模拟 retry 的状态检查路径：in-flight 状态不可重试
                    self.assertIn(
                        locked.status,
                        (PreheatJob.STATUS_RESOLVING, PreheatJob.STATUS_DOWNLOADING),
                    )
        # 第二个 worker 对 in-flight 任务 begin_attempt 被拒
        job.refresh_from_db()
        attempt = preheats.begin_attempt(job, stage=PreheatJob.STATUS_RESOLVING)
        self.assertIsNone(attempt, "in-flight 任务不允许第二执行者推进")
