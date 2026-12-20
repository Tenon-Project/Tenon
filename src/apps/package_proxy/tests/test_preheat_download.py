"""T10 Worker 预热下载执行链验收。

Worker 独立完成解析→申领→下载→发布（不经网关）；取消观测、
复用成功对象、失败条目与 partial 收敛。网络与 S3 全部 mock，
验证编排语义而非真实下载（真实链路验收归 T19）。
"""

from __future__ import annotations

from unittest import mock

from django.test import TestCase

from src.apps.package_proxy.models import (
    Artifact,
    PreheatItem,
    PreheatJob,
    ProjectSnapshot,
    SourceGroup,
)
from src.apps.package_proxy.services import catalog, preheats
from src.apps.package_proxy.services.preheat_download import run_preheat_job
from src.apps.package_proxy.services.resolver import ResolveOutcome, ResolvedFile


def _group() -> SourceGroup:
    """构造启用源组。"""
    return SourceGroup.objects.create(
        group_id="g1", name="g1", index_hosts=[], file_hosts=[]
    )


def _job(key: str, group: SourceGroup | None = None) -> PreheatJob:
    """创建预热任务（带合法清单）。"""
    if group is None:
        group = _group()
    job, _created = preheats.create_preheat_job(
        requested_by="admin-1",
        requirements_text="requests==2.31.0\n",
        idempotency_key=key,
        group_id=group.group_id,
    )
    return job


def _outcome() -> ResolveOutcome:
    """构造两个文件的解析结论。"""
    return ResolveOutcome(
        files=(
            ResolvedFile("requests", "requests-2.31.0-py3-none-any.whl", "https://m.example/simple"),
            ResolvedFile("flask", "flask-2.0-py3-none-any.whl", "https://m.example/simple"),
        ),
        selected_mirror_url="https://m.example/simple",
        warnings=(),
    )


class RunPreheatJobTests(TestCase):
    """执行链编排。"""

    def test_full_success_flow(self) -> None:
        """解析→物化→下载发布→条目成功→succeeded。"""
        job = _job("t10-ok")
        with mock.patch(
            "src.apps.package_proxy.services.preheat_download.resolve_job_requirements"
        ) as fake_resolve, mock.patch(
            "src.apps.package_proxy.services.preheat_download.resolve_target_files",
            return_value=_outcome(),
        ), mock.patch(
            "src.apps.package_proxy.services.preheat_download._fetch_from_upstream",
            return_value=b"wheel-bytes",
        ), mock.patch(
            "src.apps.package_proxy.services.storage.publish_bytes",
            side_effect=self._fake_publish,
        ):
            fake_resolve.return_value = (
                preheats.parse_requirements_text(job.requirements_text),
                job.group,
            )
            final = run_preheat_job(str(job.id))
        self.assertEqual(final, PreheatJob.STATUS_SUCCEEDED)
        job.refresh_from_db()
        self.assertEqual(job.items.filter(result=PreheatItem.RESULT_SUCCEEDED).count(), 2)

    def test_partial_when_one_download_fails(self) -> None:
        """单文件失败 → partial（有成功有失败）。"""
        job = _job("t10-partial")
        calls = {"n": 0}

        def flaky_fetch(artifact: Artifact) -> bytes:
            calls["n"] += 1
            if calls["n"] == 2:
                from src.apps.package_proxy.services.preheat_download import PreheatError

                raise PreheatError("上游读取失败: ReadTimeout")
            return b"ok"

        with mock.patch(
            "src.apps.package_proxy.services.preheat_download.resolve_job_requirements"
        ) as fake_resolve, mock.patch(
            "src.apps.package_proxy.services.preheat_download.resolve_target_files",
            return_value=_outcome(),
        ), mock.patch(
            "src.apps.package_proxy.services.preheat_download._fetch_from_upstream",
            side_effect=flaky_fetch,
        ), mock.patch(
            "src.apps.package_proxy.services.storage.publish_bytes",
            side_effect=self._fake_publish,
        ):
            fake_resolve.return_value = (
                preheats.parse_requirements_text(job.requirements_text),
                job.group,
            )
            final = run_preheat_job(str(job.id))
        self.assertEqual(final, PreheatJob.STATUS_PARTIAL)
        job.refresh_from_db()
        self.assertIn("上游读取失败", job.failure_reason)
        self.assertEqual(job.items.filter(result=PreheatItem.RESULT_SUCCEEDED).count(), 1)
        self.assertEqual(job.items.filter(result=PreheatItem.RESULT_FAILED).count(), 1)

    def test_cancel_observed_between_files(self) -> None:
        """逐文件间隙观测取消请求 → cancelled。"""
        job = _job("t10-cancel")

        def fetch_and_cancel(artifact: Artifact) -> bytes:
            # 第一个文件下载后外部请求取消
            preheats.request_cancel(job)
            return b"ok"

        with mock.patch(
            "src.apps.package_proxy.services.preheat_download.resolve_job_requirements"
        ) as fake_resolve, mock.patch(
            "src.apps.package_proxy.services.preheat_download.resolve_target_files",
            return_value=_outcome(),
        ), mock.patch(
            "src.apps.package_proxy.services.preheat_download._fetch_from_upstream",
            side_effect=fetch_and_cancel,
        ), mock.patch(
            "src.apps.package_proxy.services.storage.publish_bytes",
            side_effect=self._fake_publish,
        ):
            fake_resolve.return_value = (
                preheats.parse_requirements_text(job.requirements_text),
                job.group,
            )
            final = run_preheat_job(str(job.id))
        self.assertEqual(final, PreheatJob.STATUS_CANCELLED)

    def test_ready_artifacts_skipped(self) -> None:
        """已就绪文件（此前尝试完成）复用成功，不重新下载。"""
        job = _job("t10-skip")
        outcome = _outcome()
        # 预先物化并直接置 ready（模拟此前尝试已完成发布的库事实）
        preheats.begin_attempt(job, stage=PreheatJob.STATUS_RESOLVING)
        artifacts = preheats.materialize_items(
            job,
            canonical_name="requests",
            filenames=[("requests-2.31.0-py3-none-any.whl", "https://m.example/simple")],
            group=job.group,
        )
        Artifact.objects.filter(pk=artifacts[0].pk).update(
            status=Artifact.STATUS_READY,
            object_key="pip-cache/g1/requests/x.whl",
            sha256="a" * 64,
            size_bytes=1,
        )
        PreheatJob.objects.filter(pk=job.pk).update(status=PreheatJob.STATUS_QUEUED)
        with mock.patch(
            "src.apps.package_proxy.services.preheat_download.resolve_job_requirements"
        ) as fake_resolve, mock.patch(
            "src.apps.package_proxy.services.preheat_download.resolve_target_files",
            return_value=outcome,
        ), mock.patch(
            "src.apps.package_proxy.services.preheat_download._fetch_from_upstream",
            return_value=b"should-not-be-called-for-ready",
        ) as fake_fetch, mock.patch(
            "src.apps.package_proxy.services.storage.publish_bytes",
            side_effect=self._fake_publish,
        ):
            fake_resolve.return_value = (
                preheats.parse_requirements_text(job.requirements_text),
                job.group,
            )
            final = run_preheat_job(str(job.id))
        self.assertEqual(final, PreheatJob.STATUS_SUCCEEDED)
        job.refresh_from_db()
        skipped = job.items.filter(
            canonical_name="requests", result=PreheatItem.RESULT_SKIPPED
        ).count()
        self.assertEqual(skipped, 1)

    def test_missing_job_returns_missing(self) -> None:
        """不存在的任务返回 missing（幂等不报错）。"""
        import uuid

        self.assertEqual(run_preheat_job(str(uuid.uuid4())), "missing")

    # ---- 共享工具 ----

    def _fake_publish(self, artifact: Artifact, *, generation: int, data: bytes, expected_sha256: str = "") -> bool:
        """测试侧替身：跳过 S3 直接条件发布。"""
        from src.apps.package_proxy.services import storage as storage_mod

        return catalog.publish_artifact(
            artifact,
            generation=generation,
            object_key=storage_mod.artifact_object_key(artifact),
            sha256=storage_mod.sha256_of(data),
            size_bytes=len(data),
        )


class ResolverFilenameTests(TestCase):
    """文件名 → 规范包名推导。"""

    def test_canonical_from_wheel_filename(self) -> None:
        """wheel 文件名首段归一。"""
        from src.apps.package_proxy.services.resolver import _canonical_from_filename

        self.assertEqual(_canonical_from_filename("demo_pkg-1.0-py3-none-any.whl"), "demo-pkg")
        self.assertEqual(_canonical_from_filename("Flit_Core-2.0.tar.gz"), "flit-core")
