"""T10 Worker 预热下载执行链验收。

Worker 独立完成解析→物化→本地产物发布（不经网关、不回源）；取消
观测、复用成功对象、失败条目与 partial 收敛。S3 走 publish 替身，
解析产物是真实落盘文件（新契约：pip download 产物即缓存对象本体，
下载阶段只从本地文件发布，不再二次请求上游）。
"""

from __future__ import annotations

import hashlib
import tempfile
from pathlib import Path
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


def _write_product(name: str, content: bytes) -> tuple[Path, str, int]:
    """落盘一个解析产物文件，返回 (路径, sha256, 大小)。"""
    path = Path(tempfile.mkdtemp(prefix="t10-product-")) / name
    path.write_bytes(content)
    digest = hashlib.sha256(content).hexdigest()
    return path, digest, len(content)


def _outcome(products: dict[str, bytes]) -> ResolveOutcome:
    """按落盘产物构造解析结论（真实文件 + 真实摘要）。"""
    files = []
    for name, content in products.items():
        path, sha, size = _write_product(name, content)
        canonical = name.split("-", 1)[0].replace("_", "-").lower()
        files.append(
            ResolvedFile(
                canonical_name=canonical,
                filename=name,
                index_url="https://m.example/simple",
                local_path=str(path),
                sha256=sha,
                size_bytes=size,
            )
        )
    return ResolveOutcome(
        files=tuple(files),
        selected_mirror_url="https://m.example/simple",
        work_dir=str(files[0].local_path and Path(files[0].local_path).parent),
        warnings=(),
    )


class RunPreheatJobTests(TestCase):
    """执行链编排。"""

    def test_signed_preheat_download_from_real_s3(self):
        import os
        from uuid import uuid4
        from urllib.request import urlopen
        from minio import Minio
        from src.apps.package_proxy.services.preheat_files import preheat_files

        endpoint = os.getenv("TENON_RANGE_TEST_S3")
        if not endpoint:
            self.skipTest("isolated real S3 test endpoint not configured")
        client = Minio(endpoint, access_key="fixture-access", secret_key="fixture-password", secure=False)
        bucket = "preheat-" + uuid4().hex
        client.make_bucket(bucket)
        group = _group()
        job, _ = preheats.create_preheat_job(
            requested_by="plugin:sample", plugin_id="sample", idempotency_key="signed",
            requirements_text="requests==2.31.0\n", group_id=group.group_id,
            target={"architecture": "x86_64", "python_version": "3.11"},
        )
        name = "requests-2.31.0-py3-none-any.whl"
        body = b"test-preheat-file"
        try:
            with mock.patch("src.apps.package_proxy.services.preheat_download.resolve_target_files",
                            return_value=_outcome({name: body})), mock.patch.multiple(
                "src.util.s3Utils", get_s3_client=lambda: client, get_s3_presign_client=lambda: client,
                get_s3_bucket=lambda: bucket, _prefer_local_write=lambda key: False,
            ):
                result = run_preheat_job(str(job.pk))
                job.refresh_from_db()
                self.assertEqual(result, "succeeded", (job.failure_reason, list(job.items.values_list("failure_reason", flat=True))))
                locked = preheat_files(job, "lock")
                signed = preheat_files(job, "sign")
                self.assertEqual(signed["sha256"], locked["sha256"])
                with urlopen(signed["files"][0]["presigned_url"], timeout=5) as response:
                    self.assertEqual(response.read(), body)
                self.assertEqual(signed["files"][0]["sha256"], hashlib.sha256(body).hexdigest())
                preheat_files(job, "release")
        finally:
            for item in client.list_objects(bucket, recursive=True):
                client.remove_object(bucket, item.object_name)
            client.remove_bucket(bucket)

    def test_shared_preheat_publishes_once_and_releases_per_job(self):
        from src.apps.package_proxy.services.preheat_files import preheat_files

        group = _group()
        jobs = []
        name = "requests-2.31.0-py3-none-any.whl"
        with mock.patch("src.apps.package_proxy.services.storage.publish_bytes",
                        side_effect=self._fake_publish) as publish:
            for key in ("env-a", "env-b"):
                job, _ = preheats.create_preheat_job(
                    requested_by="plugin:sample", plugin_id="sample", idempotency_key=key,
                    requirements_text="requests==2.31.0\n", group_id=group.group_id,
                    target={"architecture": "x86_64", "python_version": "3.11"},
                )
                with mock.patch("src.apps.package_proxy.services.preheat_download.resolve_target_files",
                                return_value=_outcome({name: b"same-wheel"})):
                    self.assertEqual(run_preheat_job(str(job.pk)), "succeeded")
                job.refresh_from_db()
                jobs.append(job)
                self.assertEqual(preheat_files(job, "lock")["size_bytes"], 10)
            self.assertEqual(publish.call_count, 1)
        artifact = jobs[0].items.get().artifact
        self.assertEqual(artifact.pk, jobs[1].items.get().artifact_id)
        self.assertEqual(artifact.locks.count(), 2)
        preheat_files(jobs[0], "release")
        self.assertEqual(artifact.locks.count(), 1)
        preheat_files(jobs[1], "release")
        self.assertFalse(artifact.locks.exists())

    def test_full_success_flow(self) -> None:
        """解析→物化→本地产物发布→条目成功→succeeded。"""
        job = _job("t10-ok")
        outcome = _outcome({
            "requests-2.31.0-py3-none-any.whl": b"wheel-bytes-requests",
            "flask-2.0-py3-none-any.whl": b"wheel-bytes-flask",
        })
        with mock.patch(
            "src.apps.package_proxy.services.preheat_download.resolve_job_requirements"
        ) as fake_resolve, mock.patch(
            "src.apps.package_proxy.services.preheat_download.resolve_target_files",
            return_value=outcome,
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
        """单文件发布失败 → partial（有成功有失败）。"""
        job = _job("t10-partial")
        outcome = _outcome({
            "requests-2.31.0-py3-none-any.whl": b"ok-requests",
            "flask-2.0-py3-none-any.whl": b"ok-flask",
        })
        calls = {"n": 0}

        def flaky_publish(artifact: Artifact, *, generation: int, data: bytes, expected_sha256: str = "") -> bool:
            """记录发布尝试次数，第二次调用时抛出 StorageError 以制造部分失败。"""
            calls["n"] += 1
            if calls["n"] == 2:
                from src.apps.package_proxy.services.storage import StorageError

                raise StorageError("S3 写入失败")
            return self._fake_publish(artifact, generation=generation, data=data, expected_sha256=expected_sha256)

        with mock.patch(
            "src.apps.package_proxy.services.preheat_download.resolve_job_requirements"
        ) as fake_resolve, mock.patch(
            "src.apps.package_proxy.services.preheat_download.resolve_target_files",
            return_value=outcome,
        ), mock.patch(
            "src.apps.package_proxy.services.storage.publish_bytes",
            side_effect=flaky_publish,
        ):
            fake_resolve.return_value = (
                preheats.parse_requirements_text(job.requirements_text),
                job.group,
            )
            final = run_preheat_job(str(job.id))
        self.assertEqual(final, PreheatJob.STATUS_PARTIAL)
        job.refresh_from_db()
        self.assertIn("S3 写入失败", job.failure_reason)
        self.assertEqual(job.items.filter(result=PreheatItem.RESULT_SUCCEEDED).count(), 1)
        self.assertEqual(job.items.filter(result=PreheatItem.RESULT_FAILED).count(), 1)

    def test_cancel_observed_between_files(self) -> None:
        """逐文件间隙观测取消请求 → cancelled。"""
        job = _job("t10-cancel")
        outcome = _outcome({
            "requests-2.31.0-py3-none-any.whl": b"ok-requests",
            "flask-2.0-py3-none-any.whl": b"ok-flask",
        })
        state = {"published": 0}

        def publish_and_cancel(artifact: Artifact, *, generation: int, data: bytes, expected_sha256: str = "") -> bool:
            """首个文件发布后请求取消，验证逐文件间隙的取消观测。"""
            state["published"] += 1
            if state["published"] == 1:
                # 第一个文件发布后外部请求取消
                preheats.request_cancel(job)
            return self._fake_publish(artifact, generation=generation, data=data, expected_sha256=expected_sha256)

        with mock.patch(
            "src.apps.package_proxy.services.preheat_download.resolve_job_requirements"
        ) as fake_resolve, mock.patch(
            "src.apps.package_proxy.services.preheat_download.resolve_target_files",
            return_value=outcome,
        ), mock.patch(
            "src.apps.package_proxy.services.storage.publish_bytes",
            side_effect=publish_and_cancel,
        ):
            fake_resolve.return_value = (
                preheats.parse_requirements_text(job.requirements_text),
                job.group,
            )
            final = run_preheat_job(str(job.id))
        self.assertEqual(final, PreheatJob.STATUS_CANCELLED)

    def test_ready_artifacts_skipped(self) -> None:
        """已就绪文件（此前尝试完成）复用成功，不重新发布。"""
        job = _job("t10-skip")
        outcome = _outcome({
            "requests-2.31.0-py3-none-any.whl": b"wheel-requests",
            "flask-2.0-py3-none-any.whl": b"wheel-flask",
        })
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
            object_key="pip-cache/g1/requests/requests-2.31.0-py3-none-any.whl",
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
            "src.apps.package_proxy.services.storage.publish_bytes",
            side_effect=self._fake_publish,
        ) as fake_publish:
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
        # 只有 flask 走了真实发布（requests 被跳过）
        self.assertEqual(fake_publish.call_count, 1)

    def test_missing_job_returns_missing(self) -> None:
        """不存在的任务返回 missing（幂等不报错）。"""
        import uuid

        self.assertEqual(run_preheat_job(str(uuid.uuid4())), "missing")

    def test_missing_local_product_fails_item(self) -> None:
        """产物文件缺失（目录被清理/中断）→ 条目失败并给出可执行原因。"""
        job = _job("t10-noproduct")
        outcome = _outcome({
            "requests-2.31.0-py3-none-any.whl": b"wheel-requests",
            "flask-2.0-py3-none-any.whl": b"wheel-flask",
        })
        # 删除一个产物模拟异常中断
        Path(outcome.files[1].local_path).unlink()
        with mock.patch(
            "src.apps.package_proxy.services.preheat_download.resolve_job_requirements"
        ) as fake_resolve, mock.patch(
            "src.apps.package_proxy.services.preheat_download.resolve_target_files",
            return_value=outcome,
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
        failed = job.items.filter(result=PreheatItem.RESULT_FAILED).first()
        self.assertIn("解析产物缺失", failed.failure_reason)

    def test_capacity_precheck_uses_real_product_bytes(self) -> None:
        """容量预检按解析产物真实字节数（不再恒 0）。"""
        job = _job("t10-capacity")
        content = b"x" * 4096
        outcome = _outcome({
            "requests-2.31.0-py3-none-any.whl": content,
            "flask-2.0-py3-none-any.whl": content,
        })
        seen = {}

        def spy_ensure(needed: int) -> None:
            """记录容量预检请求的字节数。"""
            seen["needed"] = needed

        with mock.patch(
            "src.apps.package_proxy.services.preheat_download.resolve_job_requirements"
        ) as fake_resolve, mock.patch(
            "src.apps.package_proxy.services.preheat_download.resolve_target_files",
            return_value=outcome,
        ), mock.patch(
            "src.apps.package_proxy.services.maintenance.ensure_capacity_for",
            side_effect=spy_ensure,
        ), mock.patch(
            "src.apps.package_proxy.services.storage.publish_bytes",
            side_effect=self._fake_publish,
        ):
            fake_resolve.return_value = (
                preheats.parse_requirements_text(job.requirements_text),
                job.group,
            )
            run_preheat_job(str(job.id))
        self.assertEqual(seen.get("needed"), 4096 * 2)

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
        self.assertEqual(_canonical_from_filename("Flit_core-2.0.tar.gz"), "flit-core")
