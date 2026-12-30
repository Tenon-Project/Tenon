"""真实任务取消与管理投影的回归。"""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from time import monotonic, sleep
from unittest.mock import patch
import os
import sys
from urllib.request import urlopen
from urllib.error import HTTPError

import httpx
from django.db import connection, connections
from django.utils import timezone
from uuid import uuid4
from datetime import timedelta
from zipfile import ZipFile
from django.test import TransactionTestCase
from src.apps.package_proxy.models import Artifact, DownloadAttempt, Mirror, PreheatJob, SourceGroup
from src.apps.package_proxy.services import catalog, preheats
from src.apps.package_proxy.services.preheat_download import run_preheat_job
from src.apps.package_proxy.services.preheat_index import fetch_or_join, local_index
from src.apps.package_proxy.services.preheat_presentation import job_summary, summary_query
from src.apps.package_proxy.services.resolver import run_owned_pip


class PreheatProgressCancelTests(TransactionTestCase):
    """预热进度、取消与管理投影回归。"""

    def setUp(self):
        """预置源组与处于解析阶段的预热任务。"""
        self.group = SourceGroup.objects.create(group_id="progress", name="Progress test", index_hosts=[], file_hosts=[])
        self.job = PreheatJob.objects.create(requested_by="42", requirements_text="demo==1.0\n", group=self.group,
            idempotency_key="progress", target={"platform": "linux", "architecture": "x86_64", "python_version": "3.12"})
        preheats.begin_attempt(self.job, stage=PreheatJob.STATUS_RESOLVING)

    def test_old_image_insert_uses_persistent_database_default(self):
        """迁移保留数据库默认值，使旧镜像 INSERT 不带进度列仍可运行。"""
        job_id = uuid4()
        table = connection.ops.quote_name(PreheatJob._meta.db_table)
        with connection.cursor() as cursor:
            cursor.execute(f"INSERT INTO {table} (id, requested_by, plugin_id, project_id, target, requirements_digest, requirements_text, idempotency_key, status, failure_reason, attempt_count, created_at, updated_at) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                [PreheatJob._meta.pk.get_db_prep_value(job_id, connection), "42", "", "", "{}", "digest", "demo", "old-image-insert", "queued", "", 0, timezone.now(), timezone.now()])
        self.assertEqual(PreheatJob.objects.get(pk=job_id).progress_json, {})

    def test_cancelled_worker_restart_recovers_new_protocol_only(self):
        """已取消任务重启恢复仅处理新协议，旧 cancel_requested 不动。"""
        from src.apps.package_proxy.tasks import handle_enqueue_recovery
        preheats.update_progress(self.job, stage="resolver")
        self.assertTrue(preheats.request_cancel(self.job))
        stale = timezone.now() - timedelta(minutes=3)
        PreheatJob.objects.filter(pk=self.job.pk).update(updated_at=stale)
        legacy = PreheatJob.objects.create(requested_by="42", requirements_text="demo", idempotency_key="legacy-cancel", status="cancel_requested")
        PreheatJob.objects.filter(pk=legacy.pk).update(updated_at=stale)
        handle_enqueue_recovery({})
        self.job.refresh_from_db(); legacy.refresh_from_db()
        self.assertEqual(self.job.status, "cancelled")
        self.assertEqual(legacy.status, "cancel_requested")

    def test_actual_child_exit_and_duplicate_does_not_ack_early(self):
        """真实子进程退出与重复取消请求不提前确认。"""
        with TemporaryDirectory() as temp, ThreadPoolExecutor(max_workers=1) as pool:
            marker = Path(temp) / "pid"
            def child():
                """以后续进程方式启动占位 pip 子进程并把 PID 写入标记文件。"""
                try:
                    return run_owned_pip(self.job, [sys.executable, "-c",
                        "import os,time,sys;open(sys.argv[1],'w').write(str(os.getpid()));time.sleep(30)", str(marker)], env=os.environ.copy())
                finally:
                    connections.close_all()
            future = pool.submit(child)
            deadline = monotonic() + 5
            while not marker.exists() and monotonic() < deadline:
                sleep(.05)
            self.assertTrue(marker.exists())
            pid = int(marker.read_text())
            start = monotonic()
            self.assertTrue(preheats.request_cancel(self.job))
            self.assertTrue(preheats.request_cancel(self.job))
            self.assertEqual(run_preheat_job(str(self.job.pk), expected_attempt=0), "cancel_requested")
            with self.assertRaisesRegex(preheats.PreheatError, "已取消"):
                future.result(timeout=7)
            self.assertLess(monotonic() - start, 7)
            with self.assertRaises(ProcessLookupError):
                os.kill(pid, 0)
            preheats.confirm_cancelled(self.job)
            self.job.refresh_from_db()
            self.assertEqual(self.job.status, "cancelled")

    def test_cancel_waiting_shared_does_not_modify_existing_download(self):
        """取消等待共享下载不修改既有下载事实。"""
        snapshot = catalog.ensure_snapshot(self.group, "demo")
        artifact = catalog.ensure_artifact(snapshot, kind=Artifact.KIND_WHEEL, original_filename="demo-1.0-py3-none-any.whl", source_url="https://source.example/file.whl")
        claim = catalog.claim_download(artifact, holder="online")
        started = Event()
        def waiting():
            """模拟预热任务加入他人共享下载：置位 started 后等待取消。"""
            try:
                started.set()
                return fetch_or_join(artifact, self.job, Event(), monotonic() + 20)
            finally:
                connections.close_all()
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(waiting)
            self.assertTrue(started.wait(5))
            sleep(.7)
            preheats.request_cancel(self.job)
            with self.assertRaisesRegex(preheats.PreheatError, "已取消"):
                future.result(timeout=4)
        claim.attempt.refresh_from_db()
        artifact.refresh_from_db()
        self.assertEqual(claim.attempt.result, DownloadAttempt.RESULT_PENDING)
        self.assertEqual(claim.attempt.holder, "online")
        self.assertEqual(artifact.status, Artifact.STATUS_FETCHING)

    def test_new_preheat_download_uses_shared_worker_and_retains_ready_artifact(self):
        """新预热下载走共享 Worker 并保留已就绪 artifact。"""
        from src.apps.package_proxy.tasks import handle_stream
        snapshot = catalog.ensure_snapshot(self.group, "demo")
        artifact = catalog.ensure_artifact(snapshot, kind=Artifact.KIND_WHEEL, original_filename="demo-1.0-py3-none-any.whl", source_url="https://source.example/file.whl")
        def transfer(claim):
            """假传输：将 artifact 发布为就绪状态。"""
            self.assertTrue(catalog.publish_artifact(claim.artifact, generation=claim.generation,
                object_key="fixture/demo.whl", sha256="a" * 64, size_bytes=123))
        def enqueue(queue, task, payload, **kwargs):
            """假入队：断言队列与任务类型后直接执行 stream handler。"""
            self.assertEqual((queue, task), ("package_download", "package_proxy:stream"))
            with patch("src.apps.package_proxy.services.streams.download", side_effect=transfer):
                self.assertEqual(handle_stream(payload), {"claimed": True})
        with patch("src.apps.workers.task_queue.TaskQueue.enqueue", side_effect=enqueue) as submitted:
            ready = fetch_or_join(artifact, self.job, Event(), monotonic() + 4)
        self.assertEqual(ready.status, Artifact.STATUS_READY)
        submitted.assert_called_once()
        preheats.request_cancel(self.job)
        preheats.confirm_cancelled(self.job)
        ready.refresh_from_db()
        self.assertEqual(ready.status, Artifact.STATUS_READY)

    def test_failure_context_is_safe_and_stale_attempt_cannot_overwrite_retry(self):
        """失败上下文安全脱敏，过期尝试不覆盖重试。"""
        mirror = Mirror.objects.create(group=self.group, index_url="https://source.example/simple/")
        with patch("src.apps.package_proxy.services.index_refresh.health.fetch_one", side_effect=httpx.ReadTimeout("do-not-show-token")):
            with self.assertRaisesRegex(preheats.PreheatError, "ReadTimeout"):
                with local_index(self.job, mirror) as (index, _):
                    with self.assertRaises(HTTPError):
                        urlopen(index + "demo/", timeout=5)
        self.assertEqual(preheats.fail_job(self.job, "ReadTimeout"), "failed")
        row = job_summary(summary_query().get(pk=self.job.pk), detail=True)
        self.assertEqual(row["failure_code"], "timeout")
        self.assertEqual(row["progress"]["stage"], "resolve_index")
        self.assertEqual(row["progress"]["package"], "demo")
        self.assertEqual(row["progress"]["source"], "source.example")
        self.assertNotIn("do-not-show-token", str(row))
        old_generation = self.job.attempt_count
        with patch.object(preheats, "_enqueue_preheat"):
            new = preheats.retry_job(self.job)
        self.assertGreater(new.attempt_count, old_generation)
        self.assertEqual(preheats.fail_job(self.job, "late failure"), "queued")
        self.assertEqual(run_preheat_job(str(self.job.pk), expected_attempt=old_generation), "queued")
        new.refresh_from_db()
        self.assertEqual(new.status, "queued")
        self.assertEqual(new.failure_reason, "")

    def test_live_network_observation_is_not_readable_cursor_and_stale_rate_is_hidden(self):
        """实时网络观测非可读游标，过期速率被隐藏。"""
        now = timezone.now()
        preheats.update_progress(self.job, stage="fetch_file", package="demo", filename="demo.whl",
                                 downloaded_bytes=1024, total_bytes=8192, shared=True,
                                 transfer={"received_bytes": 4096, "download_bps": 2048, "sampled_at": now.isoformat(), "download_workers": 4})
        row = job_summary(summary_query().get(pk=self.job.pk), detail=True)
        self.assertEqual(row["progress"]["downloaded_bytes"], 1024)
        self.assertEqual(row["progress"]["received_bytes"], 4096)
        self.assertEqual(row["progress"]["download_bps"], 2048)
        self.assertEqual(row["progress"]["download_workers"], 4)
        preheats.update_progress(self.job, stage="fetch_file", downloaded_bytes=1024, total_bytes=8192,
                                 transfer={"received_bytes": 4096, "download_bps": 2048,
                                           "sampled_at": (now - timedelta(seconds=5)).isoformat()})
        row = job_summary(summary_query().get(pk=self.job.pk), detail=True)
        self.assertEqual(row["progress"]["received_bytes"], 4096)
        self.assertNotIn("download_bps", row["progress"])
        preheats.update_progress(self.job, stage="read_cache", downloaded_bytes=8192, total_bytes=8192)
        row = job_summary(summary_query().get(pk=self.job.pk), detail=True)
        self.assertEqual(row["progress"]["stage"], "read_cache")
        self.assertNotIn("received_bytes", row["progress"])

    def test_two_preheats_share_first_progress_and_one_download(self):
        second = PreheatJob.objects.create(requested_by="second", group=self.group,
            requirements_text="demo==1.0", idempotency_key="second")
        preheats.begin_attempt(second, stage=PreheatJob.STATUS_RESOLVING)
        artifact = catalog.ensure_artifact(catalog.ensure_snapshot(self.group, "demo"),
            kind=Artifact.KIND_WHEEL, original_filename="demo-1-py3-none-any.whl",
            source_url="https://source.example/demo.whl")
        started = Event()
        observed = {self.job.pk: Event(), second.pk: Event()}
        original = preheats.update_progress

        def record(job, **values):
            original(job, **values)
            if values.get("downloaded_bytes") == 1024:
                observed[job.pk].set()

        def enqueue(queue, task, payload, **kwargs):
            DownloadAttempt.objects.filter(pk=payload["attempt_id"]).update(reserved_bytes=4096, available_bytes=1024)
            started.set()

        def join(job):
            try:
                return fetch_or_join(Artifact.objects.get(pk=artifact.pk), job, Event(), monotonic() + 10)
            finally:
                connections.close_all()

        with patch("src.apps.workers.task_queue.TaskQueue.enqueue", side_effect=enqueue) as dispatch, \
             patch("src.apps.package_proxy.services.preheat_index.update_progress", side_effect=record), \
             ThreadPoolExecutor(max_workers=2) as pool:
            first = pool.submit(join, self.job)
            self.assertTrue(started.wait(3) and observed[self.job.pk].wait(3))
            later = pool.submit(join, second)
            self.assertTrue(observed[second.pk].wait(3))
            self.job.refresh_from_db()
            second.refresh_from_db()
            for job in (self.job, second):
                self.assertTrue(job.progress_json["shared"])
                self.assertEqual((job.progress_json["downloaded_bytes"], job.progress_json["total_bytes"]), (1024, 4096))
            dispatch.assert_called_once()
            attempt = artifact.attempts.get()
            preheats.request_cancel(second)
            with self.assertRaises(preheats.PreheatError):
                later.result(timeout=4)
            catalog.publish_artifact(artifact, generation=attempt.generation, object_key="pip-cache/demo.whl",
                                     sha256="a" * 64, size_bytes=4096)
            self.assertEqual(first.result(timeout=4).status, Artifact.STATUS_READY)

    def test_shared_attempt_sample_is_projected_while_worker_waits(self):
        """共享尝试采样在 Worker 等待期间被投影。"""
        from src.apps.package_proxy.services.transfer_progress import TransferProgress
        snapshot = catalog.ensure_snapshot(self.group, "demo")
        artifact = catalog.ensure_artifact(snapshot, kind=Artifact.KIND_WHEEL,
            original_filename="demo-1.0-py3-none-any.whl", source_url="https://source.example/file.whl")
        claim = catalog.claim_download(artifact, holder="online")
        DownloadAttempt.objects.filter(pk=claim.attempt.pk).update(reserved_bytes=8192, available_bytes=1024)
        sample = TransferProgress(claim.attempt)
        sleep(.6)
        sample.add(4096)

        def receiver():
            """模拟预热任务加入共享下载，等待传输进度被投影。"""
            try:
                return fetch_or_join(artifact, self.job, Event(), monotonic() + 12)
            finally:
                connections.close_all()

        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(receiver)
            stop = monotonic() + 2.0
            progress = {}
            while monotonic() < stop:
                progress = job_summary(summary_query().get(pk=self.job.pk), detail=True)["progress"]
                if progress.get("received_bytes") == 4096:
                    break
                sleep(.05)
            try:
                self.assertEqual(progress["downloaded_bytes"], 1024)
                self.assertEqual(progress["received_bytes"], 4096)
                self.assertGreater(progress["download_bps"], 0)
                self.assertTrue(progress["shared"])
                claim.attempt.refresh_from_db()
                self.assertEqual(claim.attempt.available_bytes, 1024)
            finally:
                preheats.request_cancel(self.job)
                with self.assertRaisesRegex(preheats.PreheatError, "已取消"):
                    future.result(timeout=5)

    def test_real_pip_missing_distribution_and_conflict_are_credential_free(self):
        """真实 pip 缺包与依赖冲突诊断不含凭证。"""
        from src.apps.package_proxy.services.preheat_diagnostics import resolver_diagnostic
        with TemporaryDirectory() as directory:
            def pip(*requirements):
                """在隔离目录运行 pip download 并返回执行结果。"""
                return run_owned_pip(self.job, [sys.executable, "-m", "pip", "download", "--disable-pip-version-check", "--no-index", "--no-cache-dir",
                    "--find-links", directory, "--dest", directory, *requirements], env=os.environ.copy())

            missing = pip("missing-demo-proxy-test==7.9")
            self.assertNotEqual(missing.returncode, 0)
            diagnostic = resolver_diagnostic(missing.stderr + "\nERROR: No matching distribution found for https://secret:password@example.test/pkg", missing.returncode)
            self.assertEqual(diagnostic, {"kind": "missing_distribution", "terms": ["missing-demo-proxy-test==7.9"], "exit_code": missing.returncode})

            def wheel(name, version, requires=()):
                """生成含 METADATA/WHEEL/RECORD 的最小 wheel 文件。"""
                normalized = name.replace("-", "_")
                dist = f"{normalized}-{version}.dist-info"
                with ZipFile(Path(directory) / f"{normalized}-{version}-py3-none-any.whl", "w") as archive:
                    metadata = "Metadata-Version: 2.1\nName: " + name + "\nVersion: " + version + "\n"
                    metadata += "".join(f"Requires-Dist: {r}\n" for r in requires)
                    archive.writestr(dist + "/METADATA", metadata + "\n")
                    archive.writestr(dist + "/WHEEL", "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n")
                    archive.writestr(dist + "/RECORD", "")

            wheel("demo-a", "1.0", ["demo-shared==1"])
            wheel("demo-b", "1.0", ["demo-shared==2"])
            wheel("demo-shared", "1.0")
            wheel("demo-shared", "2.0")
            conflict = pip("demo-a", "demo-b")
            self.assertNotEqual(conflict.returncode, 0)
            diagnostic = resolver_diagnostic(conflict.stderr + "\n" + conflict.stdout, conflict.returncode)
            self.assertEqual(diagnostic["kind"], "dependency_conflict")
            self.assertIn("demo-shared==1", " ".join(diagnostic["terms"]))
            self.assertIn("demo-shared==2", " ".join(diagnostic["terms"]))
            preheats.update_progress(self.job, stage="resolver")
            self.assertEqual(preheats.fail_job(self.job, "pip 解析失败", diagnostic=diagnostic), "failed")
            row = job_summary(summary_query().get(pk=self.job.pk), detail=True)
            self.assertEqual(row["failure_kind"], "dependency_conflict")
            self.assertEqual(row["failure_exit_code"], conflict.returncode)
            self.assertIn("demo-shared==1", row["failure_detail"])
            self.assertNotIn(directory, str(row))
