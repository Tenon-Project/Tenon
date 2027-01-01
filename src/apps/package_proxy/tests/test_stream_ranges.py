"""用真实 HTTP Range 响应与存储演练共享下载。"""

import hashlib
import os
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import Mock, patch
from uuid import uuid4

import httpx
from django.db import connections
from django.test import TransactionTestCase
from minio import Minio
from src.apps.core.validation.network_rules import ResolvedOutboundUrl

from src.apps.package_proxy.models import Artifact, Mirror, SourceGroup
from src.apps.package_proxy.services import catalog, outbound, streams
from src.apps.package_proxy.services.transfer_progress import read_sample


@contextmanager
def origin(data, *, mode="range", delay=False, slow_bytes=0):
    """构造本地回环 HTTP 源替身，按 mode 控制 Range 行为并记录状态。"""
    state = {"active": 0, "peak": 0, "ranges": [], "completed": [], "full": 0}
    lock = threading.Lock()
    later_finished = threading.Event()

    class Handler(BaseHTTPRequestHandler):
        """回环源请求处理器，按 mode 返回 Range 或整文件响应。"""

        def log_message(self, *args):
            """抑制请求日志输出。"""
            return

        def do_GET(self):
            """处理 GET：按 Range 头返回分块或整文件，并记录状态。"""
            match = re.fullmatch(r"bytes=(\d+)-(\d+)", self.headers.get("Range", ""))
            start, end = map(int, match.groups()) if match else (0, len(data) - 1)
            probe = match and start == end == 0
            ranged = bool(match and mode != "ignore" and (mode != "large_ignore" or probe))
            if probe and mode == "bad_probe":
                ranged = True
            if not ranged:
                start, end = 0, len(data) - 1
            expected = end - start + 1
            with lock:
                if match:
                    state["ranges"].append((start, end))
                if ranged and not probe:
                    state["active"] += 1
                    state["peak"] = max(state["peak"], state["active"])
                if not ranged:
                    state["full"] += 1
            try:
                self.send_response(206 if ranged else 200)
                changed = ranged and not probe and start == streams.PART_SIZE
                self.send_header("ETag", '"changed"' if changed and mode == "etag" else '"wheel"')
                if ranged:
                    actual_end = end - 1 if (probe and mode == "bad_probe") or (changed and mode == "content_range") else end
                    self.send_header("Content-Range", f"bytes {start}-{actual_end}/{len(data)}")
                if changed and mode == "short":
                    expected -= 1
                self.send_header("Content-Length", str(expected))
                self.end_headers()
                if delay and ranged and not probe and start == 0:
                    later_finished.wait(3)
                    time.sleep(0.9)
                body = data[start:start + expected]
                if changed and mode == "corrupt":
                    body = bytes([body[0] ^ 1]) + body[1:]
                if changed and mode == "truncated":
                    body = body[:-1]
                chunk_size = slow_bytes or max(1, len(body))
                for offset in range(0, len(body), chunk_size):
                    self.wfile.write(body[offset:offset + chunk_size])
                    if slow_bytes:
                        time.sleep(.02)
                if ranged and not probe:
                    with lock:
                        state["completed"].append(start)
                    if start:
                        later_finished.set()
            except (BrokenPipeError, ConnectionResetError):
                return
            finally:
                if ranged and not probe:
                    with lock:
                        state["active"] -= 1

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        url = f"http://127.0.0.1:{server.server_port}/torch.whl"

        class Client(httpx.Client):
            """改写 stream 目标地址的 httpx 客户端。"""

            @contextmanager
            def stream(self, method, _url, **kwargs):
                """将请求重定向到本地回环源地址。"""
                with super().stream(method, url, **kwargs) as response:
                    yield response

        # 仅出站接缝把已授权合成主机重定向到这个真实回环 HTTP 夹具。
        # 生产固定地址另行测试。
        pinned = ResolvedOutboundUrl("fixture.example", "1.1.1.1", 443, "https://fixture.example/torch.whl", "https")
        with patch.object(outbound, "resolve_target", return_value=pinned), patch.object(
                outbound, "client_for", side_effect=lambda target, **kwargs: Client(trust_env=False, **kwargs)):
            try:
                yield state
            finally:
                server.shutdown()
                thread.join(3)


class RangeStreamTests(TransactionTestCase):
    """基于 Range 的分块下载与存储行为。"""

    def setUp(self):
        """预置源组、产物与允许源。"""
        self.group = SourceGroup.objects.create(group_id="range", name="range")
        self.data = b"".join(bytes([number]) * streams.PART_SIZE for number in range(5)) + b"tail"
        self.digest = hashlib.sha256(self.data).hexdigest()
        self.artifact = catalog.ensure_artifact(
            catalog.ensure_snapshot(self.group, "torch"), kind=Artifact.KIND_WHEEL,
            original_filename="torch.whl", source_url="https://fixture.example/torch.whl",
            sha256=self.digest,
        )
        self.group.allowed_origins.create(url=self.artifact.source_url, sha256=self.digest)

    def test_range_out_of_order_uses_bounded_threads_and_reconstructs(self):
        """乱序 Range 使用有界线程并重组数据。"""
        progress = Mock()
        with origin(self.data, delay=True) as state:
            chunks = list(streams._read_file(self.artifact, progress=progress))
        progress.set_workers.assert_called_once_with(streams.RANGE_WORKERS)
        self.assertEqual(chunks[0], len(self.data))
        self.assertEqual(b"".join(chunks[1:]), self.data)
        self.assertGreaterEqual(state["peak"], 2)
        self.assertLessEqual(state["peak"], streams.RANGE_WORKERS)
        self.assertNotEqual(state["completed"][0], 0)
        self.assertIn((0, 0), state["ranges"])
        self.assertEqual(len([pair for pair in state["ranges"] if pair != (0, 0)]), 6)

    def test_ignored_range_and_bad_probe_fall_back_to_serial(self):
        """忽略 Range 与坏探测回退串行。"""
        for mode in ("ignore", "bad_probe"):
            with self.subTest(mode=mode), origin(self.data, mode=mode) as state:
                chunks = list(streams._read_file(self.artifact))
                self.assertEqual(b"".join(chunks[1:]), self.data)
                self.assertEqual(len(state["ranges"]), 1)
                self.assertEqual(state["peak"], 0)

    def test_tiny_range_supported_but_full_range_not_supported_falls_back(self):
        """小 Range 支持但整文件 Range 不支持时回退。"""
        progress = Mock()
        with origin(self.data, mode="large_ignore") as state:
            chunks = list(streams._read_file(self.artifact, progress=progress))
        progress.reset.assert_called_once()
        self.assertEqual(b"".join(chunks[1:]), self.data)
        self.assertIn((0, 0), state["ranges"])
        self.assertGreater(len(state["ranges"]), 1)

    def test_missing_digest_does_not_parallelize(self):
        """缺摘要时不并行。"""
        self.group.allowed_origins.update(sha256="")
        self.artifact.sha256 = ""
        with origin(self.data) as state:
            chunks = list(streams._read_file(self.artifact))
        self.assertEqual(b"".join(chunks[1:]), self.data)
        self.assertEqual(state["ranges"], [])

    def test_legacy_host_and_prior_digest_do_not_parallelize(self):
        """旧主机与历史摘要不并行。"""
        self.group.allowed_origins.all().delete()
        self.group.file_hosts = ["fixture.example"]
        self.group.save(update_fields=["file_hosts"])
        with origin(self.data) as state:
            chunks = list(streams._read_file(self.artifact))
        self.assertEqual(b"".join(chunks[1:]), self.data)
        self.assertEqual(state["ranges"], [])

    def test_middle_range_rejects_changed_etag_and_wrong_lengths(self):
        """中段 Range 拒绝变化的 ETag 与错误长度。"""
        for mode in ("etag", "short", "content_range"):
            with self.subTest(mode=mode), origin(self.data, mode=mode):
                chunks = streams._read_file(self.artifact)
                try:
                    self.assertEqual(next(chunks), len(self.data))
                    self.assertEqual(next(chunks), self.data[:streams.PART_SIZE])
                    with self.assertRaises(streams.RangeUnavailable):
                        next(chunks)
                finally:
                    chunks.close()

    def test_truncated_206_body_fails_without_combining_other_ranges(self):
        """截断的 206 响应体失败且不合并其他 Range。"""
        with origin(self.data, mode="truncated"):
            chunks = streams._read_file(self.artifact)
            try:
                self.assertEqual(next(chunks), len(self.data))
                self.assertEqual(next(chunks), self.data[:streams.PART_SIZE])
                with self.assertRaises(httpx.RemoteProtocolError):
                    next(chunks)
            finally:
                chunks.close()

    def test_range_cancellation_stops_producers(self):
        """取消 Range 时停止生产者。"""
        stopped = threading.Event()
        with origin(self.data, slow_bytes=128 * 1024) as state:
            with ThreadPoolExecutor(max_workers=1) as pool:
                result = pool.submit(lambda: list(streams._read_file(self.artifact, cancelled=stopped.is_set)))
                deadline = time.monotonic() + 5
                while state["peak"] < 2 and time.monotonic() < deadline:
                    time.sleep(.02)
                self.assertGreaterEqual(state["peak"], 2)
                stopped.set()
                with self.assertRaisesRegex(catalog.CatalogError, "取消"):
                    result.result(timeout=5)

    def _storage(self):
        """构造隔离真实 S3 测试端点（未配置则跳过）。"""
        endpoint = os.getenv("TENON_RANGE_TEST_S3")
        if not endpoint:
            self.skipTest("isolated real S3 test endpoint not configured")
        client = Minio(endpoint, access_key="fixture-access", secret_key="fixture-password", secure=False)
        bucket = "range-" + uuid4().hex
        client.make_bucket(bucket)
        return client, bucket

    def test_real_s3_reinstall_defers_recovery_until_first_use(self):
        from src.apps.plugin.models import Plugin
        from src.apps.package_proxy.models import PreheatJob
        from src.apps.package_proxy.services import maintenance
        from src.apps.package_proxy.services.preheat_files import preheat_files
        from src.apps.package_proxy.tasks import handle_stream

        client, bucket = self._storage()
        plugin = Plugin.objects.create(name="sample-owner", version="1")
        job = PreheatJob.objects.create(requested_by="plugin:sample-owner", plugin_id=plugin.name,
            status="succeeded", idempotency_key="sample-owner-1", requirements_text="torch")
        job.items.create(artifact=self.artifact, filename=self.artifact.original_filename, canonical_name="torch",
                         result="succeeded")
        with origin(self.data), patch.object(streams, "get_s3_client", return_value=client), \
             patch.object(streams, "get_s3_bucket", return_value=bucket), patch.multiple(
                 "src.util.s3Utils", get_s3_client=lambda: client, get_s3_presign_client=lambda: client,
                 get_s3_bucket=lambda: bucket, _prefer_local_write=lambda key: False,
             ):
            streams.download(catalog.claim_download(self.artifact, holder="worker"))
            locked = preheat_files(job, "lock")
            self.assertEqual(maintenance.run_lru_cleanup(target_free_bytes=1).evicted, 0)
            plugin.delete()
            self.assertEqual(maintenance.run_lru_cleanup(target_free_bytes=1).evicted, 1)
            with patch("src.apps.workers.task_queue.TaskQueue.enqueue") as enqueue:
                Plugin.objects.create(name="sample-owner", version="2")
                self.artifact.refresh_from_db()
                self.assertEqual(self.artifact.status, "missing")
                enqueue.assert_not_called()
                self.assertEqual(preheat_files(job, "sign")["status"], "restoring")
                self.assertEqual(preheat_files(job, "sign")["status"], "restoring")
                enqueue.assert_called_once()
                self.assertTrue(handle_stream(enqueue.call_args.args[2])["claimed"])
            signed = preheat_files(job, "sign")
            self.assertEqual(signed["sha256"], locked["sha256"])
            self.assertEqual(self.artifact.locks.count(), 1)
            with httpx.stream("GET", signed["files"][0]["presigned_url"], trust_env=False) as response:
                response.raise_for_status()
                digest = hashlib.sha256()
                for chunk in response.iter_bytes():
                    digest.update(chunk)
                self.assertEqual(digest.hexdigest(), self.digest)

    def test_real_s3_cursor_speed_and_digest(self):
        """真实 S3 游标速度与摘要。"""
        client, bucket = self._storage()
        self.group.allowed_origins.all().delete()
        self.artifact.source_mirror = Mirror.objects.create(group=self.group, index_url="https://mirror.example/simple/")
        self.artifact.save(update_fields=["source_mirror"])
        claim = catalog.claim_download(self.artifact, holder="worker")

        def download():
            """在后台线程执行共享下载，结束后关闭数据库连接。"""
            try:
                streams.download(claim)
            finally:
                connections.close_all()

        with origin(self.data, delay=True, slow_bytes=256 * 1024), patch.object(
            streams, "get_s3_client", return_value=client
        ), patch.object(streams, "get_s3_bucket", return_value=bucket):
            with ThreadPoolExecutor(max_workers=1) as pool:
                result = pool.submit(download)
                observed = False
                readable = False
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline and not result.done():
                    claim.attempt.refresh_from_db()
                    sample = read_sample(claim.attempt)
                    self.assertLessEqual(sample.get("received_bytes", 0), len(self.data))
                    if sample.get("received_bytes", 0) > 0 and sample.get("download_bps", 0) > 0 and claim.attempt.available_bytes == 0:
                        self.assertEqual(claim.attempt.reserved_bytes, len(self.data))
                        self.assertIsNone(catalog.claim_download(self.artifact, holder="second-reader"))
                        observed = True
                    if claim.attempt.result == "pending" and claim.attempt.available_bytes >= streams.PART_SIZE:
                        self.assertEqual(claim.attempt.available_bytes % streams.PART_SIZE, 0)
                        response = client.get_object(bucket, streams.part_key(claim.attempt, 0), length=64)
                        try:
                            self.assertEqual(response.read(), self.data[:64])
                        finally:
                            response.close()
                            response.release_conn()
                        readable = True
                    if observed and readable:
                        break
                    time.sleep(.05)
                self.assertTrue(observed, "network progress must precede the committed S3 cursor")
                self.assertTrue(readable, "reader can access only the contiguous committed parts")
                result.result(timeout=30)
        self.artifact.refresh_from_db()
        self.assertEqual(self.artifact.status, Artifact.STATUS_READY)
        self.assertEqual(self.artifact.sha256, self.digest)
        claim.attempt.refresh_from_db()
        self.assertEqual(claim.attempt.result, "succeeded")
        self.assertTrue(catalog.claim_download(self.artifact, holder="second-reader").already_ready)
        self.assertEqual(read_sample(claim.attempt), {})
        response = client.get_object(bucket, self.artifact.object_key)
        try:
            digest = hashlib.sha256(response.read()).hexdigest()
        finally:
            response.close()
            response.release_conn()
        self.assertEqual(digest, self.digest)

    def test_real_s3_no_ready_object_on_corruption(self):
        """损坏时真实 S3 不产生就绪对象。"""
        client, bucket = self._storage()
        claim = catalog.claim_download(self.artifact, holder="worker")
        with origin(self.data, mode="corrupt"), patch.object(
            streams, "get_s3_client", return_value=client
        ), patch.object(streams, "get_s3_bucket", return_value=bucket):
            with self.assertRaisesRegex(catalog.CatalogError, "摘要校验"):
                streams.download(claim)
        self.artifact.refresh_from_db()
        self.assertEqual(self.artifact.status, Artifact.STATUS_MISSING)
        self.assertFalse(self.artifact.object_key)
        claim.attempt.refresh_from_db()
        self.assertEqual(claim.attempt.result, "failed")
        self.assertTrue(all(obj.object_name.startswith("pip-cache/.parts/") for obj in client.list_objects(bucket, recursive=True)))
