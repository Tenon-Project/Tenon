"""预热 worker 内的任务本地 Simple 索引服务（供 pip 解析器使用）。"""

import hashlib
import html
import secrets
import threading
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import quote, unquote, urlsplit

from django.db import close_old_connections, connections, transaction
from django.utils import timezone
from packaging.utils import canonicalize_name

from src.apps.package_proxy.models import Artifact, DownloadAttempt, PreheatJob
from src.util.s3Utils import get_s3_bucket, get_s3_client
from . import catalog, index_refresh, leases, streams, upstream
from .preheats import PreheatError, attempt_active, update_progress


def fetch_or_join(artifact, job, stopped, deadline):
    """加入独立的共享下载；本预热取消不终止其他任务依赖的下载。"""
    from src.apps.workers.task_queue import TaskQueue

    def cancelled():
        """判断预热是否已取消、超时或尝试已失效。"""
        return stopped.is_set() or time.monotonic() >= deadline or not attempt_active(job)

    attempt = None
    last_received: dict = {}

    def record_transfer(current):
        """把共享下载进度写入任务进度（代次变化时丢弃旧样本）。"""
        from .transfer_progress import read_sample
        key = (current.pk, current.generation)
        if last_received.get("key") != key:
            last_received.clear()
            last_received["key"] = key
        sample = read_sample(current)
        if type(sample.get("received_bytes")) is int:
            last_received["received_bytes"] = sample["received_bytes"]
        elif "received_bytes" in last_received:
            sample = {"received_bytes": last_received["received_bytes"]}
        update_progress(job, stage="fetch_file", package=artifact.snapshot.canonical_name,
            filename=artifact.original_filename, source=artifact.source_url, group=artifact.group.name,
            downloaded_bytes=current.available_bytes, total_bytes=current.reserved_bytes,
            transfer=sample, shared=True)

    while time.monotonic() < deadline:
        if cancelled():
            raise PreheatError("预热已取消")
        artifact.refresh_from_db()
        if artifact.status == Artifact.STATUS_READY:
            return artifact
        if attempt is not None:
            attempt.refresh_from_db()
            if attempt.result == DownloadAttempt.RESULT_FAILED:
                raise PreheatError(attempt.failure_reason or "共享文件下载失败")
            if attempt.result == DownloadAttempt.RESULT_PENDING and timezone.now() - (attempt.heartbeat or attempt.claimed_at) <= timezone.timedelta(seconds=leases.ATTEMPT_LEASE_SECONDS):
                record_transfer(attempt)
                time.sleep(0.5)
                continue
            attempt = None
        with transaction.atomic():
            if not PreheatJob.objects.select_for_update().filter(pk=job.pk, attempt_count=job.attempt_count,
                    status=PreheatJob.STATUS_RESOLVING).exists():
                raise PreheatError("预热已取消")
            claim = catalog.claim_download(artifact, holder="online")
        if claim is not None:
            if claim.already_ready:
                return claim.artifact
            attempt = claim.attempt
            try:
                TaskQueue.enqueue("package_download", "package_proxy:stream", {"attempt_id": str(attempt.pk)},
                                  idempotency_key=f"pip-stream:{attempt.pk}")
            except Exception:
                catalog.fail_attempt(artifact, generation=claim.generation, reason="enqueue")
                raise
        else:
            attempt = artifact.attempts.order_by("-generation").first()
        if attempt is not None:
            # 只读取共享任务的原始进度，取消不修改共享下载。
            record_transfer(attempt)
        time.sleep(0.5)
    raise PreheatError("等待共享下载超时")


@contextmanager
def local_index(job, mirror, direct=()):
    """在回环地址起任务本地 Simple 索引服务，供 pip 解析与下载。

    直链条目须在当前源组授权且为 wheel 文件；服务绑定随机端口与
    随机路径前缀，退出时停止服务、汇总并抛出首个阶段错误。

    Yields:
        （索引页基址, 直链地址到本地路由的映射）二元组。

    Raises:
        PreheatError: 直链未授权、服务清理超时或下载阶段失败。
    """
    prefix = "/" + secrets.token_hex(24)
    files = {}
    links_by_url = {}
    for entry in direct:
        from .simple_index import IndexFileEntry
        origin = mirror.group.allowed_origins.filter(enabled=True, url=entry.direct_url).first()
        if not origin:
            raise PreheatError("预热直链未获当前源组授权")
        filename = unquote(urlsplit(origin.url).path.split("/")[-1])
        if not filename.endswith(".whl") or "/" in filename or "\\" in filename:
            raise PreheatError("预热直链只允许 wheel 文件")
        route = f"{prefix}/files/{secrets.token_hex(16)}/{quote(filename)}"
        files[route] = (entry.canonical, IndexFileEntry(
            filename, origin.url, {"sha256": origin.sha256} if origin.sha256 else {},
            None, None, None, False, None,
        ), None)
        links_by_url[origin.url] = route + (f"#sha256={origin.sha256}" if origin.sha256 else "")
    errors = []
    stopped = threading.Event()
    deadline = time.monotonic() + 3600

    class Handler(BaseHTTPRequestHandler):
        """任务本地索引服务请求处理器（静默访问日志）。"""

        timeout = 30

        def log_message(self, format, *args):
            """禁用默认访问日志，避免请求细节外泄。"""
            return

        def do_GET(self):
            """处理索引页与文件下载请求，并同步任务进度与错误。"""
            close_old_connections()
            path = urlsplit(self.path).path
            name = filename = ""
            stage = "resolve_index"
            source_url = mirror.index_url
            try:
                if not attempt_active(job):
                    raise PreheatError("预热已取消")
                if path.startswith(prefix + "/simple/"):
                    name = canonicalize_name(path[len(prefix + "/simple/"):].strip("/"), validate=True)
                    update_progress(job, stage=stage, package=name, source=source_url, group=mirror.group.name)
                    merged = index_refresh.collect_group_entries(mirror.group, name)
                    if not merged.any_success:
                        if merged.failure is not None:
                            raise merged.failure
                        raise upstream.PackageNotFound("组内镜像均未收录该包")
                    links = []
                    for entry, source in index_refresh.select_group_entries(merged.entries).values():
                        if not entry.filename.endswith(".whl") or "/" in entry.filename:
                            continue
                        key = hashlib.sha256(entry.url.encode()).hexdigest()
                        route = f"{prefix}/files/{key}/{quote(entry.filename)}"
                        files[route] = (name, entry, source)
                        sha = entry.hashes.get("sha256")
                        suffix = f"#sha256={sha}" if sha else ""
                        attrs = ' data-yanked=""' if entry.yanked else ""
                        if entry.requires_python:
                            attrs += f' data-requires-python="{html.escape(entry.requires_python)}"'
                        links.append(f'<a href="{html.escape(route+suffix)}"{attrs}>{html.escape(entry.filename)}</a>')
                    body = ("<html><body>" + "\n".join(links) + "</body></html>").encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                elif path in files:
                    name, entry, source = files[path]
                    stage, filename, source_url = "fetch_file", entry.filename, entry.url
                    update_progress(job, stage=stage, package=name, filename=filename, source=source_url, group=mirror.group.name)
                    snapshot = catalog.ensure_snapshot(mirror.group, name, policy_revision=mirror.group.policy_revision)
                    artifact = catalog.ensure_artifact(
                        snapshot, kind=Artifact.KIND_WHEEL, original_filename=entry.filename,
                        source_url=entry.url, source_mirror=source, sha256=entry.hashes.get("sha256", "")
                    )
                    ready = fetch_or_join(artifact, job, stopped, deadline)
                    update_progress(job, stage="read_cache", package=name, filename=filename, source=source_url,
                                    group=mirror.group.name, downloaded_bytes=ready.size_bytes, total_bytes=ready.size_bytes)
                    if not Artifact.objects.filter(pk=ready.pk, status=Artifact.STATUS_READY,
                                                   download_generation=ready.download_generation).update(
                        read_until=timezone.now()+streams.READ_WINDOW, last_accessed_at=timezone.now()
                    ):
                        raise PreheatError("预热对象已更改")
                    response = get_s3_client().get_object(get_s3_bucket(), ready.object_key)
                    try:
                        self.send_response(200)
                        self.send_header("Content-Length", str(ready.size_bytes))
                        self.send_header("Content-Type", "application/octet-stream")
                        self.end_headers()
                        for block in response.stream(65536):
                            if stopped.is_set() or time.monotonic() >= deadline:
                                return
                            self.wfile.write(block)
                    finally:
                        response.close()
                        response.release_conn()
                else:
                    self.send_error(404)
            except upstream.PackageNotFound:
                self.send_error(404)
            except (BrokenPipeError, ConnectionResetError):
                return
            except Exception as exc:
                code = exc.reason if isinstance(exc, PreheatError) else type(exc).__name__
                update_progress(job, stage=stage, package=name, filename=filename, source=source_url,
                                group=mirror.group.name, error_code=code)
                errors.append((exc, stage, name, filename, source_url))
                self.send_error(503)
            finally:
                connections.close_all()

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        server.timeout = 0.1

        def serve():
            """循环处理请求直至停止信号置位。"""
            while not stopped.is_set():
                server.handle_request()

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        try:
            base = f"http://127.0.0.1:{server.server_port}"
            yield base + prefix + "/simple/", {url: base + route for url, route in links_by_url.items()}
        finally:
            stopped.set()
            thread.join(timeout=35)
            if thread.is_alive():
                raise PreheatError("预热请求清理超时")
        if errors:
            first, stage, name, filename, source_url = errors[0]
            code = first.reason if isinstance(first, PreheatError) else type(first).__name__
            update_progress(job, stage=stage, package=name, filename=filename, source=source_url,
                            group=mirror.group.name, error_code=code)
            raise PreheatError(code) from first
