"""Task-local Simple API for pip's resolver inside a preheat worker."""

import hashlib
import html
import secrets
import threading
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import quote, unquote, urlsplit

from django.db import close_old_connections, connections
from django.utils import timezone
from packaging.utils import canonicalize_name

from src.apps.package_proxy.models import Artifact, PreheatJob
from src.util.s3Utils import get_s3_bucket, get_s3_client
from . import catalog, health, streams, upstream
from .preheats import PreheatError


def fetch_or_join(artifact, job, stopped, deadline):
    def cancelled():
        return stopped.is_set() or time.monotonic() >= deadline or not PreheatJob.objects.filter(pk=job.pk, status=PreheatJob.STATUS_RESOLVING).exists()

    while time.monotonic() < deadline:
        if cancelled():
            raise PreheatError("预热已取消")
        claim = catalog.claim_download(artifact, holder=f"preheat:{job.pk}")
        if claim is not None:
            if not claim.already_ready:
                streams.download(claim, cancelled=cancelled)
            artifact.refresh_from_db()
            if artifact.status == Artifact.STATUS_READY:
                return artifact
            raise PreheatError("文件未发布")
        time.sleep(0.5)
    raise PreheatError("等待共享下载超时")


@contextmanager
def local_index(job, mirror, direct=()):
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
        timeout = 30

        def log_message(self, format, *args):
            return

        def do_GET(self):
            close_old_connections()
            path = urlsplit(self.path).path
            try:
                if path.startswith(prefix + "/simple/"):
                    name = canonicalize_name(path[len(prefix + "/simple/"):].strip("/"), validate=True)
                    source, response = health.fetch_with_source(mirror, name)
                    page = response.page
                    links = []
                    for entry in page.files:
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
                    snapshot = catalog.ensure_snapshot(mirror.group, name, policy_revision=mirror.group.policy_revision)
                    artifact = catalog.ensure_artifact(
                        snapshot, kind=Artifact.KIND_WHEEL, original_filename=entry.filename,
                        source_url=entry.url, source_mirror=source, sha256=entry.hashes.get("sha256", "")
                    )
                    ready = fetch_or_join(artifact, job, stopped, deadline)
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
            except Exception as exc:
                errors.append(exc)
                self.send_error(503)
            finally:
                connections.close_all()

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        server.timeout = 0.1

        def serve():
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
            raise PreheatError(f"预热取件失败: {type(errors[0]).__name__}") from errors[0]
