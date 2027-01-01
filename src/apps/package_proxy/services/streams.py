"""共享文件传输：pip 与预热任务按下载代次条件发布，分片落 S3。"""

import hashlib
import io
import time
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from urllib.parse import urljoin, urlsplit

import httpx
from django.db import DatabaseError, connections, transaction
from django.db.models import Sum, Q
from django.utils import timezone
from minio.commonconfig import ComposeSource
from minio.error import MinioException
from redis.exceptions import RedisError
from urllib3.exceptions import HTTPError

from src.apps.package_proxy.models import Artifact, CachePolicy, DownloadAttempt
from src.apps.core.validation.network_rules import SSRFBlockedError
from src.util.logger import Log
from src.util.redis_client import get_redis_client
from src.util.s3Utils import get_s3_bucket, get_s3_client
from . import catalog, health, maintenance, outbound, upstream
from .transfer_progress import TransferProgress

MAX_BYTES = 8 * 1024**3
PART_SIZE = 8 * 1024 * 1024
RANGE_WORKERS = 4
RANGE_MIN_BYTES = 32 * 1024 * 1024
READ_WINDOW = timedelta(minutes=15)
STORAGE_ERRORS = (MinioException, HTTPError, OSError)


def channel(attempt):
    """构造下载进度通知的 Redis 频道名（按下载尝试隔离）。"""
    return f"pip_stream:{attempt.pk}"


def part_key(attempt, number):
    """构造分片临时对象的对象键（按尝试与分片号隔离）。"""
    return f"pip-cache/.parts/{attempt.pk}/{number:06d}"


def notify(attempt):
    """发布代次变更通知（Redis 失败仅告警，不影响下载本体）。"""
    try:
        get_redis_client(write=True).publish(channel(attempt), str(attempt.generation))
    except RedisError as exc:
        Log.warning("pip 分片通知失败: {}", type(exc).__name__)


def _reserve(attempt, total):
    """事务内登记下载预留容量（超容量上限即拒绝）。

    Raises:
        maintenance.CapacityError: 缓存空间不足。
        catalog.CatalogError: 下载已被其他代次接管。
    """
    with transaction.atomic():
        policy = CachePolicy.objects.select_for_update().get(pk=1)
        active = DownloadAttempt.objects.filter(result=DownloadAttempt.RESULT_PENDING)
        if policy.max_cache_bytes:
            reserved = active.exclude(pk=attempt.pk).aggregate(n=Sum("reserved_bytes"))["n"] or 0
            if maintenance.current_usage_bytes() + reserved + total > policy.max_cache_bytes:
                raise maintenance.CapacityError("缓存空间不足")
        if not active.filter(pk=attempt.pk).update(reserved_bytes=total, heartbeat=timezone.now()):
            raise catalog.CatalogError("下载已被接管")


def _chunks(artifact, *, cancelled=None, progress=None, reserve=None):
    """产出安装包字节流：首个元素为总长度，其后为分片。

    直链走登记授权读取；镜像回源时换源前必须摘要匹配，已发布
    分片后的失败不再切换镜像。

    Yields:
        首个元素为文件总字节数，其后为分片字节。
    """
    if artifact.group.allowed_origins.filter(url=artifact.source_url).exists():
        yield from _read_file(artifact, cancelled=cancelled, progress=progress)
        return
    candidates = health.ranked_mirrors(artifact.group)
    if artifact.source_mirror_id is None:
        matches = [m for m in artifact.group.mirrors.all() if urlsplit(m.index_url)[:2] == urlsplit(artifact.source_url)[:2]]
        if len(matches) == 1:
            artifact.source_mirror = matches[0]
        elif not matches and not candidates:
            yield from _read_file(artifact, cancelled=cancelled, progress=progress)
            return
    failure = upstream.UpstreamError("无可用的同组文件来源")
    sent = False
    for mirror in sorted(candidates, key=lambda item: item.pk != artifact.source_mirror_id):
        if cancelled and cancelled():
            raise catalog.CatalogError("下载已取消")
        try:
            if mirror.pk != artifact.source_mirror_id:
                if not artifact.sha256:
                    continue
                page = upstream.fetch_project_page(mirror, artifact.snapshot.canonical_name).page
                entry = next((row for row in page.files if row.filename == artifact.original_filename
                              and row.hashes.get("sha256") == artifact.sha256), None)
                if entry is None:
                    continue
                artifact.source_url = entry.url
            artifact.source_mirror = mirror
            if progress:
                progress.reset()
            response = _read_file(artifact, cancelled=cancelled, progress=progress)
            try:
                total = next(response)
                if reserve:
                    reserve(total)
                first = next(response, None)
                if not first:
                    raise upstream.UpstreamError("安装包内容为空")
                sent = True
                yield total
                yield first
                yield from response
            finally:
                response.close()
            return
        except (httpx.HTTPError, upstream.UpstreamError, upstream.SimpleIndexError) as exc:
            failure = exc
            if not isinstance(exc, upstream.PackageNotFound):
                retry = exc.retry_after if isinstance(exc, upstream.UpstreamError) else None
                health._apply(mirror, "degraded" if retry else "down", note=type(exc).__name__, retry=retry)
            if sent:
                raise
    raise failure


class RangeUnavailable(upstream.UpstreamError):
    """上游未按要求返回精确的单个字节范围分片。"""


def _range_part(target, url, auth, total, start, end, etag, deadline, stopped, *, progress=None, mirror=None):
    """抓取单个精确字节范围分片（校验 206、Content-Range 与 ETag）。

    Returns:
        分片字节内容。

    Raises:
        RangeUnavailable: 上游未按范围响应或长度不一致。
        catalog.CatalogError: 下载取消或超时。
    """
    headers = {"Accept-Encoding": "identity", "Range": f"bytes={start}-{end}"}
    if etag:
        headers["If-Range"] = etag
    expected = end - start + 1
    if stopped() or time.monotonic() >= deadline:
        raise catalog.CatalogError("下载取消或超时")
    # 每个连接仍固定到同一已校验的最终 URL/IP。
    with outbound.mirror_client(target, mirror, timeout=httpx.Timeout(15, connect=10),
                             headers=headers) as client, client.stream(
                                 "GET", url, auth=auth, follow_redirects=False,
                             ) as response:
        if (response.status_code != 206 or
                response.headers.get("content-range") != f"bytes {start}-{end}/{total}" or
                response.headers.get("content-encoding", "identity").lower() != "identity" or
                (etag and response.headers.get("etag") != etag)):
            raise RangeUnavailable("上游未提供一致的文件分片")
        length = response.headers.get("content-length")
        if length is not None and length != str(expected):
            raise RangeUnavailable("上游分片长度不一致")
        buf = bytearray()
        for data in response.iter_raw():
            if stopped() or time.monotonic() >= deadline:
                raise catalog.CatalogError("下载取消或超时")
            if len(buf) + len(data) > expected:
                raise RangeUnavailable("上游分片超过预期长度")
            buf.extend(data)
            if progress:
                progress.add(len(data))
        if len(buf) != expected:
            raise RangeUnavailable("上游分片长度不一致")
        return bytes(buf)


def _range_chunks(target, url, auth, total, etag, deadline, *, cancelled=None, progress=None, mirror=None):
    """并发预取至多 RANGE_WORKERS 个分片，按文件偏移顺序释放。"""
    abort = threading.Event()

    def stopped():
        """合并内部中止信号与外部取消判断。"""
        return abort.is_set() or bool(cancelled and cancelled())

    def part(number):
        """抓取第 number 个分片（结尾由总长度截断）。"""
        start = number * PART_SIZE
        return _range_part(target, url, auth, total, start,
                           min(total, start + PART_SIZE) - 1, etag, deadline,
                           stopped, progress=progress, mirror=mirror)

    count = (total + PART_SIZE - 1) // PART_SIZE
    with ThreadPoolExecutor(max_workers=RANGE_WORKERS, thread_name_prefix="pip-range") as executor:
        inflight = {number: executor.submit(part, number)
                    for number in range(min(RANGE_WORKERS, count))}
        try:
            for number in range(count):
                if stopped():
                    raise catalog.CatalogError("下载已取消")
                yield inflight.pop(number).result()
                next_number = number + RANGE_WORKERS
                if next_number < count:
                    inflight[next_number] = executor.submit(part, next_number)
        finally:
            abort.set()
            for future in inflight.values():
                future.cancel()


def _read_file(artifact, *, cancelled=None, progress=None):
    """流式读取安装包文件：首个元素为总长度，其后为分片。

    重定向逐次校验；直链保持显式授权，镜像源可跟随公共 CDN。
    满足条件时先做范围能力探测，再切换并发分片下载。

    Yields:
        首个元素为文件总字节数，其后为分片字节。

    Raises:
        upstream.UpstreamError: 授权失效、响应无效或重定向超限。
        catalog.CatalogError: 下载取消或超时。
    """
    hosts = upstream._host_set(artifact.group.index_hosts) | upstream._host_set(artifact.group.file_hosts)
    url = artifact.source_url
    origin = artifact.group.allowed_origins.filter(url=url).first()
    mirror = artifact.source_mirror
    if mirror and (not mirror.enabled or mirror.group_id != artifact.group_id):
        raise upstream.UpstreamError("镜像授权已失效")
    if origin:
        if not origin.enabled or (origin.sha256 and artifact.sha256 != origin.sha256):
            raise upstream.UpstreamError("文件授权已失效")
        hosts = upstream._host_set([origin.url])
    try:
        mirror_origin = outbound.origin(mirror.index_url) if mirror else None
        private_origins = ((outbound.origin(origin.url),) if origin else
                           (mirror_origin,) if mirror_origin else ())
        for _ in range(upstream.MAX_REDIRECTS + 1):
            if urlsplit(url).scheme != urlsplit(artifact.source_url).scheme:
                raise upstream.UpstreamError("禁止文件下载协议变更")
            # 登记直链保持其显式授权；经登记镜像发现的
            # 文件可跟随公共 CDN 地址。
            if origin or not mirror:
                upstream._assert_host_allowed(url, hosts, kind="文件")
            if origin or not mirror:
                target = outbound.resolve_target(url, private_origins=private_origins)
            else:
                target = outbound.resolve_pypi_hop(url,mirror.index_url,hosts,private_origins=private_origins)
            auth = None
            if not origin and mirror and mirror.has_credentials and outbound.origin(url) == mirror_origin:
                from ..utils.crypto import decrypt_mirror_credentials
                auth = decrypt_mirror_credentials(mirror.encrypted_credentials)
            selected_mirror = None if origin else mirror
            with outbound.mirror_client(target, selected_mirror, timeout=httpx.Timeout(15, connect=10),
                                     headers={"Accept-Encoding": "identity"}) as client, client.stream(
                                         "GET", url, auth=auth, follow_redirects=False,
                                     ) as response:
                if response.is_redirect:
                    if origin:
                        hosts = upstream._host_set(origin.allowed_redirect_hosts)
                    if not response.headers.get("location"):
                        raise upstream.UpstreamError("文件重定向无效")
                    url = urljoin(url, response.headers["location"])
                    continue
                if response.status_code == 404:
                    raise upstream.PackageNotFound("文件未收录")
                if response.status_code == 429:
                    raise upstream.UpstreamError("文件限流", retry_after=upstream._retry_after_seconds(response.headers.get("retry-after")))
                if response.status_code != 200 or "text/html" in response.headers.get("content-type", ""):
                    raise upstream.UpstreamError("安装包响应无效")
                total = int(response.headers.get("content-length", "0"))
                yield total
                buf = bytearray()
                deadline = time.monotonic() + 3600
                # 即使服务端给出强 ETag，也要求完整的登记摘要；
                # 绝不跨镜像拼接文件。
                digest = artifact.sha256 or ""
                etag = response.headers.get("etag", "")
                etag = etag if etag.startswith('"') and etag.endswith('"') else None
                trusted_digest = (origin.sha256 == digest if origin else mirror is not None)
                if (artifact.kind == Artifact.KIND_WHEEL and trusted_digest and len(digest) == 64 and
                        RANGE_MIN_BYTES <= total <= MAX_BYTES and
                        response.headers.get("content-encoding", "identity").lower() == "identity"):
                    try:
                        _range_part(target, url, auth, total, 0, 0, etag, deadline,
                                    lambda: bool(cancelled and cancelled()), mirror=selected_mirror)
                    except (RangeUnavailable, httpx.HTTPError):
                        # 原始完整响应仍打开；能力探测失败
                        # 尚未释放任何文件字节。
                        pass
                    else:
                        if progress:
                            progress.set_workers(min(RANGE_WORKERS, (total + PART_SIZE - 1) // PART_SIZE))
                        ranged = _range_chunks(target, url, auth, total, etag, deadline,
                                               cancelled=cancelled, progress=progress, mirror=selected_mirror)
                        try:
                            try:
                                first = next(ranged)
                            except (RangeUnavailable, httpx.HTTPError):
                                # 部分源接受小探测却拒绝完整范围；
                                # 此时尚未发布任何分片。
                                if progress:
                                    progress.reset()
                            else:
                                response.close()
                                yield first
                                yield from ranged
                                return
                        finally:
                            ranged.close()
                check = 0
                for data in response.iter_raw():
                    now = time.monotonic()
                    if now > deadline or (now >= check and cancelled and cancelled()):
                        raise catalog.CatalogError("下载取消或超时")
                    check = now + 1 if now >= check else check
                    if progress:
                        progress.add(len(data))
                    view = memoryview(data)
                    while view:
                        take = min(PART_SIZE - len(buf), len(view))
                        buf.extend(view[:take])
                        view = view[take:]
                        if len(buf) == PART_SIZE:
                            yield bytes(buf)
                            buf.clear()
                if buf:
                    yield bytes(buf)
                return
    except SSRFBlockedError as exc:
        raise upstream.UpstreamError("上游文件网络地址不安全") from exc
    raise upstream.UpstreamError("安装包重定向次数超限")


def _heartbeat(attempt_id, stop):
    """周期续租下载尝试心跳（尝试被接管时停止续租）。"""
    from .leases import ATTEMPT_LEASE_SECONDS

    try:
        while not stop.wait(ATTEMPT_LEASE_SECONDS / 3):
            try:
                if not DownloadAttempt.objects.filter(pk=attempt_id, result="pending").update(heartbeat=timezone.now()):
                    return
            except DatabaseError as exc:
                Log.warning("pip 下载续租失败: {}", type(exc).__name__)
                connections.close_all()
    finally:
        connections.close_all()


def download(claim, *, cancelled=None):
    """执行一次下载：启心跳线程后传输，结束（含异常）即停心跳。"""
    stop = threading.Event()
    heartbeat = threading.Thread(target=_heartbeat, args=(claim.attempt.pk, stop), daemon=True)
    heartbeat.start()
    try:
        _transfer(claim, cancelled=cancelled)
    finally:
        stop.set()
        heartbeat.join(timeout=5)


def _write_object(operation, *, cancelled=None):
    """带退避重试的对象存储写入（至多 3 次；取消即停止）。"""
    for retry in range(3):
        try:
            return operation()
        except STORAGE_ERRORS as exc:
            Log.warning("pip 对象存储写入失败: {}, attempt={}", type(exc).__name__, retry + 1)
            if retry == 2 or (cancelled and cancelled()):
                raise
            time.sleep(0.5 * 2**retry)


def _transfer(claim, *, cancelled=None):
    """只发布完整的独立对象；读取方在文件结束时切换到最终键。"""
    artifact, attempt = claim.artifact, claim.attempt
    final_key = f"pip-cache/{artifact.group_id}/{artifact.pk}/{attempt.pk}"
    digest = hashlib.sha256()
    sources = []
    size = 0
    started = time.monotonic()
    deadline = started + 3600
    progress = TransferProgress(attempt)
    chunks = None
    reserved_total = None

    def reserve(total):
        """校验总长上限并登记容量预留（同一总长只登记一次）。"""
        nonlocal reserved_total
        if not 0 <= total <= MAX_BYTES:
            raise catalog.CatalogError("文件超过 8 GiB 上限")
        if reserved_total != total:
            maintenance.ensure_capacity_for(total)
            _reserve(attempt, total)
            reserved_total = total

    try:
        CachePolicy.load()
        client, bucket = get_s3_client(), get_s3_bucket()
        chunks = _chunks(artifact, cancelled=cancelled, progress=progress, reserve=reserve)
        total = next(chunks)
        reserve(total)
        for number, data in enumerate(chunks):
            if cancelled and cancelled():
                raise catalog.CatalogError("预热已取消")
            if time.monotonic() > deadline or size + len(data) > MAX_BYTES:
                raise catalog.CatalogError("文件超过分片上限")
            size += len(data)
            if size > total:
                _reserve(attempt, size)
            digest.update(data)
            key = part_key(attempt, number)
            result = _write_object(
                lambda: client.put_object(bucket, key, io.BytesIO(data), len(data), part_size=PART_SIZE),
                cancelled=cancelled,
            )
            sources.append(ComposeSource(bucket, key, match_etag=result.etag))
            # 完整摘要与最终对象确认前，末尾分片保持不可见。
            available = size if total and size < total else size - len(data)
            if not artifact.sha256:
                available = 0
            if not DownloadAttempt.objects.filter(pk=attempt.pk, result="pending").update(
                available_bytes=available, heartbeat=timezone.now()
            ):
                raise catalog.CatalogError("下载已被接管")
            notify(attempt)
        if not size or (total and size != total) or (artifact.sha256 and digest.hexdigest() != artifact.sha256):
            raise catalog.CatalogError("文件长度或摘要校验失败")
        if cancelled and cancelled():
            raise catalog.CatalogError("预热已取消")
        if artifact.source_mirror_id:
            artifact.group.mirrors.filter(pk=artifact.source_mirror_id,
                                          encrypted_credentials=artifact.source_mirror.encrypted_credentials).update(
                download_bps=int(size / max(0.001, time.monotonic() - started))
            )
        _write_object(lambda: client.compose_object(bucket, final_key, sources), cancelled=cancelled)
        if cancelled and cancelled():
            raise catalog.CatalogError("预热已取消")
        if not catalog.publish_artifact(
            artifact, generation=claim.generation, object_key=final_key,
            sha256=digest.hexdigest(), size_bytes=size
        ):
            client.remove_object(bucket, final_key)
            raise catalog.CatalogError("下载已被接管")
    except Exception as exc:
        Log.warning("pip 取件失败: attempt={}, error={}", attempt.pk, type(exc).__name__)
        reason = "unavailable" if isinstance(exc, STORAGE_ERRORS) else type(exc).__name__
        if isinstance(exc, maintenance.CapacityError):
            reason = "capacity"
        catalog.fail_attempt(artifact, generation=claim.generation, reason=reason)
        raise
    finally:
        if chunks is not None:
            chunks.close()
        progress.finish()
        notify(attempt)


def cleanup_parts(limit=32, *, storage_available=True):
    """清理过期分片与失败尝试对象（保留可读窗口内的分片）。"""
    from .leases import ATTEMPT_LEASE_SECONDS
    cutoff = timezone.now() - timedelta(seconds=ATTEMPT_LEASE_SECONDS)
    stale = DownloadAttempt.objects.filter(result="pending").filter(
        Q(heartbeat__lt=cutoff) | Q(heartbeat=None, claimed_at__lt=cutoff)
    )
    for pk, artifact_id in stale.values_list("pk", "artifact_id")[:limit]:
        with transaction.atomic():
            Artifact.objects.select_for_update().filter(pk=artifact_id).first()
            attempt = stale.select_for_update().filter(pk=pk).first()
            if attempt:
                catalog.fail_attempt(attempt.artifact, generation=attempt.generation, reason="租约过期")
    if not storage_available:
        return
    rows = DownloadAttempt.objects.filter(
        finished_at__lt=timezone.now() - READ_WINDOW, cleaned_at=None,
    ).order_by("finished_at")
    for attempt in rows[:limit]:
        client, bucket = get_s3_client(), get_s3_bucket()
        prefix = f"pip-cache/.parts/{attempt.pk}/"
        for obj in client.list_objects(bucket, prefix=prefix, recursive=True):
            client.remove_object(bucket, obj.object_name)
        if attempt.result == DownloadAttempt.RESULT_FAILED:
            key = f"pip-cache/{attempt.artifact.group_id}/{attempt.artifact_id}/{attempt.pk}"
            if not Artifact.objects.filter(object_key=key).exists():
                client.remove_object(bucket, key)
        DownloadAttempt.objects.filter(pk=attempt.pk).update(cleaned_at=timezone.now())
