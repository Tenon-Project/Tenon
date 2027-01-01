"""通过各自已登记出站通道采样镜像；结果从不含口令或 URL 查询。"""
from __future__ import annotations

import time
from collections.abc import Iterator
from contextlib import contextmanager
from urllib.parse import urljoin
import httpx
from django.utils import timezone
from src.apps.core.outbound import transport
from src.apps.core.outbound.credentials import decrypt_pair
from src.apps.core.outbound.proxy import ProxyRoute
from src.apps.core.validation.network_rules import SSRFBlockedError
from src.apps.os_package_proxy.models import RepoMirror, Repository
from .routing import RepoPath, upstream_path


@contextmanager
def fetch(mirror: RepoMirror, route: RepoPath, *, package: bool=False, sample: bool=False) -> Iterator[httpx.Response]:
    """每一跳在打开连接之前校验 HTTPS origin；不同源域不转发认证头。"""
    if not mirror.enabled or mirror.repository.repo_mode!="proxy":
        raise ValueError("镜像不可用")
    url=upstream_path(mirror.base_url,route)
    first=transport.origin(url)
    repo=mirror.repository
    allow={transport.origin(value) for value in (repo.package_hosts if package else repo.metadata_hosts)}
    proxy=None
    if mirror.proxy_url:
        pair=decrypt_pair("os_repo_proxy_credential",mirror.encrypted_proxy_credentials) if mirror.has_proxy_credentials else None
        proxy=ProxyRoute(mirror.proxy_url,pair)
    for hop in range(4):
        current=transport.origin(url)
        if current not in allow:
            raise SSRFBlockedError("目标域名未登记")
        target=transport.resolve_target(url,private_origins=(first,))
        auth=decrypt_pair("os_repo_mirror_credential",mirror.encrypted_credentials) if current==first and mirror.has_credentials else None
        headers={"Accept-Encoding":"identity"}
        if sample:
            headers["Range"]="bytes=0-65535"
        from .preheat_parallel import on_host
        on_host(url)
        with transport.client_for(target,timeout=httpx.Timeout(20,connect=5),proxy=proxy) as client:
            with client.stream("GET",url,headers=headers,auth=auth) as response:
                if response.status_code in (301,302,303,307,308):
                    if hop==3 or not response.headers.get("location"):
                        raise ValueError("上游重定向无效")
                    url=urljoin(url,response.headers["location"])
                    continue
                response.raise_for_status()
                yield response
                return


def ranked(repo: Repository) -> list[RepoMirror]:
    """冷却期源不参选；有稳定主键破平局。"""
    now=timezone.now()
    return sorted((m for m in repo.mirrors.filter(enabled=True) if m.retry_at is None or m.retry_at<=now),
        key=lambda m:({"healthy":0,"unknown":1,"degraded":2,"down":3}.get(m.health_status,4),-(m.download_bps or 0),
                      m.latency_ms if m.latency_ms is not None else 2**31,m.priority,str(m.pk)))


def transient_failure(error: Exception) -> bool:
    """Only network availability errors, not integrity, TLS or policy violations."""
    import ssl
    seen=set();cause=error
    while cause is not None and id(cause) not in seen:
        seen.add(id(cause))
        if isinstance(cause,(ssl.SSLError,SSRFBlockedError)) or "CERTIFICATE_VERIFY_FAILED" in str(cause).upper():
            return False
        cause=cause.__cause__ or cause.__context__
    if isinstance(error,httpx.HTTPStatusError):
        status=error.response.status_code
        return status in (408,429) or 500<=status<600
    return isinstance(error,(httpx.TimeoutException,httpx.NetworkError))


def outage_key(repo,partition,release_id,mirrors):
    import hashlib,json
    # Hash relevant trust, route and credential versions; never store or log credentials.
    facts=[(str(m.pk),m.base_url,m.proxy_url,m.encrypted_credentials,m.encrypted_proxy_credentials) for m in mirrors]
    witness=[str(repo.pk),partition,str(release_id),repo.gpg_public_key,repo.signing_public_keys_json,
             repo.metadata_hosts,sorted(facts)]
    return "osrepo:upstream-outage:"+hashlib.sha256(json.dumps(witness,sort_keys=True).encode()).hexdigest()


def outage_snapshot(repo,partition,release_id):
    from django.core.cache import cache
    return bool(cache.get(outage_key(repo,partition,release_id,repo.mirrors.filter(enabled=True))))


def probe(mirror: RepoMirror, route: RepoPath) -> bool:
    """限量采样顶层文件，失败仅记录状态与短时冷却。"""
    now=timezone.now()
    start=time.monotonic()
    try:
        with fetch(mirror,route,sample=True) as response:
            latency=int(1000*(time.monotonic()-start))
            size=0
            for chunk in response.iter_raw(chunk_size=8192):
                size+=len(chunk)
                if size>=65536:
                    break
        if not size:
            raise ValueError("探测返回空响应")
        result=dict(health_status="healthy",latency_ms=latency,download_bps=int(size/max(time.monotonic()-start,0.001)),
                    retry_at=None)
    except (ValueError,httpx.HTTPError,SSRFBlockedError):
        from datetime import timedelta
        result=dict(health_status="degraded",retry_at=now+timedelta(seconds=60),download_bps=None,latency_ms=None)
    RepoMirror.objects.filter(pk=mirror.pk,base_url=mirror.base_url,proxy_url=mirror.proxy_url,
        encrypted_proxy_credentials=mirror.encrypted_proxy_credentials,encrypted_credentials=mirror.encrypted_credentials
        ).update(health_checked_at=now,**result)
    return result["health_status"]=="healthy"
