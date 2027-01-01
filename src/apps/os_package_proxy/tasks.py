"""系统包代理 worker：由签名清单驱动所有回源与解析任务。"""
from __future__ import annotations

import tempfile
from itertools import islice
from uuid import UUID
import httpx
from django.db import transaction
from django.utils import timezone
from src.apps.workers.task_queue import task_handler
from .models import MetadataFileEntry, OsArtifact, PackageIndexEntry, PackageAdvisoryEntry, Repository
from .services import apt_metadata, yum_metadata, catalog, storage, health
from .services.metadata import Package, open_index
from .services.routing import RepoPath, components, yum_path


def _route(repo: Repository,path: str) -> RepoPath:
    if repo.format=="yum":
        return yum_path(path,variable=repo.use_path_variables,releasevers=repo.allowed_releasevers,basearches=repo.allowed_basearches)
    components(path)
    return RepoPath("",path)


def _top(repo: Repository,mirror,part: str,name: str) -> bytes:
    path=part+"/"+name if part else name
    with health.fetch(mirror,_route(repo,path)) as response:
        blob=bytearray()
        for chunk in response.iter_raw(chunk_size=65536):
            if len(blob)+len(chunk)>(16 if repo.format=="apk" else 4)*1024**2:
                raise ValueError("发布清单过大")
            blob.extend(chunk)
        return bytes(blob)


@task_handler("os_package_proxy:refresh")
def refresh(payload: dict) -> dict[str,str]:
    """选择同一个已登记镜像取得签名与元数据，失败保留上一代。"""
    if set(payload)!={"repository","entry_key"}:
        raise ValueError("刷新参数无效")
    repo=Repository.objects.get(pk=UUID(payload["repository"]),repo_mode="proxy")
    part=payload["entry_key"]
    if part not in catalog.partitions(repo):
        raise ValueError("仓库分区无效")
    from django.core.cache import cache
    current=repo.releases.filter(entry_key=part,is_current=True).values_list("pk",flat=True).first()
    enabled=list(repo.mirrors.filter(enabled=True))
    key=health.outage_key(repo,part,current,enabled) if enabled and current else None
    unavailable=set()
    last=None
    for mirror in health.ranked(repo):
        try:
            if repo.format=="apk":
                from .services.apk_metadata import index_names
                raw={}
                for name in index_names(repo):
                    try:raw[name]=_top(repo,mirror,part,name);break
                    except httpx.HTTPStatusError as exc:
                        if exc.response.status_code!=404:raise
                if not raw:raise ValueError("上游 APK 索引不存在")
            elif repo.format=="apt":
                raw={}
                try:
                    raw["InRelease"]=_top(repo,mirror,part,"InRelease")
                except httpx.HTTPStatusError as exc:
                    if exc.response.status_code!=404:
                        raise
                try:
                    raw["Release"]=_top(repo,mirror,part,"Release")
                    raw["Release.gpg"]=_top(repo,mirror,part,"Release.gpg")
                except httpx.HTTPStatusError as exc:
                    if exc.response.status_code!=404 or not raw.get("InRelease"):
                        raise
                    raw.pop("Release",None)
            else:
                raw={name:_top(repo,mirror,part,name) for name in ("repomd.xml","repomd.xml.asc")}
            release=catalog.insert_release(repo,part,raw,mirror=mirror)
            if key:cache.delete(key)
            return {"release":str(release.pk)}
        except (ValueError,httpx.HTTPError,PermissionError) as exc:
            last=type(exc).__name__
            if health.transient_failure(exc):unavailable.add(mirror.pk)
    if key:
        # An untried cooling mirror is not proof of outage. Never infer
        # availability failure from rejected signatures, auth or TLS failures.
        if unavailable=={m.pk for m in enabled}:cache.set(key,True,timeout=60)
        else:cache.delete(key)
    raise ValueError(f"没有可用的已验证发布清单：{last or 'no_mirror'}")


def _upsert(entries: list[Package],release,group_prefix: str) -> None:
    new=[PackageIndexEntry(repository_id=release.repository_id,release_partition=release.entry_key,
        relative_path=group_prefix+p.path,expected_sha256=p.sha256,expected_index_digest=p.sha256,size_bytes=p.size,package_name=p.name,
        architecture=p.arch,epoch_version_release=p.version,depends_json=list(p.requires),
        provides_json=list(p.provides),is_security_update=p.security) for p in entries]
    PackageIndexEntry.objects.bulk_create(new,update_conflicts=True,
        unique_fields=("repository","release_partition","relative_path","expected_index_digest"),
        update_fields=("size_bytes","package_name","architecture","epoch_version_release","depends_json","provides_json","is_security_update"),
        batch_size=128)
    identities={(r.relative_path,r.expected_sha256) for r in new}
    stored=PackageIndexEntry.objects.filter(repository_id=release.repository_id,release_partition=release.entry_key,
        relative_path__in=[p for p,_ in identities],expected_sha256__in=[h for _,h in identities]).values_list("pk","relative_path","expected_sha256")
    through=PackageIndexEntry.releases.through
    through.objects.bulk_create([through(packageindexentry_id=pk,metadatarelease_id=release.pk) for pk,p,h in stored if (p,h) in identities],
                                ignore_conflicts=True,batch_size=128)


@task_handler("os_package_proxy:parse")
def parse_index(payload: dict) -> dict[str,str]:
    """先从私有 S3 复制到有界临时文件，解析事务不持锁等待外部 IO。"""
    if set(payload)!={"metadata"}:
        raise ValueError("解析参数无效")
    meta=MetadataFileEntry.objects.select_related("release__repository").get(pk=UUID(payload["metadata"]))
    if meta.parse_status in ("none","parsed"):
        return {"status":meta.parse_status}
    repo=meta.release.repository
    from .services import transit
    art=OsArtifact.objects.filter(repository=repo,expected_sha256=meta.expected_sha256,status="ready").first()
    temporary=transit.status(repo.pk,meta.expected_sha256,meta.size_bytes) if transit.configured() else None
    if not art and not (temporary and temporary["state"]=="transit"):raise ValueError("没有完整验证的索引")
    # by-hash 别名没有压缩后缀，使用同代、同摘要的规范路径。
    if "/by-hash/" in meta.relative_path:
        meta=MetadataFileEntry.objects.filter(release=meta.release,expected_sha256=meta.expected_sha256).exclude(
            relative_path__contains="/by-hash/").get()
    with tempfile.TemporaryFile() as local:
        with (transit.open_verified(repo.pk,meta.expected_sha256,meta.size_bytes) if temporary and temporary["state"]=="transit" else storage.read(art.object_key)) as remote:
            left=meta.size_bytes
            while chunk:=remote.read(min(left+1,65536)):
                left-=len(chunk)
                if left<0:
                    raise ValueError("索引读取超过签名长度")
                local.write(chunk)
            if left:
                raise ValueError("对象存储索引不完整")
        local.seek(0)
        with open_index(local,meta.relative_path) as stream, transaction.atomic():
            locked=MetadataFileEntry.objects.select_for_update().get(pk=meta.pk)
            if locked.parse_status=="parsed":
                return {"status":"parsed"}
            if meta.index_kind=="updateinfo_xml":
                for aid,severity,cves,fixed in yum_metadata.advisories(stream):
                    PackageAdvisoryEntry.objects.update_or_create(release=meta.release,advisory_id=aid,
                        defaults=dict(severity=severity,cve_ids=cves,fixed_packages_json=fixed))
            elif meta.index_kind in ("packages","primary_xml"):
                feed=(apt_metadata.packages(stream,security=meta.release.entry_key.endswith("-security"))
                      if meta.index_kind=="packages" else yum_metadata.packages(stream))
                prefix=meta.release.entry_key.removesuffix("repodata") if repo.format=="yum" else ""
                while batch:=list(islice(feed,128)):
                    _upsert(batch,meta.release,prefix)
            MetadataFileEntry.objects.filter(release=meta.release,expected_sha256=meta.expected_sha256,
                index_kind=meta.index_kind).update(parse_status="parsed")
    return {"status":"parsed"}


@task_handler("os_package_proxy:download")
def download(payload: dict) -> dict[str,str]:
    """Worker 复查来源与摘要后单飞下载，索引在提交后交给独立解析任务。"""
    if set(payload)!={"artifact","metadata","package"} or bool(payload["metadata"])==bool(payload["package"]):
        raise ValueError("下载参数无效")
    art=OsArtifact.objects.select_related("repository").get(pk=UUID(payload["artifact"]))
    repo=art.repository
    if repo.repo_mode!="proxy":
        raise ValueError("托管包不能回源")
    row=None
    if payload["metadata"]:
        row=MetadataFileEntry.objects.select_related("release").get(pk=UUID(payload["metadata"]),release__repository=repo,expected_sha256=art.expected_sha256)
        path=row.relative_path
        mirror_id=row.release.upstream_mirror_id
    else:
        pkg=PackageIndexEntry.objects.get(pk=UUID(payload["package"]),repository=repo,expected_sha256=art.expected_sha256)
        path=pkg.relative_path
        mirror_id=pkg.releases.filter(is_current=True).values_list("upstream_mirror_id",flat=True).first()
    if art.status!="ready":
        errors=[]
        for mirror in sorted(health.ranked(repo),key=lambda m:m.pk!=mirror_id):
            try:ticket=storage.claim(art.pk)
            except storage.CapacityFull:
                from .services import transit
                result=transit.enqueue("meta" if row else "package",row.pk if row else pkg.pk,size=art.size_bytes)
                if result["state"]=="capacity":transit.capacity(repo.pk,art.expected_sha256)
                return {"status":result["state"]}
            if not ticket.owner:
                return {"status":"shared"}
            try:
                def source():
                    with health.fetch(mirror,_route(repo,path),package=row is None) as response:
                        yield from response.iter_raw(chunk_size=65536)
                storage.ingest(ticket,source())
                break
            except (ValueError,httpx.HTTPError) as exc:
                errors.append(type(exc).__name__)
        else:
            raise ValueError("没有可用的上游制品："+",".join(errors))
    if row and row.parse_status=="pending":
        catalog._queue("parse",{"metadata":str(row.pk)},str(row.pk))
    return {"status":"ready"}
