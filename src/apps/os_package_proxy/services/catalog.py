"""按仓库、分区和签名代次解析授权目录；不允许从任意路径回源。"""
from __future__ import annotations

import hashlib
import io
from datetime import timedelta
from functools import partial
from email.utils import format_datetime
from uuid import UUID
from django.db import transaction
from django.utils import timezone
from src.apps.workers.task_queue import TaskQueue
from src.apps.os_package_proxy.models import (
    CachePolicy, MetadataFileEntry, MetadataRelease, OsArtifact, PackageIndexEntry,
    RepoGroupMembership, RepoMirror, Repository,
)
from . import apt_metadata,yum_metadata,pgp_signer,storage,health,transit
from .routing import components,yum_path
from .snapshots import partitions
from .metadata import IndexFile


def root_path(repo: Repository, name: str) -> tuple[str,str] | None:
    """只认可预配置分区的顶层发布与签名文件。"""
    parts=components(name)
    if repo.format=="apk":
        from .apk_metadata import index_names
        part="/".join(parts[:-1])
        return (part,parts[-1]) if part in partitions(repo) and parts[-1] in index_names(repo) else None
    allowed=("InRelease","Release","Release.gpg") if repo.format=="apt" else ("repomd.xml","repomd.xml.asc")
    partition="/".join(parts[:-1])
    if parts[-1] in allowed and partition in partitions(repo):
        return partition,parts[-1]
    return None


def insert_release(repo: Repository, key: str, raw: dict[str,bytes], *, mirror: RepoMirror | None=None,
                   before_publish=None) -> MetadataRelease:
    """在事务外验签并落对象，之后一笔事务切换元数据与白名单。"""
    if repo.format=="apk":
        from .apk_catalog import publish
        return publish(repo,key,raw,mirror=mirror,before_publish=before_publish)
    if key not in partitions(repo):
        raise ValueError("未登记的仓库分区")
    if repo.format=="apt":
        clear=pgp_signer.verified(raw["InRelease"],repo.gpg_public_key) if "InRelease" in raw else None
        detached=pgp_signer.verified(raw["Release"],repo.gpg_public_key,raw["Release.gpg"]) if "Release" in raw else None
        if clear is not None and detached is not None and clear.rstrip(b"\r\n")!=detached.rstrip(b"\r\n"):
            raise ValueError("两种 APT 顶层签名清单不一致")
        content=clear if clear is not None else detached
        if content is None or set(raw)-{"InRelease","Release","Release.gpg"}:
            raise ValueError("不完整的签名 Release")
        entries=apt_metadata.release_entries(content,key)
    else:
        if set(raw)!={"repomd.xml","repomd.xml.asc"}:
            raise ValueError("不完整的签名 repomd")
        content=pgp_signer.verified(raw["repomd.xml"],repo.gpg_public_key,raw["repomd.xml.asc"])
        entries=yum_metadata.release_entries(io.BytesIO(content))
    # 顶层发布的原始字节也参与代次身份，签名更新不会复用旧原文。
    h=hashlib.sha256()
    for filename,blob in sorted(raw.items()):
        h.update(filename.encode()+b"\0"+hashlib.sha256(blob).digest())
    sha=h.hexdigest()
    files:dict[str,IndexFile]={}
    prefix=key.removesuffix("repodata") if repo.format=="yum" else ""
    for item in entries:
        path=prefix+item.path
        if path in files and files[path]!=item:
            raise ValueError("签名清单路径冲突")
        files[path]=item
        if len(files)>20000:
            raise ValueError("顶层清单过大")
    if not files:
        raise ValueError("签名清单没有可用的索引")
    objects={}
    for name,data in raw.items():
        obj,checksum=storage.put_small(repo.pk,data)
        objects[name]={"key":obj,"sha256":checksum,"size":len(data)}
    with transaction.atomic():
        current_repo=Repository.objects.select_for_update().get(pk=repo.pk)
        if current_repo.gpg_public_key!=repo.gpg_public_key:
            raise ValueError("同步期间仓库签名密钥发生变化")
        release,created=MetadataRelease.objects.get_or_create(repository=repo,entry_key=key,content_sha256=sha,
            defaults=dict(raw_objects=objects,upstream_mirror=mirror,expires_at=timezone.now()+timedelta(seconds=repo.metadata_ttl_seconds)))
        if created:
            MetadataFileEntry.objects.bulk_create([MetadataFileEntry(release=release,relative_path=path,
                 expected_sha256=i.sha256,size_bytes=i.size,index_kind=i.kind,
                 parse_status="pending" if i.kind!="auxiliary" else "none") for path,i in files.items()],batch_size=256)
        if before_publish:
            before_publish(current_repo,release)
        MetadataRelease.objects.filter(repository=repo,entry_key=key,is_current=True).exclude(pk=release.pk).update(is_current=False,replaced_at=timezone.now())
        release.is_current=True
        release.expires_at=timezone.now()+timedelta(seconds=repo.metadata_ttl_seconds)
        release.save(update_fields=("is_current","expires_at"))
        return release


def _queue(kind: str, body: dict[str,str], key: str) -> None:
    TaskQueue.enqueue("package_index" if kind in ("refresh","parse","alpine_advisories") else "package_download","os_package_proxy:"+kind,body,
                      coalesce_key="osrepo:"+kind+":"+key)


def _ready(name: str, checksum: str, size: int, modified=None) -> dict:
    result={"state":"ready","url":storage.signed_url(name),"sha256":checksum,"size":size}
    if modified:
        from datetime import timezone as utc
        result["last_modified"]=format_datetime(modified.astimezone(utc.utc),usegmt=True)
    return result


def resolve(member: RepoGroupMembership,path: str, *, offset: int=0, generation: int=0) -> dict | None:
    """已授权会话每次取件按所属组代次解析；缓存未就绪只入队不阻塞 HTTP。"""
    parts=components(path)
    repo=member.repository
    if repo.format=="yum":
        yum_path(path,variable=repo.use_path_variables,releasevers=repo.allowed_releasevers,basearches=repo.allowed_basearches)
    now=timezone.now()
    releases=MetadataRelease.objects.filter(repository=repo)
    pinned=member.group.is_frozen
    if pinned:
        releases=releases.filter(pk__in=member.pinned_releases_json.values())
    top=root_path(repo,path)
    if top:
        entry,name=top
        q=releases.filter(entry_key=entry)
        release=q.first() if pinned else q.filter(is_current=True).first()
        if (release is None or release.expires_at<now) and not pinned and repo.repo_mode=="proxy":
            _queue("refresh",{"repository":str(repo.pk),"entry_key":entry},str(repo.pk)+":"+entry)
            if not release:
                return {"state":"pending"}
            max_stale=CachePolicy.objects.values_list("stale_if_error_max_seconds",flat=True).first()
            if release.expires_at+timedelta(seconds=604800 if max_stale is None else max_stale)<now:
                return {"state":"pending"}
            # Stale-if-error is not stale-while-refreshing. A signed historic
            # manifest is eligible only after every enabled mirror failed this generation.
            if not health.outage_snapshot(repo,entry,release.pk):return {"state":"pending"}
        if release is None:
            return None
        info=release.raw_objects.get(name)
        if info and repo.repo_mode=="proxy" and transit.degraded():
            return transit.status(repo.pk,info["sha256"],info["size"]) or transit.enqueue("top",release.pk,name,size=info["size"])
        return _ready(info["key"],info["sha256"],info["size"],release.last_modified or release.fetched_at) if info else None
    if not pinned:
        from django.db.models import Q
        from django.db.models import Subquery,OuterRef
        keep=max(2,min(32,CachePolicy.objects.values_list("metadata_retention_generations",flat=True).first() or 2))
        recent=MetadataRelease.objects.filter(repository=repo,entry_key=OuterRef("entry_key")).order_by("-is_current","-fetched_at").values("pk")[:keep]
        releases=releases.filter(Q(pk__in=Subquery(recent))|Q(replaced_at__gte=now-timedelta(minutes=30)))
    meta=MetadataFileEntry.objects.filter(release__in=releases,relative_path=path).select_related("release").order_by("-release__is_current","-release__fetched_at").first()
    package=None
    if not meta:
        package=PackageIndexEntry.objects.filter(releases__in=releases,repository=repo,relative_path=path).order_by(
            "-releases__is_current","-releases__fetched_at").first()
        if not package:
            if parts[-1].endswith((".deb",".rpm",".udeb")) and MetadataFileEntry.objects.filter(release__in=releases,parse_status="pending").exists():
                return {"state":"pending"}
            return None
    source=meta or package
    if source and not source.expected_sha256:
        if repo.format!="apk" or not package or repo.repo_mode!="proxy":return None
        from django.core.cache import cache
        if cache.get("osrepo:apk-full:"+str(package.pk)):return {"state":"capacity"}
        _queue("apk_fetch",{"package":str(package.pk)},str(package.pk))
        return {"state":"pending"}
    row,_=OsArtifact.objects.get_or_create(repository=repo,expected_sha256=source.expected_sha256,
                                           defaults={"size_bytes":source.size_bytes})
    if row.size_bytes!=source.size_bytes:
        raise ValueError("清单长度冲突")
    if offset < 0 or offset % storage.PART or offset >= row.size_bytes and offset:
        raise ValueError("无效的分片位置")
    if generation and generation != row.download_generation:
        return {"state":"restarted"}
    if repo.repo_mode=="proxy" and transit.configured():
        bypass=transit.status(repo.pk,row.expected_sha256,row.size_bytes)
        if bypass:return bypass
        if transit.degraded():return transit.enqueue("meta" if meta else "package",source.pk,size=source.size_bytes)
    if row.status=="missing" and not transit.configured() and transit.capacity_known(repo.pk,row.expected_sha256):return {"state":"capacity"}
    if row.status=="ready":
        if not OsArtifact.objects.filter(pk=row.pk,status="ready").update(last_access_at=now,read_until=now+timedelta(minutes=5)):
            return {"state":"pending"}
        modified=(meta.release.fetched_at if meta else package.releases.filter(pk__in=releases).order_by("-fetched_at").values_list("fetched_at",flat=True).first())
        return {**_ready(row.object_key,row.expected_sha256,row.size_bytes,modified),"generation":row.download_generation}
    if package and row.status=="fetching":
        if offset+storage.PART<=row.available_bytes and offset+storage.PART<row.size_bytes:
            key=f"{storage.PREFIX}.parts/{row.pk}/{row.download_generation}/{offset//storage.PART}"
            return {"state":"part","url":storage.signed_url(key),"sha256":row.expected_sha256,
                    "size":row.size_bytes,"generation":row.download_generation,"offset":offset}
        return {"state":"pending"}
    if repo.repo_mode=="hosted":
        return None
    _queue("download",{"artifact":str(row.pk),"metadata":str(meta.pk) if meta else "",
                       "package":str(package.pk) if package else ""},str(row.pk))
    return {"state":"pending"}
