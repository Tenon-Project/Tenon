"""Authorize each APK by a signed release; quarantine unknown full-file digests."""
from __future__ import annotations
import hashlib
import io
import tempfile
from datetime import timedelta
from itertools import islice
from uuid import UUID
import httpx
from django.db import transaction
from django.db.models import Sum
from django.utils import timezone
from src.apps.workers.task_queue import task_handler
from ..models import ApkTransferReservation, CachePolicy, MetadataRelease, OsArtifact, PackageIndexEntry, Repository
from . import apk_metadata as apk
from . import apk_native,health,storage,transit
from .routing import RepoPath


def publish(repo,key,raw,*,mirror=None,before_publish=None):
    if key not in apk.partitions(repo) or len(raw)!=1:raise ValueError("APK 仓库分区错误")
    filename,blob=next(iter(raw.items()))
    if filename not in apk.index_names(repo):raise ValueError("APK 顶层文件未列入白名单")
    entries=list(apk.v2_index(io.BytesIO(blob),repo.signing_public_keys_json) if filename=="APKINDEX.tar.gz" else
                 apk_native.v3_index(blob,repo.signing_public_keys_json,alpine=repo.apk_layout=="alpine"))
    if not entries or len({p.filename for p in entries})!=len(entries):raise ValueError("APK 索引为空或存在重复包名/版本路径")
    obj,sha=storage.put_small(repo.pk,blob)
    # Include filename and rotate-safe receipt in the generation identity.
    generation=hashlib.sha256(filename.encode()+b"\0"+bytes.fromhex(sha)).hexdigest()
    now=timezone.now()
    with transaction.atomic():
        current=Repository.objects.select_for_update().get(pk=repo.pk)
        if repo.signing_public_keys_json!=current.signing_public_keys_json or key not in apk.partitions(current):raise ValueError("APK 仓库策略已变化")
        rel,created=MetadataRelease.objects.get_or_create(repository=repo,entry_key=key,content_sha256=generation,defaults={
            "raw_objects":{filename:{"key":obj,"sha256":sha,"size":len(blob)}},"upstream_mirror":mirror,
            "expires_at":now+timedelta(seconds=repo.metadata_ttl_seconds)})
        if created:
            source=iter(entries)
            while batch:=list(islice(source,128)):
                rows=[PackageIndexEntry(repository=repo,release_partition=key,relative_path=key+"/"+p.filename,
                    expected_sha256="",expected_index_digest=p.checksum,digest_kind=p.kind,size_bytes=p.size,package_name=p.name,source_package=p.origin or p.name,
                    architecture=p.arch,epoch_version_release=p.version,depends_json=list(p.depends),provides_json=list(p.provides)) for p in batch]
                # Savepoint protected collision: preserve existing computed full digest and existing immutable package metadata.
                PackageIndexEntry.objects.bulk_create(rows,ignore_conflicts=True,batch_size=128)
                by={(p.relative_path,p.expected_index_digest):p for p in PackageIndexEntry.objects.filter(repository=repo,
                    release_partition=key,relative_path__in=[p.relative_path for p in rows],expected_index_digest__in=[p.expected_index_digest for p in rows])}
                refs=[]
                through=PackageIndexEntry.releases.through
                for p in rows:
                    match=by[(p.relative_path,p.expected_index_digest)]
                    attrs=("digest_kind","size_bytes","package_name","architecture","epoch_version_release","depends_json","provides_json")
                    if any(getattr(p,a)!=getattr(match,a) for a in attrs):raise ValueError("APK 相同索引摘要出现冲突元数据")
                    refs.append(through(metadatarelease_id=rel.pk,packageindexentry_id=match.pk))
                through.objects.bulk_create(refs,ignore_conflicts=True,batch_size=128)
        if before_publish:before_publish(current,rel)
        if repo.apk_layout=="alpine" and repo.repo_mode=="proxy" and "https://secdb.alpinelinux.org" in current.metadata_hosts and rel.advisory_state in ("not_configured","unavailable","pending"):
            rel.advisory_state="pending"
            from .catalog import _queue
            transaction.on_commit(lambda: _queue("alpine_advisories",{"release":str(rel.pk)},str(rel.pk)),robust=True)
        MetadataRelease.objects.filter(repository=repo,entry_key=key,is_current=True).exclude(pk=rel.pk).update(is_current=False,replaced_at=now)
        rel.is_current=True;rel.replaced_at=None;rel.expires_at=now+timedelta(seconds=repo.metadata_ttl_seconds)
        rel.save(update_fields=("is_current","replaced_at","expires_at","advisory_state"))
    return rel


def identity(p):
    return apk.ApkRow(p.package_name,p.epoch_version_release,p.architecture,p.size_bytes,p.expected_index_digest,
                      p.digest_kind,tuple(p.depends_json),tuple(p.provides_json))


@transaction.atomic
def reserve(p):
    policy,_=CachePolicy.objects.get_or_create(pk=1)
    policy=CachePolicy.objects.select_for_update().get(pk=policy.pk)
    if p.expected_sha256:return None
    now=timezone.now()
    ApkTransferReservation.objects.filter(expires_at__lt=now).delete()
    q=ApkTransferReservation.objects.all()
    if q.filter(package=p).exists():return None
    used=OsArtifact.objects.filter(status__in=("ready","fetching","deleting")).aggregate(n=Sum("size_bytes"))["n"] or 0
    held=q.aggregate(n=Sum("size_bytes"))["n"] or 0
    overflow=held+used+p.size_bytes>policy.max_cache_bytes
    bypass=policy.online_fallback_on_full and transit.configured() and p.size_bytes<=transit.MAX and held+p.size_bytes<=transit.SLOTS*transit.MAX
    if q.count()>=8 or (overflow and not bypass):raise storage.CapacityFull("APK 验证空间不足")
    return q.create(package=p,size_bytes=p.size_bytes,expires_at=now+timedelta(minutes=10))


@task_handler("os_package_proxy:apk_fetch")
def fetch_package(payload):
    if set(payload)!={"package"}:raise ValueError("APK 下载参数无效")
    p=PackageIndexEntry.objects.select_related("repository").get(pk=UUID(payload["package"]),repository__format="apk",repository__repo_mode="proxy")
    repo=p.repository
    rel=p.releases.order_by("-is_current","-is_pinned","-fetched_at").first()
    if not rel:raise ValueError("APK 不属于可验证的索引")
    from django.core.cache import cache
    try:res=reserve(p)
    except storage.CapacityFull:
        cache.set("osrepo:apk-full:"+str(p.pk),True,timeout=30)
        return {"status":"capacity"}
    if res is None:return {"status":"shared"}
    try:
        source_keys=repo.signing_public_keys_json
        want=identity(p);last="no_mirror"
        for m in sorted(health.ranked(repo),key=lambda m:m.pk!=rel.upstream_mirror_id):
            try:
                with tempfile.TemporaryFile() as loc:
                    with health.fetch(m,RepoPath("",p.relative_path),package=True) as response:
                        n=0;h=hashlib.sha256();renew=timezone.now()+timedelta(minutes=1)
                        from .preheat_parallel import progress
                        for b in response.iter_raw(chunk_size=65536):
                            n+=len(b);progress(n)
                            if n>want.size:raise ValueError("APK 下载超过清单长度")
                            if timezone.now()>renew:
                                if not ApkTransferReservation.objects.filter(pk=res.pk).update(expires_at=timezone.now()+timedelta(minutes=10)):raise ValueError("APK 下载代次已被回收")
                                renew=timezone.now()+timedelta(minutes=1)
                            loc.write(b);h.update(b)
                    if n!=want.size:raise ValueError("APK 下载不完整")
                    loc.seek(0)
                    if want.kind=="apk_v3_adb":
                        filename,info=next((k,v) for k,v in rel.raw_objects.items() if k.lower()=="packages.adb")
                        if transit.degraded():
                            if not transit.enabled():raise ValueError("APK 离线中转未配置")
                            from ..tasks import _top
                            raw=_top(repo,m,rel.entry_key,filename)
                        else:
                            with storage.read(info["key"]) as inp:raw=inp.read(16*1024**2+1)
                        if hashlib.sha256(raw).hexdigest()!=info["sha256"]:raise ValueError("已缓存的 APK 索引摘要错误")
                        apk_native.verify_v3_package(loc,want,raw,source_keys)
                    else:apk.v2_package(loc,source_keys,want)
                    sha=h.hexdigest()
                    with transaction.atomic():
                        CachePolicy.objects.select_for_update().get(pk=1)
                        if not ApkTransferReservation.objects.filter(pk=res.pk).delete()[0]:raise ValueError("APK 代次失效")
                        if not Repository.objects.filter(pk=repo.pk,signing_public_keys_json=source_keys).exists():raise ValueError("APK 信任策略已变化")
                        a,_=OsArtifact.objects.get_or_create(repository=repo,expected_sha256=sha,defaults={"size_bytes":n})
                        if a.size_bytes!=n:raise ValueError("制品大小不符")
                        try:t=None if transit.degraded() else storage.claim(a.pk)
                        except storage.CapacityFull:t=None
                    if t is None:
                        if not transit.enabled():return {"status":"capacity"}
                        loc.seek(0)
                        result=transit.publish(repo.pk,sha,n,lambda:iter(lambda:loc.read(65536),b""))
                        if result["status"]!="available":return result
                    else:
                        if t.owner:
                            loc.seek(0);storage.ingest(t,iter(lambda:loc.read(65536),b""))
                        if not OsArtifact.objects.filter(pk=a.pk,status="ready").exists():return {"status":"shared"}
                    if not PackageIndexEntry.objects.filter(pk=p.pk,expected_index_digest=want.checksum,expected_sha256__in=("",sha)).update(expected_sha256=sha):
                        raise ValueError("APK 索引身份变化")
                    return {"status":"ready"}
            except (ValueError,httpx.HTTPError) as exc:last=type(exc).__name__
        raise ValueError("没有镜像提供可验证的 APK："+last)
    finally:
        ApkTransferReservation.objects.filter(pk=res.pk).delete()
