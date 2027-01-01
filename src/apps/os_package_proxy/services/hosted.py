"""托管上传分块私有、按申请人隔离；只发出验证后构建的签名仓库。"""
from __future__ import annotations

import hashlib
import re
import tempfile
from collections.abc import Iterable
from io import BytesIO
from uuid import UUID, uuid4

from django.db import transaction
from django.db.models import Sum, Q
from django.utils import timezone
from src.apps.workers.task_queue import TaskQueue, task_handler
from src.apps.os_package_proxy.models import (CachePolicy,HostedPackage,HostedPackageUpload,HostedUploadPart,
    OsArtifact,Repository)
from src.util.s3Utils import get_s3_client,get_s3_bucket
from . import catalog,hosted_builder,pgp_signer,storage
from .metadata import Package,digest
from .routing import components

MAX_UPLOAD = 2 * 1024**3
MAX_REQUESTS = 32
ACTIVE = ("pending","queued","checking")
BASE = storage.PREFIX+".hosted-upload/"

@transaction.atomic
def begin(repo_id: UUID, actor: str, filename: str, size: int, sha: str) -> HostedPackageUpload:
    repo=Repository.objects.get(pk=repo_id,repo_mode="hosted")
    components(filename)
    if "/" in filename or not filename.endswith({"apt":".deb","yum":".rpm","apk":".apk"}[repo.format]) or type(size) is not int or not 0<size<=MAX_UPLOAD:
        raise ValueError("文件名、格式或长度无效")
    checksum=digest(sha)
    policy,_=CachePolicy.objects.get_or_create(pk=1)
    policy=CachePolicy.objects.select_for_update().get(pk=policy.pk)
    active=HostedPackageUpload.objects.filter(status__in=ACTIVE)
    if active.filter(actor_id=actor).count()>=MAX_REQUESTS or (active.aggregate(n=Sum("size_bytes"))["n"] or 0)+size>policy.max_cache_bytes:
        raise ValueError("暂存上传空间不足")
    uid=uuid4()
    return HostedPackageUpload.objects.create(id=uid,repository=repo,actor_id=actor,size_bytes=size,
        expected_sha256=checksum,object_key=BASE+str(uid)+"/")

def chunk(upload: UUID, actor: str, position: int, data: bytes) -> bool:
    row=HostedPackageUpload.objects.get(pk=upload,actor_id=actor,status="pending")
    if position<0 or position*storage.PART>=row.size_bytes or len(data)!=min(storage.PART,row.size_bytes-position*storage.PART):
        raise ValueError("分块位置或长度无效")
    sha=hashlib.sha256(data).hexdigest()
    # 入库前先锁定该位置与摘要；并发重试不能无限创建不同的暂存对象。
    key=row.object_key+str(position)+"-"+sha
    with transaction.atomic():
        HostedPackageUpload.objects.select_for_update().get(pk=upload,actor_id=actor,status="pending")
        part,created=HostedUploadPart.objects.get_or_create(upload=row,position=position,
            defaults={"sha256":sha,"size_bytes":len(data),"object_key":key})
        if part.sha256!=sha:
            raise ValueError("分块与已登记内容不一致")
        if part.ready:
            return False
    get_s3_client().put_object(get_s3_bucket(),key,BytesIO(data),len(data))
    HostedUploadPart.objects.filter(pk=part.pk, sha256=sha).update(ready=True)
    return created

@transaction.atomic
def finish(upload: UUID, actor: str) -> HostedPackageUpload:
    row=HostedPackageUpload.objects.select_for_update().get(pk=upload,actor_id=actor)
    if row.status!="pending":return row
    if row.parts.filter(ready=True).count()!=(row.size_bytes+storage.PART-1)//storage.PART:raise ValueError("上传分块不完整")
    row.status="queued";row.save(update_fields=("status",))
    transaction.on_commit(lambda:TaskQueue.enqueue("package_index","os_package_proxy:hosted_commit",{"upload":str(upload)},
        coalesce_key="osrepo-upload:"+str(upload)))
    return row

def _fields(fields: dict, fmt: str) -> dict:
    name,ver,arch=(fields[k] for k in ("package","version","architecture"))
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.+_-]{0,159}",name) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.+~^:_-]{0,127}",ver):
        raise ValueError("无效的包名或版本")
    if not re.fullmatch(r"[A-Za-z0-9_]{1,32}",arch):raise ValueError("无效的包架构")
    depends=", ".join(filter(None,(fields.get("pre-depends"),fields.get("depends"))))
    return {"name":name,"version":ver,"arch":arch,**({"rpm_details":fields.get("rpm_details",{})} if fmt=="yum" else {}),
        "requires":[v.strip() for v in depends.split(",") if v.strip()],
        "provides":[v.strip() for v in fields.get("provides","").split(",") if v.strip()]}

def _collect(row, local):
    count=0;total=hashlib.sha256()
    for index,p in enumerate(row.parts.order_by("position").iterator(chunk_size=64)):
        if index!=p.position:raise ValueError("分片不连续")
        remaining=p.size_bytes;hashed=hashlib.sha256()
        with storage.read(p.object_key) as source:
            while b:=source.read(min(65536,remaining+1)):
                if len(b)>remaining:raise ValueError("分片长度不符")
                remaining-=len(b); local.write(b);hashed.update(b);total.update(b);count+=len(b)
        if remaining or hashed.hexdigest()!=p.sha256:raise ValueError("分片摘要不符")
    if count!=row.size_bytes or total.hexdigest()!=row.expected_sha256:raise ValueError("上传文件完整性校验失败")

@task_handler("os_package_proxy:hosted_commit")
def process_upload(payload: dict) -> dict:
    if set(payload)!={"upload"}:raise ValueError("无效上传申请")
    uid=UUID(payload["upload"])
    row=HostedPackageUpload.objects.select_related("repository").get(pk=uid,repository__repo_mode="hosted")
    if row.status=="ready":return {"status":"ready"}
    if not HostedPackageUpload.objects.filter(pk=uid,status="queued").update(status="checking"):
        return {"status":row.status}
    try:
        with tempfile.TemporaryFile() as local:
            _collect(row,local);local.seek(0)
            parser=hosted_builder.deb_header if row.repository.format=="apt" else hosted_builder.rpm_header
            if row.repository.format=="apk":
                from .apk_hosted import parse_upload
                fields=parse_upload(row.repository,local)
            else:fields=_fields(parser(local),row.repository.format)
            if fields["arch"] not in (*row.repository.architectures,"all" if row.repository.format=="apt" else "noarch"):
                raise ValueError("包架构与仓库不兼容")
            art,_=OsArtifact.objects.get_or_create(repository=row.repository,expected_sha256=row.expected_sha256,
                defaults={"size_bytes":row.size_bytes})
            if art.size_bytes!=row.size_bytes:raise ValueError("内容标识冲突")
            ticket=storage.claim(art.pk)
            if ticket.owner:
                local.seek(0)
                storage.ingest(ticket,iter(lambda:local.read(65536),b""))
            elif not OsArtifact.objects.filter(pk=art.pk,status="ready").exists():
                raise ValueError("相同制品正在写入，请重试")
        with transaction.atomic():
            Repository.objects.select_for_update().get(pk=row.repository_id)
            hp,_=HostedPackage.objects.get_or_create(repository=row.repository,package_name=fields["name"],architecture=fields["arch"],
                epoch_version_release=fields["version"],defaults={"artifact":art,"parsed_headers":fields})
            if hp.artifact_id!=art.pk:raise ValueError("相同名称和版本已有不同内容")
            row.status="ready";row.save(update_fields=("status",))
            transaction.on_commit(lambda: TaskQueue.enqueue("package_index","os_package_proxy:hosted_build",{"repository":str(row.repository_id)},
                idempotency_key="osrepo-build-after-upload:"+str(row.pk)))
    except Exception:
        HostedPackageUpload.objects.filter(pk=uid,status="checking").update(status="failed")
        raise
    finally:
        if HostedPackageUpload.objects.filter(pk=uid,status__in=("ready","failed")).exists():
            client,bucket=get_s3_client(),get_s3_bucket()
            for key in row.parts.values_list("object_key",flat=True):
                client.remove_object(bucket,key)
    return {"status":"ready"}

def _packages(repo: Repository) -> tuple[list[Package],list]:
    rows=list(HostedPackage.objects.filter(repository=repo).select_related("artifact").order_by("pk")[:hosted_builder.MAX_PACKAGES+1])
    if len(rows)>hosted_builder.MAX_PACKAGES:raise ValueError("托管目录过大")
    result=[]
    for hp in rows:
        a=hp.artifact; f=hp.parsed_headers
        if a.status!="ready":raise ValueError("托管索引引用了不可读的包")
        path=("pool/main/" if repo.format=="apt" else "Packages/")+a.expected_sha256+(".deb" if repo.format=="apt" else ".rpm")
        result.append(Package(hp.package_name,hp.epoch_version_release,hp.architecture,path,
            a.expected_sha256,a.size_bytes,tuple(f["requires"]),tuple(f["provides"]),rpm_details=f.get("rpm_details")))
    return result,[r.pk for r in rows]

@task_handler("os_package_proxy:hosted_build")
def build(payload: dict) -> dict:
    if set(payload)!={"repository"}:raise ValueError("无效构建参数")
    repo=Repository.objects.get(pk=UUID(payload["repository"]),repo_mode="hosted")
    if repo.format=="apk":
        from .apk_hosted import build as apk_build
        return apk_build(repo)
    packages,snapshot=_packages(repo)
    if not repo.encrypted_signing_key or not repo.gpg_public_key:raise ValueError("未配置托管仓库签名")
    from src.apps.os_package_proxy.tasks import _upsert
    result=[]
    for partition in sorted(catalog.partitions(repo)):
        if repo.format=="apt":
            if not partition.startswith("dists/") or len(repo.components)!=1:raise ValueError("托管 APT 仓库必须指定一个组件及套件")
            files,manifest=hosted_builder.apt_objects(partition.split("/",1)[1],repo.components[0],repo.architectures,packages)
            raw={"InRelease":pgp_signer.sign(manifest,repo.encrypted_signing_key,cleartext=True),"Release":manifest,
                 "Release.gpg":pgp_signer.sign(manifest,repo.encrypted_signing_key)}
        else:
            if repo.use_path_variables:
                arch=partition.split("/")[1]
                chosen=[p for p in packages if p.arch in (arch,"noarch")]
            else:chosen=packages
            files,manifest=hosted_builder.yum_objects(chosen)
            raw={"repomd.xml":manifest,"repomd.xml.asc":pgp_signer.sign(manifest,repo.encrypted_signing_key)}
        for data in files.values():
            h=hashlib.sha256(data).hexdigest()
            a,_=OsArtifact.objects.get_or_create(repository=repo,expected_sha256=h,defaults={"size_bytes":len(data)})
            t=storage.claim(a.pk)
            if t.owner:storage.ingest(t,[data])
            elif not OsArtifact.objects.filter(pk=a.pk,status="ready").exists():raise ValueError("索引写入中，请重试")
        def publish(current,release):
            latest=list(HostedPackage.objects.filter(repository=current).order_by("pk").values_list("pk",flat=True))
            if latest!=snapshot:raise ValueError("构建期间托管包发生变化，请重新构建")
            prefix=partition.removesuffix("repodata") if repo.format=="yum" else ""
            selected=chosen if repo.format=="yum" else packages
            for i in range(0,len(selected),128):
                _upsert(selected[i:i+128],release,prefix)
            release.files.filter(parse_status="pending").update(parse_status="parsed")
        r=catalog.insert_release(repo,partition,raw,before_publish=publish)
        result.append(str(r.pk))
    return {"releases":result}
