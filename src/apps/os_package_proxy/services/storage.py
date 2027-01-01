"""私有 S3 命名空间；先验证摘要并上传独立代次，再原子公开。"""
from __future__ import annotations

import hashlib
from contextlib import contextmanager
from dataclasses import dataclass
from io import BytesIO
from datetime import timedelta
from collections.abc import Iterable, Iterator
from typing import BinaryIO
from uuid import UUID

from django.db import transaction
from django.db.models import Sum
from django.utils import timezone
from minio.commonconfig import ComposeSource
from src.util.s3Utils import get_s3_client,get_s3_bucket
from src.apps.os_package_proxy.models import ApkTransferReservation,CachePolicy,OsArtifact,OsDownloadAttempt
from .metadata import digest

PART=8*1024**2
PREFIX="os-pkg-cache/"


def key_for(repo: UUID, sha: str) -> str:
    return f"{PREFIX}{repo}/{digest(sha)}"


def put_small(repo: UUID, data: bytes) -> tuple[str,str]:
    """小型发布文件按摘要存储；同名路径不覆盖先前代次。"""
    sha=hashlib.sha256(data).hexdigest()
    key=key_for(repo,sha)
    get_s3_client().put_object(get_s3_bucket(),key,BytesIO(data),len(data))
    return key,sha


@contextmanager
def read(key: str) -> Iterator[BinaryIO]:
    if not key.startswith(PREFIX):
        raise ValueError("对象不属于系统包缓存")
    obj=get_s3_client().get_object(get_s3_bucket(),key)
    try:
        yield obj
    finally:
        obj.close()
        obj.release_conn()


def signed_url(key: str) -> str:
    if not key.startswith(PREFIX):
        raise ValueError("对象不属于系统包缓存")
    return get_s3_client().presigned_get_object(get_s3_bucket(),key,expires=timedelta(seconds=60))


@dataclass(frozen=True)
class Claim:
    """仅当前 generation 可以发布下载结果。"""

    artifact_id: UUID
    generation: int
    owner: bool


class CapacityFull(ValueError):
    """Known admission refusal; never presented as transport timeout."""

@transaction.atomic
def claim(artifact_id: UUID) -> Claim:
    """在容量和制品双锁内预留制品大小并选举单个下载者。"""
    policy,_=CachePolicy.objects.get_or_create(pk=1)
    policy=CachePolicy.objects.select_for_update().get(pk=policy.pk)
    row=OsArtifact.objects.select_for_update().get(pk=artifact_id)
    if row.status in ("ready","fetching"):
        return Claim(row.pk,row.download_generation,False)
    if row.status!="missing":
        raise ValueError("制品正在清理")
    used=OsArtifact.objects.filter(status__in=("ready","fetching","deleting")).aggregate(n=Sum("size_bytes"))["n"] or 0
    reserved = ApkTransferReservation.objects.filter(expires_at__gt=timezone.now()).aggregate(n=Sum("size_bytes"))["n"] or 0
    if used+reserved+row.size_bytes>policy.max_cache_bytes:
        raise CapacityFull("系统包缓存空间不足")
    row.status="fetching"
    row.download_generation+=1
    row.available_bytes=0
    row.save(update_fields=("status","download_generation","available_bytes"))
    OsDownloadAttempt.objects.create(artifact=row,generation=row.download_generation,status="fetching")
    return Claim(row.pk,row.download_generation,True)


def ingest(ticket: Claim, chunks: Iterable[bytes]) -> str:
    """顺序写 8 MiB 分片，只在长度与签名清单的 SHA256 一致后公开终态。"""
    if not ticket.owner:
        raise ValueError("不是本代下载者")
    row=OsArtifact.objects.get(pk=ticket.artifact_id,status="fetching",download_generation=ticket.generation)
    match=OsArtifact.objects.filter(pk=row.pk,status="fetching",download_generation=ticket.generation)
    attempt=OsDownloadAttempt.objects.filter(artifact=row,generation=ticket.generation)
    directory=f"{PREFIX}.parts/{row.pk}/{ticket.generation}/"
    final=key_for(row.repository_id,row.expected_sha256)
    parts:list[str]=[]
    buffer=bytearray()
    hashed=hashlib.sha256()
    count=0
    next_beat=timezone.now()+timedelta(seconds=30)
    def write_part() -> None:
        name=directory+str(len(parts))
        client.put_object(bucket,name,BytesIO(buffer),len(buffer))
        parts.append(name)
        buffer.clear()
    try:
        client,bucket=get_s3_client(),get_s3_bucket()
        from .preheat_parallel import progress
        for chunk in chunks:
            progress(count+len(chunk))
            if timezone.now()>=next_beat:
                if not attempt.filter(status="fetching").update(heartbeat_at=timezone.now()):raise ValueError("下载代次已被回收")
                next_beat=timezone.now()+timedelta(seconds=30)
            count+=len(chunk)
            if count>row.size_bytes:
                raise ValueError("上游包长度超出清单")
            hashed.update(chunk)
            view=memoryview(chunk)
            while view:
                n=min(PART-len(buffer),len(view))
                buffer.extend(view[:n])
                view=view[n:]
                if len(buffer)==PART and (count<row.size_bytes or len(view)>0):
                    write_part()
                    if not match.update(available_bytes=len(parts)*PART):
                        raise ValueError("下载代次已失效")
        if count!=row.size_bytes or hashed.hexdigest()!=row.expected_sha256:
            raise ValueError("上游包摘要或长度不符")
        if parts:
            if buffer:
                write_part()
            client.compose_object(bucket,final,[ComposeSource(bucket,k) for k in parts])
        else:
            client.put_object(bucket,final,BytesIO(buffer),len(buffer))
        with transaction.atomic():
            if not match.update(status="ready",object_key=final,available_bytes=count,last_access_at=timezone.now()):
                raise ValueError("发布代次已失效")
            attempt.update(status="ready",finished_at=timezone.now())
        return final
    except Exception:
        with transaction.atomic():
            match.update(status="missing",available_bytes=0)
            attempt.update(status="failed",finished_at=timezone.now())
        raise
    finally:
        for name in parts:
            client.remove_object(bucket,name)
