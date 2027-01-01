"""预热只操作组内已验证的仓库代次；容量、凭证和下载并发沿用系统包缓存。"""
from __future__ import annotations

import re
from datetime import timedelta
from uuid import UUID
from django.db import transaction
from django.utils import timezone
from src.apps.os_package_proxy.models import (RepoGroup,MetadataRelease,MetadataFileEntry,PackageIndexEntry,OsArtifact,
    OsPreheatJob,OsPreheatItem)
from src.apps.workers.task_queue import TaskQueue,task_handler
from . import catalog,preheat_resolver
from .arch import architecture
from .snapshots import partitions

def roots(text: str) -> list[str]:
    if not isinstance(text,str) or len(text)>32768:raise ValueError("预热清单过大")
    result=list(dict.fromkeys(line.strip() for line in text.splitlines() if line.strip()))
    if not 1<=len(result)<=1024:raise ValueError("请输入 1 到 1024 个包")
    for line in result:
        for expr in line.split("|"):preheat_resolver.parse_need(expr)
    return result

@transaction.atomic
def submit(group_id: UUID,arch: str,text: str,actor: str,key: str):
    group=RepoGroup.objects.get(pk=group_id,enabled=True)
    arch=architecture(arch,"apt" if group.os_family=="debian" else "apk" if group.os_family in ("alpine","openwrt") else "yum")
    text="\n".join(roots(text))
    if not re.fullmatch(r"[A-Za-z0-9._:-]{1,128}",key):raise ValueError("非法幂等键")
    job,created=OsPreheatJob.objects.get_or_create(actor_id=actor,idempotency_key=key,defaults={
        "group":group,"group_revision":group.policy_revision,"architecture":arch,"packages_text":text})
    if (job.group_id,job.architecture,job.packages_text)!=(group.pk,arch,text):
        raise ValueError("同一幂等键已被另一申请使用")
    if created:transaction.on_commit(lambda: _schedule(job.pk))
    return job

def _schedule(uid,delay=0):
    TaskQueue.enqueue("package_index","os_package_proxy:preheat",{"job":str(uid)},delay_seconds=delay)

def _index_ready(group: RepoGroup,arch:str) -> bool:
    okay=True; now=timezone.now()
    for member in group.memberships.select_related("repository").filter(enabled=True):
        repo=member.repository
        for key in sorted(partitions(repo)):
            if repo.use_path_variables and key.split("/")[1]!=arch:continue
            releases=MetadataRelease.objects.filter(repository=repo,entry_key=key)
            release=(releases.filter(pk=member.pinned_releases_json.get(key)).first() if group.is_frozen else
                releases.filter(is_current=True).first())
            if not release or not group.is_frozen and repo.repo_mode=="proxy" and release.expires_at<now:
                if repo.repo_mode=="proxy" and not group.is_frozen:
                    catalog._queue("refresh",{"repository":str(repo.pk),"entry_key":key},str(repo.pk)+":"+key)
                    okay=False;continue
                raise ValueError("仓库分区没有可读快照")
            if repo.format=="apk":
                if not release.packages.exists():raise ValueError("APK 代次为空")
                continue
            indexes=MetadataFileEntry.objects.filter(release=release,index_kind__in=("packages","primary_xml")).exclude(
                relative_path__contains="/by-hash/").order_by("relative_path")
            if repo.format=="apt":
                # 相同 Packages 的多种编码只需一种；优先 .xz / .gz / 原文。
                choices={}
                for meta in indexes:
                    path=meta.relative_path
                    if "/binary-" in path and f"/binary-{arch}/" not in path and "/binary-all/" not in path:continue
                    base=path.rsplit("Packages",1)[0]
                    rank=(meta.parse_status!="parsed",{".xz":0,".gz":1,".zst":2,".bz2":3,"":4}.get(path.rsplit("Packages",1)[-1],5))
                    if base not in choices or rank<choices[base][0]:choices[base]=(rank,meta)
                indices=[m for _,m in choices.values()]
            else:indices=list(indexes)
            if not indices:raise ValueError("没有适用于目标架构的主索引")
            for m in indices:
                if m.parse_status=="parsed":continue
                a,_=OsArtifact.objects.get_or_create(repository=repo,expected_sha256=m.expected_sha256,defaults={"size_bytes":m.size_bytes})
                if a.status=="ready":catalog._queue("parse",{"metadata":str(m.pk)},str(m.pk))
                else:catalog._queue("download",{"artifact":str(a.pk),"metadata":str(m.pk),"package":""},str(a.pk))
                okay=False
    return okay

@task_handler("os_package_proxy:preheat")
def run(payload: dict) -> dict:
    if set(payload)!={"job"}:raise ValueError("预热任务参数无效")
    job=OsPreheatJob.objects.select_related("group").get(pk=UUID(payload["job"]))
    if job.status in ("ready","failed","cancelled"):return {"status":job.status}
    def set_state(status,diagnostics=None):
        q=OsPreheatJob.objects.filter(pk=job.pk).exclude(status__in=("ready","cancelled","failed"))
        q.update(status=status,diagnostics=diagnostics or {})
        return {"status":status}
    try:
        if not job.group.enabled or job.group_revision!=job.group.policy_revision or timezone.now()-job.created_at>timedelta(hours=24):
            raise ValueError("组已禁用或预热任务已超时")
        if not job.items.exists():
            if not _index_ready(job.group,job.architecture):
                result=set_state("indexing");_schedule(job.pk,10);return result
            fmt,graph=preheat_resolver.catalog_candidates(job.group,job.architecture)
            closure=preheat_resolver.solve(graph,roots(job.packages_text),fmt)
            from .preheat_parallel import materialize
            materialize(job,closure)
        from .preheat_parallel import tick
        return tick(job,schedule=True)
    except ValueError as exc:
        return set_state("failed",{"reason":str(exc)[:160]})
