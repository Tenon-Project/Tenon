"""Bounded preheat fan-out. Dispatchers never download; native downloads stay single-stream."""
from __future__ import annotations

import contextvars
import os
import time
from contextlib import contextmanager
from datetime import timedelta
from uuid import UUID
from urllib.parse import urlsplit

import httpx
from django.db import transaction
from django.db.models import Case,Count,F,Q,Sum,Value,When
from django.utils import timezone
from src.apps.workers.task_queue import TaskQueue,task_handler
from ..models import CachePolicy, MetadataRelease, OsArtifact, OsPreheatItem, OsPreheatJob, OsPreheatSlot, PackageIndexEntry

_current=contextvars.ContextVar("os_preheat_transfer",default=None)
class Deferred(RuntimeError):pass
class Stopped(RuntimeError):pass

def limits():
    def cfg(k,d):
        try:return max(1,min(8,int(os.environ.get(k,d))))
        except ValueError:return d
    g=cfg("TENON_OS_PREHEAT_GLOBAL",4)
    return g,min(g,cfg("TENON_OS_PREHEAT_PER_HOST",2))

def actor_allowed(actor_id):
    from src.apps.user_manager.models import User
    from src.apps.core.authz.service import default_authorization_service as authz
    if not str(actor_id).isdecimal():return False
    user=User.objects.filter(pk=actor_id,disable=False).first()
    return bool(user and (authz.is_superuser(user) or authz.check_user_permission(user,"os_package_proxy.preheat")))

def active(item,*,draining=False):
    j=item.job;p=item.package;g=j.group
    if j.status in ("failed","ready") or j.status=="cancelled" and not draining or not p or not g.enabled or j.group_revision!=g.policy_revision:
        return False
    if not actor_allowed(j.actor_id):return False
    m=g.memberships.filter(enabled=True,repository=p.repository_id).first()
    if not m:return False
    allowed=p.releases.all()
    return (allowed.filter(pk__in=m.pinned_releases_json.values()) if g.is_frozen else allowed.filter(is_current=True)).exists()

def policy_lock():
    CachePolicy.objects.get_or_create(pk=1)
    return CachePolicy.objects.select_for_update().get(pk=1)

def expire(now):
    dead=list(OsPreheatSlot.objects.filter(expires_at__lte=now).values_list("pk","item_id")[:128])
    if dead:
        OsPreheatItem.objects.filter(pk__in=[i for _,i in dead],status="downloading").update(status=Case(When(attempts__gte=2,then=Value("failed")),default=Value("queued")),
            failure="lease_expired",attempts=F("attempts")+1,available_bytes=0)
        OsPreheatSlot.objects.filter(pk__in=[s for s,_ in dead]).delete()

@transaction.atomic
def claim(uid):
    policy_lock();now=timezone.now();expire(now)
    item=OsPreheatItem.objects.select_related("job__group","package__repository").get(pk=uid)
    if item.status in ("failed","cancelled") or not active(item):raise Stopped()
    if item.status=="ready":
        if item.artifact_id and OsArtifact.objects.filter(pk=item.artifact_id,repository=item.package.repository_id,status="ready",
                expected_sha256=item.package.expected_sha256,size_bytes=item.size_bytes).exists():return None
        raise ValueError("已完成的预热制品不再可用")
    p=item.package
    if p.expected_sha256:
        a=OsArtifact.objects.filter(repository=p.repository,expected_sha256=p.expected_sha256,status="ready",size_bytes=p.size_bytes).first()
        if a:
            OsPreheatItem.objects.filter(pk=uid).update(artifact=a,status="ready",available_bytes=p.size_bytes)
            return None
    from .health import ranked
    choices=ranked(p.repository)
    if not choices:raise ValueError("没有可用镜像")
    upstream=urlsplit(choices[0].base_url).hostname
    if not upstream:raise ValueError("镜像缺少来源")
    all_slots=OsPreheatSlot.objects.all();g,h=limits()
    if all_slots.count()>=g or all_slots.filter(upstream=upstream).count()>=h or all_slots.filter(package=p).exists():
        raise Deferred()
    s=all_slots.create(item=item,package=p,upstream=upstream,expires_at=now+timedelta(minutes=3))
    OsPreheatItem.objects.filter(pk=uid).update(status="downloading",failure="",available_bytes=0)
    return s.pk

class Transfer:
    def __init__(self,pk,item):
        self.pk=pk;self.item=item;self.next=0.
    def host(self,url):
        upstream=urlsplit(url).hostname
        if not upstream:raise ValueError("无效来源")
        with transaction.atomic():
            policy_lock();s=OsPreheatSlot.objects.filter(pk=self.pk).first()
            if not s or not active(s.item,draining=True):raise Stopped()
            if s.upstream!=upstream:
                if OsPreheatSlot.objects.filter(upstream=upstream,expires_at__gt=timezone.now()).count()>=limits()[1]:raise Deferred()
                s.upstream=upstream;s.save(update_fields=["upstream"])
    def beat(self,bytes_read):
        if time.monotonic()<self.next:return
        self.next=time.monotonic()+1
        item=OsPreheatItem.objects.select_related("package","job__group").get(pk=self.item)
        if not active(item,draining=True):raise Stopped()
        if not OsPreheatSlot.objects.filter(pk=self.pk).update(expires_at=timezone.now()+timedelta(minutes=3)):raise Stopped()
        OsPreheatItem.objects.filter(pk=item.pk,status="downloading").update(available_bytes=min(bytes_read,item.size_bytes))

def on_host(url):
    if x:=_current.get():x.host(url)
def progress(n):
    if x:=_current.get():x.beat(n)

def materialize(job,closure):
    with transaction.atomic():
        j=OsPreheatJob.objects.select_for_update().get(pk=job.pk)
        if j.status in ("ready","cancelled","failed") or j.items.exists():return
        seen=set();rows=[]
        for p in PackageIndexEntry.objects.filter(pk__in=[c.row_id for c in closure]).select_related("repository"):
            key=(p.repository_id,p.expected_sha256 or str(p.pk))
            if key in seen:continue
            seen.add(key)
            a=OsArtifact.objects.filter(repository=p.repository,expected_sha256=p.expected_sha256).first() if p.expected_sha256 else None
            ready=bool(a and a.status=="ready" and a.size_bytes==p.size_bytes)
            if a and a.size_bytes!=p.size_bytes:raise ValueError("索引大小冲突")
            if not ready and p.repository.repo_mode!="proxy":raise ValueError("托管包未就绪")
            rows.append(OsPreheatItem(job=j,package=p,artifact=a,size_bytes=p.size_bytes,status="ready" if ready else "queued",available_bytes=p.size_bytes if ready else 0))
        if not rows:raise ValueError("依赖闭包为空")
        OsPreheatItem.objects.bulk_create(rows,batch_size=128)

def enqueue_item(uid):
    TaskQueue.enqueue("os_package_preheat","os_package_proxy:preheat_item",{"item":str(uid)},coalesce_key="osrepo:preheat-item:"+str(uid))

def tick(job,schedule):
    from .preheats import _schedule
    now=timezone.now()
    with transaction.atomic():
        policy_lock();expire(now)
    agg=job.items.aggregate(total=Count("pk"),ready=Count("pk",filter=Q(status="ready")),failed=Count("pk",filter=Q(status="failed")),
        received_bytes=Sum("available_bytes"),total_bytes=Sum("size_bytes"),active=Count("pk",filter=Q(status="downloading")))
    g,h=limits()
    for k in ("received_bytes","total_bytes"):agg[k]=agg[k] or 0
    agg.update(global_limit=g,per_host_limit=h)
    state="failed" if agg["failed"] else "ready" if agg["ready"]==agg["total"] else "downloading"
    if not OsPreheatJob.objects.filter(pk=job.pk).exclude(status__in=("ready","failed","cancelled")).update(status=state,diagnostics=agg):
        return {"status":OsPreheatJob.objects.get(pk=job.pk).status}
    if state=="downloading" and schedule:
        ids=job.items.filter(status="queued").filter(Q(retry_after=None)|Q(retry_after__lte=now)).order_by("retry_after","pk").values_list("pk",flat=True)[:2*g]
        for uid in ids:enqueue_item(uid)
        _schedule(job.pk,2)
    return {"status":state,**agg}

@task_handler("os_package_proxy:preheat_item")
def download_item(payload):
    if set(payload)!={"item"}:raise ValueError("预热子任务参数错误")
    uid=UUID(payload["item"]);slot=None;token=None;item=OsPreheatItem.objects.select_related("job__group","package__repository").get(pk=uid)
    try:
        slot=claim(uid)
        if slot is None:return {"status":"ready"}
        token=_current.set(Transfer(slot,item.pk));p=item.package
        if not p.expected_sha256:
            if p.repository.format!="apk":raise ValueError("缺少文件摘要")
            from .apk_catalog import fetch_package
            fetch_package({"package":str(p.pk)});p.refresh_from_db(fields=["expected_sha256"])
        else:
            from ..tasks import download
            a,_=OsArtifact.objects.get_or_create(repository=p.repository,expected_sha256=p.expected_sha256,defaults={"size_bytes":p.size_bytes})
            download({"artifact":str(a.pk),"metadata":"","package":str(p.pk)})
        a=OsArtifact.objects.filter(repository=p.repository,expected_sha256=p.expected_sha256,size_bytes=p.size_bytes,status="ready").first()
        if not a:raise Deferred()
        OsPreheatItem.objects.filter(pk=uid,status="downloading").update(artifact=a,status="ready",available_bytes=a.size_bytes,failure="")
        return {"status":"ready"}
    except Deferred:
        q=OsPreheatItem.objects.filter(pk=uid,status="downloading" if slot else "queued")
        q.update(status="queued",retry_after=timezone.now()+timedelta(seconds=2))
        return {"status":"shared_or_limited"}
    except Stopped:
        OsPreheatItem.objects.filter(pk=uid,status__in=("queued","downloading")).update(status="failed",failure="permission_or_snapshot_changed")
        return {"status":"stopped"}
    except (ValueError,OSError,httpx.HTTPError) as e:
        tries=item.attempts+1;fail=tries>=3
        OsPreheatItem.objects.filter(pk=uid,status__in=("queued","downloading")).update(status="failed" if fail else "queued",attempts=tries,
            retry_after=timezone.now()+timedelta(seconds=2**tries),failure=type(e).__name__)
        return {"status":"failed" if fail else "retry"}
    finally:
        if token is not None:_current.reset(token)
        if slot:OsPreheatSlot.objects.filter(pk=slot).delete()
