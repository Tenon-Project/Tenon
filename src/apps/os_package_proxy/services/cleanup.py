"""Guard 核销后才能回收可再下载的缓存；托管业务包和冻结代次不参与。"""
from __future__ import annotations
from datetime import timedelta
from django.db import transaction
from django.db.models import Exists,OuterRef,Q,Sum
from django.utils import timezone
from src.apps.core.guard.contracts import (ActorKind,ExecuteResult,GuardActor,GuardDenied,GuardIntent,GuardKindSpec,
    Headline,InvalidationVerdict,Outcome,PreviewBundle,Risk)
from src.apps.os_package_proxy.models import (CachePolicy,CleanupExecution,MetadataFileEntry,OsArtifact,OsArtifactLock,
    PackageIndexEntry, Repository)
from src.apps.workers.task_queue import TaskQueue,task_handler
from src.util.s3Utils import get_s3_client,get_s3_bucket
from .storage import key_for
KIND="os_package_proxy.cleanup"
TASK="os_package_proxy:cleanup"

def allowed(uid) -> bool:
    from src.apps.core.authz.service import default_authorization_service as authz
    from src.apps.user_manager.models import User
    user=User.objects.filter(pk=uid,disable=False).first()
    return bool(user and (authz.is_superuser(user) or authz.check_user_permission(user,KIND)))

@transaction.atomic
def enqueue(uid,goal,guard_id):
    if not allowed(uid):raise GuardDenied("无权执行系统包清理")
    row,created=CleanupExecution.objects.get_or_create(pk=guard_id,defaults={"requested_by":str(uid),"target_free_bytes":goal})
    if row.requested_by!=str(uid) or row.target_free_bytes!=goal:raise GuardDenied("审批与目标不一致")
    transaction.on_commit(lambda:TaskQueue.enqueue("package_proxy",TASK,{"guard_id":str(row.pk)},coalesce_key="osrepo-clean:"+str(row.pk)))
    return {"accepted":True,"guard_id":str(row.pk)}

class CleanupGuard:
    def resolve_scope(self,payload):return None
    def summary(self,payload):return f"回收可再下载的系统包缓存，目标 {payload['target_free_bytes']} 字节"
    def preview(self,payload,risk):return PreviewBundle(headline=Headline(action=self.summary(payload),object_kind="os_package_proxy"))
    def invalidation(self,payload):return InvalidationVerdict(valid=True)
    def execute(self,ctx):
        if not allowed(ctx.actor.user_id):return ExecuteResult(ok=False,status="denied")
        enqueue(ctx.actor.user_id,ctx.payload["target_free_bytes"],ctx.guard_id)
        return ExecuteResult(ok=True,accepted=True,status="queued")
    def on_terminal(self,ctx):pass
    def revise(self,*args):raise GuardDenied("清理目标不可修改")
    def undo(self,*args):raise GuardDenied("不能撤销已完成的缓存清理")

SPEC=GuardKindSpec(id=KIND,owner="os_package_proxy",label_key="osRepo.cleanup",
    payload_schema={"type":"object","additionalProperties":False,"required":["target_free_bytes"],
        "properties":{"target_free_bytes":{"type":"integer","minimum":0,"maximum":2**53-1}}},
    base_risk=Risk.LOW,scope_kind=None,assessors=(),grant_match_fields=("target_free_bytes",),handlers=CleanupGuard)

def request_cleanup(uid:int,goal:int,receipt:str,idempotency:str):
    from src.apps.core.guard.services.entry import GuardEntry
    if type(goal) is not int or not 0<=goal<2**53:raise ValueError("清理目标字节数无效")
    if not idempotency or len(idempotency)>128:raise ValueError("缺少幂等键")
    entry=GuardEntry(); actor=GuardActor(kind=ActorKind.USER,user_id=uid)
    payload={"target_free_bytes":goal};intent=GuardIntent(kind_id=KIND,payload=payload)
    if not receipt:
        p=entry.preflight(intent,actor)
        if p.outcome==Outcome.APPROVAL:
            submitted=entry.submit(intent,actor,idempotency_key=idempotency)
            return {"accepted":False,"guard_id":submitted.guard_id,"pending_approval":True}
        if p.outcome!=Outcome.PASS or not p.receipt:raise GuardDenied("清理操作需要确认")
        receipt=p.receipt.token
    consumed=entry.consume_receipt(receipt,kind_id=KIND,payload=payload,user_id=uid)
    return enqueue(uid,goal,consumed.guard_id)

def eligible(now):
    locks=OsArtifactLock.objects.filter(artifact_id=OuterRef("pk"))
    packages=PackageIndexEntry.objects.filter(repository_id=OuterRef("repository_id"),
        expected_sha256=OuterRef("expected_sha256"),releases__is_pinned=True)
    indexes=MetadataFileEntry.objects.filter(release__repository_id=OuterRef("repository_id"),
        expected_sha256=OuterRef("expected_sha256"),release__is_pinned=True)
    return OsArtifact.objects.filter(repository__repo_mode="proxy",status="ready").filter(
        Q(read_until__lt=now)|Q(read_until__isnull=True)).filter(~Exists(locks),~Exists(packages),~Exists(indexes))

@task_handler(TASK)
def execute(payload: dict) -> dict:
    if set(payload)!={"guard_id"}:raise ValueError("无效清理任务")
    gid=payload["guard_id"]
    for _ in range(128):
        with transaction.atomic():
            record=CleanupExecution.objects.select_for_update().get(pk=gid)
            state=record.result or {"freed":0,"count":0}
            if state.get("done"):return state
            if not allowed(record.requested_by):raise GuardDenied("执行前权限已撤销")
            if "goal" not in state:
                policy,_=CachePolicy.objects.get_or_create(pk=1)
                used=OsArtifact.objects.filter(status="ready").aggregate(n=Sum("size_bytes"))["n"] or 0
                state["goal"]=record.target_free_bytes or max(0,used-policy.max_cache_bytes)
            art=None
            if state.get("pending"):art=OsArtifact.objects.select_for_update().get(pk=state["pending"],status="deleting",repository__repo_mode="proxy")
            elif state["freed"]<state["goal"]:
                candidate=eligible(timezone.now()).order_by("last_access_at","pk").values("pk","repository_id").first()
                if candidate:
                    # 冻结和回收按照相同的“仓库→制品”顺序加锁，然后重查资格。
                    Repository.objects.select_for_update().get(pk=candidate["repository_id"])
                    art=eligible(timezone.now()).select_for_update(of=("self",)).filter(pk=candidate["pk"]).first()
                    if art is None:continue
                if art:
                    art.status="deleting";art.save(update_fields=("status",));state["pending"]=str(art.pk)
            if not art:state["done"]=True
            record.result=state;record.save(update_fields=("result",))
        if not art:
            from src.apps.core.guard.services.entry import GuardEntry
            GuardEntry().report_result(gid,ok=True,detail={"freed":state["freed"],"count":state["count"]})
            return state
        if art.object_key!=key_for(art.repository_id,art.expected_sha256):
            raise ValueError("缓存对象命名空间不匹配")
        get_s3_client().remove_object(get_s3_bucket(),art.object_key)
        with transaction.atomic():
            record=CleanupExecution.objects.select_for_update().get(pk=gid)
            state=record.result
            if state.get("pending")!=str(art.pk):continue
            OsArtifact.objects.filter(pk=art.pk,status="deleting").update(status="missing",available_bytes=0,object_key="")
            del state["pending"];state["freed"]+=art.size_bytes;state["count"]+=1
            record.result=state;record.save(update_fields=("result",))
    TaskQueue.enqueue("package_proxy",TASK,payload,delay_seconds=1)
    return state
