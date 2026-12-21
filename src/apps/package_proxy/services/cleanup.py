from django.core import signing
from src.apps.core.guard.contracts import (
    ActorKind, ExecuteResult, GuardActor, GuardDenied, GuardIntent, GuardKindSpec,
    Headline, InvalidationVerdict, Outcome, PreviewBundle, Risk,
)

KIND = "package_proxy.cleanup"
TASK = "package_proxy.maintenance_cleanup"


def enqueue(actor, target, key):
    from src.apps.workers.task_queue import TaskQueue

    task = TaskQueue.enqueue(
        "package_proxy", TASK, {"target_free_bytes": target, "requested_by": str(actor), "guard_id": str(key)},
        idempotency_key=f"pip-cleanup:{actor}:{key}",
    )
    return signing.dumps([actor, str(task)], salt=KIND)


class CleanupGuard:
    def resolve_scope(self, payload):
        return None

    def summary(self, payload):
        target = payload["target_free_bytes"]
        return f"清理未锁定的 pip 缓存，目标释放 {target} 字节" if target else "清理超出容量的未锁定 pip 缓存"

    def preview(self, payload, risk):
        return PreviewBundle(headline=Headline(action=self.summary(payload), object_kind="pip"))

    def invalidation(self, payload):
        return InvalidationVerdict(valid=True)

    def execute(self, ctx):
        from src.apps.core.authz.service import default_authorization_service as authz
        from src.apps.user_manager.models import User

        user = User.objects.filter(pk=ctx.actor.user_id).first()
        if not user or user.disable or not (authz.is_superuser(user) or authz.check_user_permission(user, KIND)):
            return ExecuteResult(ok=False, status="denied")
        enqueue(user.pk, ctx.payload["target_free_bytes"], ctx.guard_id)
        return ExecuteResult(ok=True, accepted=True, status="queued")

    def on_terminal(self, ctx):
        return None

    def revise(self, old_payload, new_payload):
        raise GuardDenied("清理目标不可修改")

    def undo(self, ctx):
        raise GuardDenied("清理不可撤销")


SPEC = GuardKindSpec(
    id=KIND, owner="package_proxy", label_key="packageProxy.cleanup.trigger",
    payload_schema={"type": "object", "additionalProperties": False, "required": ["target_free_bytes"],
                    "properties": {"target_free_bytes": {"type": "integer", "minimum": 0, "maximum": 2**53 - 1}}},
    base_risk=Risk.LOW, scope_kind=None, assessors=(), grant_match_fields=("target_free_bytes",),
    handlers=CleanupGuard,
)


def request_cleanup(user_id, target, token):
    from src.apps.core.guard.services.entry import GuardEntry

    entry = GuardEntry()
    payload = {"target_free_bytes": target}
    actor = GuardActor(kind=ActorKind.USER, user_id=user_id)
    intent = GuardIntent(kind_id=KIND, payload=payload)
    if not token:
        result = entry.preflight(intent, actor)
        if result.outcome == Outcome.APPROVAL:
            pending = entry.submit(intent, actor)
            if pending.outcome == Outcome.APPROVAL:
                return {"accepted": False, "guard_id": pending.guard_id, "pending_approval": True}
            raise GuardDenied("审批策略已变更，请重试")
        if result.outcome != Outcome.PASS or not result.receipt:
            raise GuardDenied("需要操作确认")
        token = result.receipt.token
    receipt = entry.consume_receipt(token, kind_id=KIND, payload=payload, user_id=user_id)
    try:
        ticket = enqueue(user_id, target, receipt.guard_id)
    except Exception:
        report(receipt.guard_id, False, {"reason": "enqueue_failed"})
        raise
    return {"accepted": True, "target_free_bytes": target, "ticket": ticket}


def report(guard_id, ok, detail):
    if not guard_id:
        return
    from src.apps.core.guard.services.entry import GuardEntry

    try:
        GuardEntry().report_result(guard_id, ok=ok, detail=detail)
    except GuardDenied:
        return
