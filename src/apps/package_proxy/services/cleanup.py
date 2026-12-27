"""缓存清理的 guard 审批门控与 worker 任务入队（pip 中央代理）。

清理登记为低风险操作：预检直通或按策略转审批；回执核销后入队
LRU 巡检任务，执行事实以 guard_id 幂等记录在 CleanupExecution。
"""

from django.core import signing
from src.apps.core.guard.contracts import (
    ActorKind, ExecuteResult, GuardActor, GuardDenied, GuardIntent, GuardKindSpec,
    Headline, InvalidationVerdict, Outcome, PreviewBundle, Risk,
)

KIND = "package_proxy.cleanup"
TASK = "package_proxy.maintenance_cleanup"


def enqueue(actor, target, key):
    """把清理请求投递到 worker 队列并返回签名回执票。

    Args:
        actor: 发起清理的用户主键。
        target: 目标释放字节数（0 表示仅清理超容量部分）。
        key: 审批 guard_id（参与幂等键构造）。

    Returns:
        含发起者与任务标识的签名票（供后续回报核对）。
    """
    from src.apps.workers.task_queue import TaskQueue

    task = TaskQueue.enqueue(
        "package_proxy", TASK, {"target_free_bytes": target, "requested_by": str(actor), "guard_id": str(key)},
        idempotency_key=f"pip-cleanup:{actor}:{key}",
    )
    return signing.dumps([actor, str(task)], salt=KIND)


class CleanupGuard:
    """清理操作的 guard 处理器：载荷 schema、摘要、预览与执行回调。"""

    def resolve_scope(self, payload):
        """清理为全局操作，不做资源范围解析（恒返回 None）。"""
        return None

    def summary(self, payload):
        """生成审批摘要文案（含目标释放字节数）。"""
        target = payload["target_free_bytes"]
        return f"清理未锁定的 pip 缓存，目标释放 {target} 字节" if target else "清理超出容量的未锁定 pip 缓存"

    def preview(self, payload, risk):
        """生成预览包（仅动作标题，无对象清单）。"""
        return PreviewBundle(headline=Headline(action=self.summary(payload), object_kind="pip"))

    def invalidation(self, payload):
        """清理不使任何已授权范围失效（恒判定有效）。"""
        return InvalidationVerdict(valid=True)

    def execute(self, ctx):
        """核销回执后执行：复核发起人权限并入队清理任务。

        Returns:
            权限不足时 denied；受理成功时 queued。
        """
        from src.apps.core.authz.service import default_authorization_service as authz
        from src.apps.user_manager.models import User

        user = User.objects.filter(pk=ctx.actor.user_id).first()
        if not user or user.disable or not (authz.is_superuser(user) or authz.check_user_permission(user, KIND)):
            return ExecuteResult(ok=False, status="denied")
        enqueue(user.pk, ctx.payload["target_free_bytes"], ctx.guard_id)
        return ExecuteResult(ok=True, accepted=True, status="queued")

    def on_terminal(self, ctx):
        """无终态回调（执行结果经 report 另行回报）。"""
        return None

    def revise(self, old_payload, new_payload):
        """清理目标不可修改：修订一律拒绝。

        Raises:
            GuardDenied: 恒拒绝。
        """
        raise GuardDenied("清理目标不可修改")

    def undo(self, ctx):
        """清理不可撤销：撤销一律拒绝。

        Raises:
            GuardDenied: 恒拒绝。
        """
        raise GuardDenied("清理不可撤销")


SPEC = GuardKindSpec(
    id=KIND, owner="package_proxy", label_key="packageProxy.cleanup.trigger",
    payload_schema={"type": "object", "additionalProperties": False, "required": ["target_free_bytes"],
                    "properties": {"target_free_bytes": {"type": "integer", "minimum": 0, "maximum": 2**53 - 1}}},
    base_risk=Risk.LOW, scope_kind=None, assessors=(), grant_match_fields=("target_free_bytes",),
    handlers=CleanupGuard,
)


def request_cleanup(user_id, target, token):
    """发起一次缓存清理请求（回执核销后入队）。

    Args:
        user_id: 发起人用户主键。
        target: 目标释放字节数。
        token: 预授权回执令牌；为空时走预检（直通或转审批）。

    Returns:
        受理结果：转审批时含 guard_id 与 pending_approval；
        直通时含回执票 ticket。

    Raises:
        GuardDenied: 需要操作确认、审批策略变更或入队失败。
    """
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
    """向 guard 回报清理执行结果（guard_id 为空时静默跳过）。"""
    if not guard_id:
        return
    from src.apps.core.guard.services.entry import GuardEntry

    try:
        GuardEntry().report_result(guard_id, ok=ok, detail=detail)
    except GuardDenied:
        return
