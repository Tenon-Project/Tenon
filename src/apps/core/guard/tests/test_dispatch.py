"""Guard outbox 重试与死信测试。"""
from __future__ import annotations

from datetime import timedelta

import pytest
from django.utils import timezone

from src.apps.core.guard.contracts import (
    ExecuteResult,
    GuardKindSpec,
    PreviewBundle,
    Risk,
    Summary,
)
from src.apps.core.guard.models import GuardOutbox, GuardRequest
from src.apps.core.guard.registry import build_registry
from src.apps.core.guard.services import dispatch

pytestmark = pytest.mark.django_db


class FailingHandlers:
    """始终失败的处理函数。"""

    def summary(self, payload):
        """摘要。"""
        return "fail"

    def preview(self, payload, risk):
        """预览。"""
        return PreviewBundle(blocks=(Summary(text="fail"),))

    def execute(self, ctx):
        """抛出异常。"""
        raise RuntimeError("executor failed")


class SuccessHandlers:
    """成功处理函数。"""

    calls: list = []

    def summary(self, payload):
        """摘要。"""
        return "ok"

    def preview(self, payload, risk):
        """预览。"""
        return PreviewBundle(blocks=(Summary(text="ok"),))

    def execute(self, ctx):
        """成功执行。"""
        SuccessHandlers.calls.append(ctx)
        return ExecuteResult(ok=True, status="done")


def _registry(handlers) -> object:
    """构造测试注册表。"""
    return build_registry(
        [
            GuardKindSpec(
                id="demo.action",
                owner="guard",
                label_key="guard.kinds.demo",
                payload_schema=None,
                base_risk=Risk.HIGH,
                scope_kind="system",
                assessors=(),
                grant_match_fields=(),
                handlers=handlers,
            )
        ]
    )


def _request(status: str = "approved") -> GuardRequest:
    """创建待执行请求。"""
    return GuardRequest.objects.create(
        kind_id="demo.action",
        requester_kind="user",
        requester_user_id=None,
        risk=3,
        payload={"name": "x"},
        payload_hash="b" * 64,
        policy_snapshot={},
        status=status,
        summary="x",
        idempotency_key="dispatch-1",
    )


def test_dispatch_retries_then_dead_letters(monkeypatch):
    """执行失败按退避重试，耗尽后进入死信并把请求置为失败。"""
    request = _request()
    outbox = GuardOutbox.objects.create(
        guard_id=request.id,
        kind_id=request.kind_id,
        action="execute",
        payload_hash=request.payload_hash,
        revision=1,
        next_attempt_at=timezone.now(),
    )
    registry = _registry(FailingHandlers)
    monkeypatch.setattr(dispatch, "default_guard_registry", lambda: registry)

    for _ in range(dispatch.MAX_ATTEMPTS):
        GuardOutbox.objects.filter(id=outbox.id).update(next_attempt_at=timezone.now())
        dispatch.dispatch_due(limit=1)

    outbox.refresh_from_db()
    request.refresh_from_db()
    assert outbox.status == "dead"
    assert outbox.attempt >= dispatch.MAX_ATTEMPTS
    assert request.status == "failed"


def test_confirmation_dispatch_waits_for_cooldown(monkeypatch):
    """冷静期未结束时确认执行任务回退为 pending，不调用执行器。"""
    from datetime import timedelta

    from src.apps.core.guard.models import GuardConfirmation

    future = timezone.now() + timedelta(seconds=60)
    confirmation = GuardConfirmation.objects.create(
        kind_id="demo.action",
        actor_kind="user",
        actor_user_id=1,
        owner_user_id=1,
        risk=int(Risk.HIGH),
        payload={"name": "x"},
        payload_hash="b" * 64,
        status="confirmed",
        mode="async",
        summary="x",
        cooldown_until=future,
    )
    outbox = GuardOutbox.objects.create(
        guard_id=confirmation.id,
        kind_id="demo.action",
        action="confirm_execute",
        payload_hash="b" * 64,
        revision=1,
        next_attempt_at=timezone.now(),
    )
    registry = _registry(SuccessHandlers)
    monkeypatch.setattr(dispatch, "default_guard_registry", lambda: registry)
    SuccessHandlers.calls.clear()

    dispatch.dispatch_due(limit=1)

    outbox.refresh_from_db()
    assert outbox.status == "pending"
    assert outbox.next_attempt_at >= future - timedelta(seconds=1)
    assert SuccessHandlers.calls == []


def test_confirmation_expiry_sweep_enqueues_terminal(monkeypatch):
    """超时确认挑战被置为过期、投递终态收敛任务并发布过期事件。"""
    from datetime import timedelta

    from src.apps.core.guard import tasks as guard_tasks
    from src.apps.core.guard.models import GuardConfirmation
    from src.apps.core.guard.services import events as guard_events
    from src.apps.core.guard.tasks import run_confirmation_expiry_sweep

    monkeypatch.setattr(
        guard_tasks, "default_guard_registry", lambda: _registry(SuccessHandlers)
    )
    published: list[tuple[str, dict[str, object]]] = []
    monkeypatch.setattr(
        guard_events,
        "publish_guard_event",
        lambda event_type, **kwargs: published.append((event_type, kwargs)),
    )

    confirmation = GuardConfirmation.objects.create(
        kind_id="demo.action",
        actor_kind="user",
        actor_user_id=1,
        owner_user_id=1,
        risk=int(Risk.HIGH),
        payload={"name": "x"},
        payload_hash="b" * 64,
        status="challenged",
        mode="interactive",
        summary="x",
        challenge_expires_at=timezone.now() - timedelta(seconds=1),
    )

    result = run_confirmation_expiry_sweep()

    confirmation.refresh_from_db()
    assert result == {"scanned": 1, "expired": 1}
    assert confirmation.status == "expired"
    outbox = GuardOutbox.objects.get(guard_id=confirmation.id, action="terminal")
    assert outbox.status == "pending"
    assert outbox.kind_id == "demo.action"
    assert [item[0] for item in published] == ["guard.expired"]
    event = published[0][1]
    assert event["kind"].id == "demo.action"
    assert event["guard_id"] == str(confirmation.id)
    assert event["subsystem"] == "confirm"
    assert event["scope"] is None
    assert event["risk"] == Risk.HIGH
    assert event["status"] == "expired"
    assert event["revision"] == 1
    assert event["actor_user_id"] == 1
    assert event["requester_user_id"] == 1
    assert event["recipients"] == (1,)
    assert event["summary"] == "x"
    assert event["link"] == f"/guard?confirmation={confirmation.id}"


def test_dispatch_skips_when_payload_hash_differs(monkeypatch):
    """payload 哈希不一致时不得执行。"""
    request = _request()
    GuardOutbox.objects.create(
        guard_id=request.id,
        kind_id=request.kind_id,
        action="execute",
        payload_hash="c" * 64,
        revision=1,
        next_attempt_at=timezone.now(),
    )
    registry = _registry(SuccessHandlers)
    monkeypatch.setattr(dispatch, "default_guard_registry", lambda: registry)
    SuccessHandlers.calls.clear()

    dispatch.dispatch_due(limit=1)
    assert SuccessHandlers.calls == []
    outbox = GuardOutbox.objects.get(guard_id=request.id)
    assert outbox.status == "done"


def test_dispatch_executes_once(monkeypatch):
    """正常路径执行一次并标记成功。"""
    request = _request()
    GuardOutbox.objects.create(
        guard_id=request.id,
        kind_id=request.kind_id,
        action="execute",
        payload_hash=request.payload_hash,
        revision=1,
        next_attempt_at=timezone.now(),
    )
    registry = _registry(SuccessHandlers)
    monkeypatch.setattr(dispatch, "default_guard_registry", lambda: registry)
    SuccessHandlers.calls.clear()

    stats = dispatch.dispatch_due(limit=1)
    assert stats["claimed"] == 1
    request.refresh_from_db()
    outbox = GuardOutbox.objects.get(guard_id=request.id)
    assert request.status == "succeeded"
    assert outbox.status == "done"
    assert len(SuccessHandlers.calls) == 1


def test_claim_does_not_steal_active_lock() -> None:
    """未过期的 running 锁不得被第二个 worker 覆盖。"""
    import uuid

    now = timezone.now()
    outbox = GuardOutbox.objects.create(
        guard_id=uuid.uuid4(),
        kind_id="demo.action",
        action="execute",
        payload_hash="c" * 64,
        revision=1,
        next_attempt_at=now,
    )
    assert dispatch._claim(outbox.id, now, now) is True
    outbox.refresh_from_db()
    owner = outbox.lock_owner
    assert owner

    assert dispatch._claim(outbox.id, now, now) is False
    outbox.refresh_from_db()
    assert outbox.lock_owner == owner
    assert outbox.attempt == 1


@pytest.mark.parametrize("legacy", [False, True])
def test_confirmation_expiry_sweep_async_row_handling(legacy) -> None:
    """异步确认单与过期清扫的契约分界。

    legacy=False：设了 challenge_expires_at 的异步确认单**不**随 TTL 置过期
    （该字段是「保持到票据失效」的下限而非过期触发点，窗口保持等待人工
    确认，见 node_manager 维护窗口收敛测试）；
    legacy=True：无过期时间的存量异步单按创建时间兜底置过期。
    """
    import uuid

    from src.apps.core.guard.models import GuardConfirmation
    from src.apps.core.guard.tasks import run_confirmation_expiry_sweep

    confirmation = GuardConfirmation.objects.create(
        id=uuid.uuid4(),
        kind_id="demo.action",
        actor_kind="user",
        actor_user_id=1,
        owner_user_id=1,
        risk=int(Risk.HIGH),
        payload={"name": "x"},
        payload_hash="d" * 64,
        status="challenged",
        mode="async",
        summary="x",
        challenge_expires_at=None if legacy else timezone.now() - timedelta(seconds=1),
    )
    if legacy:
        GuardConfirmation.objects.filter(id=confirmation.id).update(
            created_at=timezone.now() - timedelta(days=1),
        )

    result = run_confirmation_expiry_sweep()

    confirmation.refresh_from_db()
    if legacy:
        assert confirmation.status == "expired"
        assert result == {"scanned": 1, "expired": 1}
    else:
        assert confirmation.status == "challenged"
        assert result["expired"] == 0


def test_report_result_during_execute_is_not_overwritten(monkeypatch) -> None:
    """执行器内快速回报成功后，派发器不得覆盖为 dispatched/accepted。"""
    from unittest.mock import patch

    from src.apps.core.guard.services.entry import GuardEntry

    class QuickResultHandlers:
        """执行器内先行回报终态的处理函数。"""

        def execute(self, ctx):
            """先回报终态，再返回 accepted。"""
            GuardEntry().report_result(ctx.guard_id, ok=True, detail={"finished": True})
            return ExecuteResult(ok=True, accepted=True, status="queued")

        def summary(self, payload):
            """摘要。"""
            return "quick"

        def preview(self, payload, risk):
            """预览。"""
            return PreviewBundle(blocks=(Summary(text="quick"),))

    request = _request()
    outbox = GuardOutbox.objects.create(
        guard_id=request.id,
        kind_id=request.kind_id,
        action="execute",
        payload_hash=request.payload_hash,
        revision=1,
        status="running",
    )
    registry = _registry(QuickResultHandlers)
    with patch.object(dispatch, "default_guard_registry", return_value=registry), patch.object(
        dispatch, "publish_guard_event"
    ):
        dispatch._run(outbox.id)

    request.refresh_from_db()
    outbox.refresh_from_db()
    assert request.status == "succeeded"
    assert request.dispatch_status == "succeeded"
    assert request.result == {"finished": True}
    assert outbox.status == "done"


def test_confirmation_report_result_during_execute_is_not_overwritten(monkeypatch) -> None:
    """确认执行中快速回报成功后，派发器不得覆盖为 dispatched/accepted。"""
    from types import SimpleNamespace
    from unittest.mock import patch

    from src.apps.core.guard.models import GuardConfirmation
    from src.apps.core.guard.services.entry import GuardEntry

    class QuickResultHandlers:
        """执行器内先行回报终态的处理函数。"""

        def execute(self, ctx):
            """先回报终态，再返回 accepted。"""
            GuardEntry().report_result(ctx.guard_id, ok=True, detail={"finished": True})
            return ExecuteResult(ok=True, accepted=True, status="queued")

        def summary(self, payload):
            """摘要。"""
            return "quick"

        def preview(self, payload, risk):
            """预览。"""
            return PreviewBundle(blocks=(Summary(text="quick"),))

    confirmation = GuardConfirmation.objects.create(
        kind_id="demo.action",
        actor_kind="user",
        actor_user_id=1,
        owner_user_id=1,
        risk=int(Risk.HIGH),
        payload={"name": "x"},
        payload_hash="b" * 64,
        status="confirmed",
        mode="async",
        summary="quick",
    )
    outbox = GuardOutbox.objects.create(
        guard_id=confirmation.id,
        kind_id=confirmation.kind_id,
        action="confirm_execute",
        payload_hash=confirmation.payload_hash,
        revision=1,
        status="running",
    )
    quick_kind = SimpleNamespace(id="demo.action", owner="guard", base_risk=Risk.HIGH)
    with patch.object(dispatch, "publish_guard_event"):
        dispatch._run_confirmation(outbox, QuickResultHandlers(), quick_kind)

    confirmation.refresh_from_db()
    outbox.refresh_from_db()
    assert confirmation.status == "succeeded"
    assert confirmation.dispatch_status == "succeeded"
    assert confirmation.result == {"finished": True}
    assert outbox.status == "done"


def test_dispatch_skips_request_invalidated_before_claim(monkeypatch) -> None:
    """认领前被置为 invalidated 的请求不得执行，也不得被覆盖状态。"""
    from unittest.mock import patch

    executions: list[str] = []

    class CountingHandlers:
        """记录执行调用的处理函数。"""

        def execute(self, ctx):
            """记录执行调用。"""
            executions.append(ctx.guard_id)
            return ExecuteResult(ok=True, status="done")

        def summary(self, payload):
            """摘要。"""
            return "count"

        def preview(self, payload, risk):
            """预览。"""
            return PreviewBundle(blocks=(Summary(text="count"),))

    request = _request()
    outbox = GuardOutbox.objects.create(
        guard_id=request.id,
        kind_id=request.kind_id,
        action="execute",
        payload_hash=request.payload_hash,
        revision=1,
        status="running",
    )
    registry = _registry(CountingHandlers)
    original = dispatch._actor_from_request

    def invalidate_before_claim(row):
        """在派发认领前把请求置为失效。"""
        GuardRequest.objects.filter(id=row.id).update(
            status="invalidated",
            invalidation_reason="probe-invalidated",
        )
        return original(row)

    with patch.object(dispatch, "default_guard_registry", return_value=registry), patch.object(
        dispatch, "publish_guard_event"
    ), patch.object(dispatch, "_actor_from_request", side_effect=invalidate_before_claim):
        dispatch._run(outbox.id)

    request.refresh_from_db()
    outbox.refresh_from_db()
    assert executions == []
    assert request.status == "invalidated"
    assert request.invalidation_reason == "probe-invalidated"
    assert outbox.status == "done"


def test_report_result_and_cancel_publish_terminal_events(monkeypatch) -> None:
    """业务结果回报和取消确认必须发布 Guard 终态事件。"""
    from src.apps.core.guard.models import GuardConfirmation
    from src.apps.core.guard.services import entry as entry_module
    from src.apps.core.guard.services.entry import GuardEntry

    monkeypatch.setattr(
        entry_module, "default_guard_registry", lambda: _registry(SuccessHandlers),
    )
    events: list[tuple[str, dict[str, object]]] = []
    monkeypatch.setattr(
        entry_module,
        "publish_guard_event",
        lambda event_type, **kwargs: events.append((event_type, kwargs)),
    )

    request = _request()
    GuardEntry().report_result(request.id, ok=True, detail={"done": True})
    assert events[-1][0] == "guard.executed"

    confirmation = GuardConfirmation.objects.create(
        kind_id="demo.action",
        actor_kind="user",
        actor_user_id=1,
        owner_user_id=1,
        risk=int(Risk.HIGH),
        payload={"name": "x"},
        payload_hash="b" * 64,
        status="challenged",
        mode="async",
        summary="x",
    )
    GuardEntry().cancel_confirmation(str(confirmation.id), actor_user_id=1)
    assert events[-1][0] == "guard.cancelled"


def test_report_result_does_not_overwrite_terminal_rows() -> None:
    """失效/取消后的迟到业务回报不得把记录改回成功。"""
    from src.apps.core.guard.models import GuardConfirmation
    from src.apps.core.guard.services.entry import GuardEntry

    request = _request(status="invalidated")
    assert GuardEntry().report_result(request.id, ok=True) == "invalidated"
    request.refresh_from_db()
    assert request.status == "invalidated"
    assert request.result == {}

    confirmation = GuardConfirmation.objects.create(
        kind_id="demo.action",
        actor_kind="user",
        actor_user_id=1,
        owner_user_id=1,
        risk=int(Risk.HIGH),
        payload={"name": "x"},
        payload_hash="b" * 64,
        status="cancelled",
        mode="async",
        summary="x",
    )
    assert GuardEntry().report_result(confirmation.id, ok=True) == "cancelled"
    confirmation.refresh_from_db()
    assert confirmation.status == "cancelled"


def test_invalidation_does_not_overwrite_completed_request(monkeypatch) -> None:
    """失效检查期间请求已执行完成时，不得覆盖为 invalidated。"""
    from src.apps.core.guard.contracts import InvalidationVerdict
    from src.apps.core.guard.tasks import run_invalidation_sweep

    class RacingHandlers:
        """在失效检查期间把请求推进到已完成状态的竞态处理函数。"""

        def summary(self, payload):
            """摘要。"""
            return "racing"

        def execute(self, ctx):
            """执行。"""
            return ExecuteResult(ok=True)

        def invalidation(self, payload):
            """检查期间把请求推进到已完成。"""
            from src.apps.core.guard.models import GuardRequest

            GuardRequest.objects.filter(id=payload["request_id"]).update(
                status="succeeded",
                dispatch_status="succeeded",
            )
            return InvalidationVerdict(valid=False, reason="completed")

    kind = GuardKindSpec(
        id="demo.action",
        owner="guard",
        label_key="guard.kinds.demo",
        payload_schema=None,
        base_risk=Risk.HIGH,
        scope_kind="system",
        assessors=(),
        grant_match_fields=(),
        handlers=RacingHandlers,
    )
    request = GuardRequest.objects.create(
        kind_id="demo.action",
        requester_kind="user",
        requester_user_id=1,
        risk=int(Risk.HIGH),
        payload={},
        payload_hash="f" * 64,
        policy_snapshot={},
        status="pending",
        summary="racing",
        idempotency_key="invalidation-race",
    )
    from src.apps.core.guard.models import GuardRequest as RequestModel

    RequestModel.objects.filter(id=request.id).update(payload={"request_id": str(request.id)})
    registry = build_registry([kind])
    from src.apps.core.guard import tasks as guard_tasks

    monkeypatch.setattr(guard_tasks, "default_guard_registry", lambda: registry)
    result = run_invalidation_sweep(limit=10)

    request.refresh_from_db()
    assert result["invalidated"] == 0
    assert request.status == "succeeded"


def test_invalidation_sweep_advances_cursor_across_pages(monkeypatch) -> None:
    """多轮有界失效扫描应推进游标，不能永远只检查最早一页。"""
    import uuid

    from django.core.cache import cache

    from src.apps.core.guard.contracts import InvalidationVerdict
    from src.apps.core.guard.tasks import run_invalidation_sweep

    class InvalidatingHandlers:
        """将所有请求判为失效的处理函数。"""

        def summary(self, payload):
            """摘要。"""
            return "stale"

        def preview(self, payload, risk):
            """预览。"""
            return PreviewBundle(blocks=(Summary(text="stale"),))

        def execute(self, ctx):
            """执行。"""
            return ExecuteResult(ok=True)

        def invalidation(self, payload):
            """所有请求都失效。"""
            return InvalidationVerdict(valid=False, reason="stale")

    kind = GuardKindSpec(
        id="demo.action", owner="guard", label_key="guard.kinds.demo",
        payload_schema=None, base_risk=Risk.HIGH, scope_kind="system",
        assessors=(), grant_match_fields=(), handlers=InvalidatingHandlers,
    )
    for index in range(3):
        GuardRequest.objects.create(
            kind_id="demo.action", requester_kind="user", requester_user_id=1,
            risk=int(Risk.HIGH), payload={"index": index}, payload_hash="a" * 64,
            policy_snapshot={}, status="pending", summary="stale",
            idempotency_key=f"invalidation-page-{index}",
        )
    from src.apps.core.guard import tasks as guard_tasks

    cache.clear()
    monkeypatch.setattr(
        guard_tasks, "default_guard_registry",
        lambda: build_registry([kind]),
    )
    first = run_invalidation_sweep(limit=2)
    second = run_invalidation_sweep(limit=2)
    assert first["scanned"] == 2
    assert second["scanned"] == 1
    assert first["invalidated"] + second["invalidated"] == 3


def test_inbox_reconcile_advances_cursor_across_pages() -> None:
    """多轮待办校对应推进游标，501 个活动阶段不会只覆盖前 500 个。"""
    from django.core.cache import cache

    from src.apps.core.guard.approval.inbox import reconcile_inbox
    from src.apps.core.guard.models import GuardStage

    for index in range(3):
        request = GuardRequest.objects.create(
            kind_id="demo.action", requester_kind="user", requester_user_id=1,
            risk=int(Risk.HIGH), payload={"index": index}, payload_hash="b" * 64,
            policy_snapshot={}, status="pending", summary="inbox",
            idempotency_key=f"inbox-page-{index}",
        )
        GuardStage.objects.create(
            request=request, revision=1, index=0, quorum="n", required=1,
            sources=[], status="active",
        )
    cache.clear()
    first = reconcile_inbox(limit=2)
    second = reconcile_inbox(limit=2)
    assert first["scanned"] == 2
    assert second["scanned"] == 1
    assert first["scanned"] + second["scanned"] == 3


class TerminalHandlers(SuccessHandlers):
    """记录终态收敛调用的处理函数。"""

    calls: list = []

    def on_terminal(self, ctx):
        """记录终态上下文。"""
        TerminalHandlers.calls.append(ctx)


def _outbox(guard_id, action: str, payload_hash: str = "b" * 64) -> GuardOutbox:
    """构造到期 outbox。"""
    return GuardOutbox.objects.create(
        guard_id=guard_id,
        kind_id="demo.action",
        action=action,
        payload_hash=payload_hash,
        revision=1,
        next_attempt_at=timezone.now(),
    )


def _confirmation(status: str, payload_hash: str = "b" * 64):
    """构造确认记录。"""
    from src.apps.core.guard.models import GuardConfirmation

    return GuardConfirmation.objects.create(
        kind_id="demo.action",
        actor_kind="user",
        actor_user_id=1,
        risk=int(Risk.HIGH),
        payload={"name": "x"},
        payload_hash=payload_hash,
        status=status,
        mode="async",
        summary="x",
        revision=1,
    )


def test_terminal_request_calls_on_terminal(monkeypatch) -> None:
    """终态任务把请求终态交给业务收敛函数。"""
    request = _request(status="invalidated")
    outbox = _outbox(request.id, "terminal")
    TerminalHandlers.calls.clear()
    monkeypatch.setattr(
        dispatch, "default_guard_registry", lambda: _registry(TerminalHandlers)
    )

    dispatch.dispatch_due(limit=5)

    outbox.refresh_from_db()
    assert outbox.status == "done"
    assert TerminalHandlers.calls[0].guard_id == str(request.id)
    assert TerminalHandlers.calls[0].status == "invalidated"


def test_terminal_without_handler_marks_done(monkeypatch) -> None:
    """未实现 on_terminal 的类型直接完成任务。"""
    request = _request(status="invalidated")
    outbox = _outbox(request.id, "terminal")
    monkeypatch.setattr(
        dispatch, "default_guard_registry", lambda: _registry(SuccessHandlers)
    )

    dispatch.dispatch_due(limit=5)

    outbox.refresh_from_db()
    assert outbox.status == "done"


def test_terminal_confirmation_calls_on_terminal(monkeypatch) -> None:
    """确认记录的终态任务同样交给业务收敛。"""
    confirmation = _confirmation("expired")
    outbox = _outbox(confirmation.id, "terminal")
    TerminalHandlers.calls.clear()
    monkeypatch.setattr(
        dispatch, "default_guard_registry", lambda: _registry(TerminalHandlers)
    )

    dispatch.dispatch_due(limit=5)

    outbox.refresh_from_db()
    assert outbox.status == "done"
    assert TerminalHandlers.calls[0].guard_id == str(confirmation.id)
    assert TerminalHandlers.calls[0].status == "expired"


def test_terminal_missing_record_marks_done(monkeypatch) -> None:
    """请求与确认都不存在时完成任务。"""
    import uuid

    outbox = _outbox(uuid.uuid4(), "terminal")
    monkeypatch.setattr(
        dispatch, "default_guard_registry", lambda: _registry(SuccessHandlers)
    )

    dispatch.dispatch_due(limit=5)

    outbox.refresh_from_db()
    assert outbox.status == "done"


def test_confirm_execute_rejects_missing_and_inactive(monkeypatch) -> None:
    """确认执行任务对缺失、已取消与未确认记录直接收口。"""
    import uuid

    monkeypatch.setattr(
        dispatch, "default_guard_registry", lambda: _registry(SuccessHandlers)
    )

    missing = _outbox(uuid.uuid4(), "confirm_execute")
    cancelled = _confirmation("cancelled")
    cancelled_outbox = _outbox(cancelled.id, "confirm_execute")
    challenged = _confirmation("challenged")
    challenged_outbox = _outbox(challenged.id, "confirm_execute")

    dispatch.dispatch_due(limit=5)

    for outbox in (missing, cancelled_outbox, challenged_outbox):
        outbox.refresh_from_db()
        assert outbox.status == "done"


def test_confirm_execute_failure_marks_confirmation_failed(monkeypatch) -> None:
    """执行器返回失败时确认记录进入 failed。"""

    class FailingExecute(SuccessHandlers):
        """执行器返回失败结果的处理函数。"""

        def execute(self, ctx):
            """返回失败结果，模拟执行器失败。"""
            return ExecuteResult(ok=False, status="failed")

    confirmation = _confirmation("confirmed")
    outbox = _outbox(confirmation.id, "confirm_execute")
    monkeypatch.setattr(
        dispatch, "default_guard_registry", lambda: _registry(FailingExecute)
    )

    dispatch.dispatch_due(limit=5)

    confirmation.refresh_from_db()
    outbox.refresh_from_db()
    assert confirmation.status == "failed"
    assert outbox.status == "done"


def test_fail_request_marks_request_and_confirmation_failed(monkeypatch) -> None:
    """重试耗尽时请求与确认都被标记失败。"""
    monkeypatch.setattr(
        dispatch, "default_guard_registry", lambda: _registry(TerminalHandlers)
    )
    request = _request(status="dispatched")
    request_outbox = _outbox(request.id, "execute")
    request_outbox.last_error = "boom"
    request_outbox.save(update_fields=["last_error"])

    dispatch._fail_request(request_outbox)
    request.refresh_from_db()
    assert request.status == "failed"

    confirmation = _confirmation("dispatched")
    confirm_outbox = _outbox(confirmation.id, "confirm_execute")
    confirm_outbox.last_error = "boom"
    confirm_outbox.save(update_fields=["last_error"])

    dispatch._fail_request(confirm_outbox)
    confirmation.refresh_from_db()
    assert confirmation.status == "failed"


def test_call_on_terminal_swallows_business_errors() -> None:
    """业务终态异常与未注册类型都不得中断派发。"""

    class BrokenHandlers(SuccessHandlers):
        """终态收敛抛异常的处理函数。"""

        def on_terminal(self, ctx):
            """抛出异常，模拟业务终态收敛失败。"""
            raise RuntimeError("terminal boom")

    dispatch._call_on_terminal(
        _registry(BrokenHandlers),
        guard_id="g-1",
        kind_id="demo.action",
        status="failed",
        reason="retry_exhausted",
        payload={},
        actor_user_id=1,
        automation_ref="",
    )
    dispatch._call_on_terminal(
        _registry(SuccessHandlers),
        guard_id="g-2",
        kind_id="missing.kind",
        status="failed",
        reason="retry_exhausted",
        payload={},
        actor_user_id=1,
        automation_ref="",
    )
