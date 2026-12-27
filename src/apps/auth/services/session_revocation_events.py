from __future__ import annotations

import uuid
from datetime import timedelta

from django.db import transaction
from django.db.models import Q, QuerySet
from django.utils import timezone

from src.apps.auth.models import UserSessionRevocationEvent
from src.apps.core.contracts.identity_events import (
    USER_SESSION_REVOCATION_REASONS,
    USER_SESSIONS_REVOKED_EVENT,
    UserSessionsRevokedPayload,
)
from src.util.logger import Log


DELIVERY_LEASE_SECONDS = 60
MAX_RETRY_DELAY_SECONDS = 300
# 人工收敛终态的错误码，区分「从未投递」与「投递成功后清理」。
DISCARD_ERROR_CODE = "manual_discard"


def record_user_sessions_revoked(
    *,
    user_id: int,
    reason: str,
    idempotency_key: str | None = None,
) -> UserSessionsRevokedPayload:
    """在当前事务中持久化会话撤销事实，并仅在提交后尝试入队投递。

    Args:
        user_id: 受影响用户的正整数 ID。
        reason: 来自 ``USER_SESSION_REVOCATION_REASONS`` 的合法撤销原因。
        idempotency_key: 可选的调用方幂等键。

    Returns:
        表示已持久化事实的 ``UserSessionsRevokedPayload`` 对象。

    Raises:
        ValueError: ``user_id``、``reason``、``idempotency_key`` 非法或与已有记录冲突时抛出。
    """
    normalized_user_id = _positive_user_id(user_id)
    normalized_reason = str(reason or "").strip()
    if normalized_reason not in USER_SESSION_REVOCATION_REASONS:
        raise ValueError("session revocation reason is invalid")
    event_id = uuid.uuid4()
    normalized_key = _idempotency_key(idempotency_key or f"session-revocation:{event_id}")
    occurred_at = timezone.now()

    with transaction.atomic():
        record, created = UserSessionRevocationEvent.objects.get_or_create(
            idempotency_key=normalized_key,
            defaults={
                "event_id": event_id,
                "user_id": normalized_user_id,
                "reason": normalized_reason,
                "occurred_at": occurred_at,
                "next_attempt_at": occurred_at,
            },
        )
        if not created and (
            record.user_id != normalized_user_id or record.reason != normalized_reason
        ):
            raise ValueError("session revocation idempotency key conflict")
        transaction.on_commit(
            lambda event_id=str(record.event_id): enqueue_user_session_revocation(event_id),
            robust=True,
        )

    return _payload_from_record(record)


def enqueue_user_session_revocation(event_id: str) -> dict[str, object]:
    """提交后仅唤醒独立 worker 队列；Redis 故障时 pending 事实仍由调度器追赶。

    Args:
        event_id: 已持久化撤销事件的 UUID 字符串。

    Returns:
        包含 ``"queued"`` 或 ``"deferred"`` 的状态字典。
    """
    normalized_event_id = _event_id(event_id)
    from src.apps.workers.task_queue import TaskQueue

    try:
        TaskQueue.enqueue(
            "default",
            "auth.session_revocation.dispatch",
            {"event_id": normalized_event_id},
            task_id=normalized_event_id,
            idempotency_key=f"auth-session-revocation:{normalized_event_id}",
        )
    except Exception as exc:
        Log.warning(
            "用户会话撤销事实入队失败: "
            f"event_id={normalized_event_id} error={type(exc).__name__}"
        )
        return {"status": "deferred", "error_code": "queue_unavailable"}
    return {"status": "queued", "event_id": normalized_event_id}


def enqueue_pending_user_session_revocations(limit: int = 50) -> dict[str, int]:
    """仅扫描到期撤销事件并入队，不在调度进程内同步调用插件订阅者。

    Args:
        limit: 单轮最大入队事件数（1 到 500 之间）。

    Returns:
        包含 ``queued`` 与 ``deferred`` 计数的字典。

    Raises:
        ValueError: ``limit`` 不是 1 到 500 之间的整数时抛出。
    """
    if type(limit) is not int or not 1 <= limit <= 500:
        raise ValueError("limit must be between 1 and 500")
    now = timezone.now()
    due = Q(
        status=UserSessionRevocationEvent.STATUS_PENDING,
        next_attempt_at__lte=now,
    ) | Q(
        status=UserSessionRevocationEvent.STATUS_DELIVERING,
        lease_expires_at__lte=now,
    )
    event_ids = tuple(
        str(value)
        for value in UserSessionRevocationEvent.objects.filter(due)
        .order_by("next_attempt_at", "created_at")
        .values_list("event_id", flat=True)[:limit]
    )
    queued = 0
    deferred = 0
    for pending_event_id in event_ids:
        result = enqueue_user_session_revocation(pending_event_id)
        if result["status"] == "queued":
            queued += 1
        else:
            deferred += 1
    return {"queued": queued, "deferred": deferred}


def dispatch_user_session_revocation(event_id: str) -> dict[str, object]:
    """按租约领取并投递单个撤销事件；失败时保持 pending 供调度器重放。

    Args:
        event_id: 待投递撤销事件的 UUID 字符串。

    Returns:
        投递状态字典（``idle``、``delivered``、``deferred`` 或 ``failed``）。
    """
    try:
        claimed = _claim_event(event_id=str(event_id))
    except Exception as exc:
        Log.warning(f"用户会话撤销事实领取失败: {type(exc).__name__}")
        return {"status": "failed", "error_code": "claim_failed"}
    if claimed is None:
        return {"status": "idle"}
    return _deliver_claimed(claimed)


def dispatch_pending_user_session_revocations(limit: int = 50) -> dict[str, int]:
    """有界重放待投递或租约过期的撤销事实，供独立调度器调用。

    Args:
        limit: 单轮最大处理事件数（1 到 500 之间）。

    Returns:
        包含 ``delivered``、``deferred`` 与 ``failed`` 计数的字典。

    Raises:
        ValueError: ``limit`` 不是 1 到 500 之间的整数时抛出。
    """
    if type(limit) is not int or not 1 <= limit <= 500:
        raise ValueError("limit must be between 1 and 500")
    delivered = 0
    deferred = 0
    failed = 0
    for _ in range(limit):
        try:
            claimed = _claim_event()
        except Exception as exc:
            Log.warning(f"用户会话撤销事实批量领取失败: {type(exc).__name__}")
            failed += 1
            break
        if claimed is None:
            break
        result = _deliver_claimed(claimed)
        if result["status"] == "delivered":
            delivered += 1
        elif result["status"] == "deferred":
            deferred += 1
        else:
            failed += 1
    return {"delivered": delivered, "deferred": deferred, "failed": failed}


def stale_pending_user_session_revocations(
    older_than_days: int,
) -> QuerySet[UserSessionRevocationEvent]:
    """返回长期无人订阅且已超龄、可人工收敛的 pending 事实查询集（共享谓词）。

    Args:
        older_than_days: 非负的天数阈值。

    Returns:
        匹配的 pending ``UserSessionRevocationEvent`` 查询集。

    Raises:
        ValueError: ``older_than_days`` 不是非负整数时抛出。
    """
    if type(older_than_days) is not int or older_than_days < 0:
        raise ValueError("older_than_days must be a non-negative integer")
    return UserSessionRevocationEvent.objects.filter(
        status=UserSessionRevocationEvent.STATUS_PENDING,
        occurred_at__lte=timezone.now() - timedelta(days=older_than_days),
    )


def discard_stale_user_session_revocations(
    *,
    older_than_days: int,
) -> dict[str, int]:
    """将长期无人订阅的 pending 事实人工收敛为 ``discarded`` 终态。

    用于唯一消费插件长期停用时的积压清理：调度器仅追赶 ``pending``/``delivering``，
    ``discarded`` 不再入队，同时保留历史事实供审计查询。

    Args:
        older_than_days: 非负的天数阈值。

    Returns:
        包含 ``discarded`` 更新行数的字典。
    """
    event_ids = tuple(
        str(value)
        for value in stale_pending_user_session_revocations(
            older_than_days
        ).values_list("event_id", flat=True)
    )
    if not event_ids:
        return {"discarded": 0}
    now = timezone.now()
    updated = UserSessionRevocationEvent.objects.filter(
        event_id__in=event_ids,
        status=UserSessionRevocationEvent.STATUS_PENDING,
    ).update(
        status=UserSessionRevocationEvent.STATUS_DISCARDED,
        last_error_code=DISCARD_ERROR_CODE,
        lease_expires_at=None,
        updated_at=now,
    )
    return {"discarded": updated}


def _claim_event(event_id: str | None = None) -> UserSessionRevocationEvent | None:
    """原子领取到期撤销事件并赋予投递租约。

    Args:
        event_id: 可选的 UUID 字符串，用于指定领取某个事件。

    Returns:
        已领取的 ``UserSessionRevocationEvent``；若无匹配到期事件则返回 ``None``。

    Raises:
        ValueError: 传入的 ``event_id`` 不是合法 UUID 时抛出。
    """
    now = timezone.now()
    due = Q(
        status=UserSessionRevocationEvent.STATUS_PENDING,
        next_attempt_at__lte=now,
    ) | Q(
        status=UserSessionRevocationEvent.STATUS_DELIVERING,
        lease_expires_at__lte=now,
    )
    with transaction.atomic():
        query = UserSessionRevocationEvent.objects.select_for_update().filter(due)
        if event_id is not None:
            try:
                normalized_event_id = str(uuid.UUID(str(event_id)))
            except (TypeError, ValueError, AttributeError) as exc:
                raise ValueError("event_id must be a UUID") from exc
            query = query.filter(event_id=normalized_event_id)
        record = query.order_by("next_attempt_at", "created_at").first()
        if record is None:
            return None
        record.status = UserSessionRevocationEvent.STATUS_DELIVERING
        record.attempt_count += 1
        record.lease_expires_at = now + timedelta(seconds=DELIVERY_LEASE_SECONDS)
        record.save(
            update_fields=["status", "attempt_count", "lease_expires_at", "updated_at"]
        )
        return record


def _deliver_claimed(record: UserSessionRevocationEvent) -> dict[str, object]:
    """向插件订阅者同步投递已领取租约的撤销事件。

    Args:
        record: 当前持有租约的 ``UserSessionRevocationEvent`` 实例。

    Returns:
        描述 ``delivered``、``deferred`` 或 ``failed`` 的状态字典。
    """
    from src.apps.plugin.core.event_bus import EventBus

    bus = EventBus()
    if not bus.get_subscribers(USER_SESSIONS_REVOKED_EVENT):
        _defer(record.event_id, "subscriber_unavailable", record.attempt_count)
        return {"status": "deferred", "error_code": "subscriber_unavailable"}
    try:
        bus.publish_sync_strict(
            USER_SESSIONS_REVOKED_EVENT,
            _payload_from_record(record).to_dict(),
            source_plugin="system",
        )
    except Exception as exc:
        Log.warning(
            "用户会话撤销事实投递失败: "
            f"event_id={record.event_id} error={type(exc).__name__}"
        )
        _defer(record.event_id, "subscriber_failed", record.attempt_count)
        return {"status": "failed", "error_code": "subscriber_failed"}

    now = timezone.now()
    UserSessionRevocationEvent.objects.filter(
        event_id=record.event_id,
        status=UserSessionRevocationEvent.STATUS_DELIVERING,
    ).update(
        status=UserSessionRevocationEvent.STATUS_DELIVERED,
        delivered_at=now,
        lease_expires_at=None,
        last_error_code="",
        updated_at=now,
    )
    return {"status": "delivered", "event_id": str(record.event_id)}


def _defer(event_id: object, error_code: str, attempt_count: int) -> None:
    """按指数退避延迟将已领取事件退回 ``pending`` 状态。

    Args:
        event_id: 已领取事件标识。
        error_code: 简短的机器可读延期原因码。
        attempt_count: 截至当前的累计投递次数。
    """
    exponent = min(max(int(attempt_count) - 1, 0), 6)
    delay_seconds = min(MAX_RETRY_DELAY_SECONDS, 5 * (2**exponent))
    now = timezone.now()
    UserSessionRevocationEvent.objects.filter(
        event_id=event_id,
        status=UserSessionRevocationEvent.STATUS_DELIVERING,
    ).update(
        status=UserSessionRevocationEvent.STATUS_PENDING,
        next_attempt_at=now + timedelta(seconds=delay_seconds),
        lease_expires_at=None,
        last_error_code=error_code,
        updated_at=now,
    )


def _payload_from_record(record: UserSessionRevocationEvent) -> UserSessionsRevokedPayload:
    """从数据库记录构造类型化事件载荷 DTO。

    Args:
        record: 源 ``UserSessionRevocationEvent`` 模型实例。

    Returns:
        冻结的 ``UserSessionsRevokedPayload`` 实例。
    """
    return UserSessionsRevokedPayload(
        event_id=str(record.event_id),
        user_id=int(record.user_id),
        reason=str(record.reason),
        occurred_at=record.occurred_at,
    )


def _positive_user_id(value: object) -> int:
    """校验用户 ID 为严格正整数。

    Args:
        value: 待校验的用户 ID 值。

    Returns:
        校验通过的正整数用户 ID。

    Raises:
        ValueError: ``value`` 不是正 ``int`` 时抛出。
    """
    if type(value) is not int or value <= 0:
        raise ValueError("user_id must be a positive integer")
    return value


def _idempotency_key(value: object) -> str:
    """校验并去除事件幂等键的首尾空白。

    Args:
        value: 待校验的幂等键。

    Returns:
        规范化后的幂等键字符串。

    Raises:
        ValueError: 幂等键为空、超过 160 字符或包含控制字符时抛出。
    """
    normalized = str(value or "").strip()
    if not normalized or len(normalized) > 160 or any(ord(char) < 32 for char in normalized):
        raise ValueError("idempotency_key is invalid")
    return normalized


def _event_id(value: object) -> str:
    """校验并规范化事件 UUID 字符串。

    Args:
        value: 待校验的 UUID 字符串或对象。

    Returns:
        规范化的小写 UUID 字符串。

    Raises:
        ValueError: ``value`` 无法解析为合法 UUID 时抛出。
    """
    try:
        parsed = uuid.UUID(str(value))
    except (TypeError, ValueError, AttributeError) as exc:
        raise ValueError("event_id must be a UUID") from exc
    return str(parsed)


__all__ = [
    "dispatch_pending_user_session_revocations",
    "dispatch_user_session_revocation",
    "discard_stale_user_session_revocations",
    "enqueue_pending_user_session_revocations",
    "enqueue_user_session_revocation",
    "record_user_sessions_revoked",
    "stale_pending_user_session_revocations",
]
