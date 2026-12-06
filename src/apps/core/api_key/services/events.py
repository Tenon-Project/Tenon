"""api_key 子模块事件装配：发布 + 订阅。

发布（本模块 → 事件总线）：
- ``api_key.revoke`` —— 凭据被吊销。payload 携带 ``client_id``、
  ``credential_id``、``actor_user_id``、``reason``。消费方（apps/mcp
  的工具目录缓存、通知域）靠此事件即时失效低档缓存。

订阅（事件总线 → 本模块）：本模块是凭据的 source of truth，自身无需消费
事件；``register_subscribers`` 为「按 app 对称装配订阅」的约定占位，
保持空的显式调用点（未来若需监听 user_manager 禁用事件来失效凭据状态，
在此接线即可，避免散落在 ready() 里）。

订阅函数零 DB/零审计副作用；实际动作（jti 黑名单、缓存失效）在
service 层内联完成，事件只承载广播语义。
"""
from __future__ import annotations

import uuid
from datetime import datetime

from django.utils import timezone

from src.apps.core.contracts.events import DomainEvent
from src.apps.core.events.bus import DomainEventBus
from src.util.logger import Log


class ApiKeyEventType:
    """api_key 域事件名常量。"""

    REVOKE = "api_key.revoke"

    ALL: tuple[str, ...] = (REVOKE,)


def publish_revoke_event(
    *,
    client_id: str,
    credential_id: uuid.UUID | str,
    actor_user_id: int | None = None,
    reason: str = "manual_revoke",
    occurred_at: datetime | None = None,
) -> None:
    """发布一次凭据吊销事件（幂等、非关键路径：失败仅告警不抛出）。

    调用方须在 DB 提交后调用（或包在 ``transaction.on_commit`` 内），
    避免回滚事务里发出「已失效」广播。
    """
    from src.apps.core.events.bus import default_event_bus

    try:
        event = DomainEvent(
            event_id=str(uuid.uuid4()),
            event_type=ApiKeyEventType.REVOKE,
            occurred_at=occurred_at or timezone.now(),
            actor=None,
            payload={
                "client_id": str(client_id),
                "credential_id": str(credential_id),
                "actor_user_id": int(actor_user_id) if actor_user_id else None,
                "reason": str(reason),
            },
            aggregate_type="api_key",
            aggregate_id=str(credential_id),
        )
        default_event_bus.publish(event)
    except Exception as exc:  # noqa: BLE001 - 事件是广播副作用，不得阻断主流程
        Log.warning(f"[api_key] 吊销事件发布失败 client_id={client_id}: {exc}")


def register_subscribers(bus: DomainEventBus) -> None:
    """按约定对称装配订阅（当前 api_key 域无内部订阅，占位保留）。

    Parameters
    ----------
    bus:
        事件总线实例（``default_event_bus``），鸭子接口 ``subscribe``。
    """
    # 预留：监听 user_manager 主体禁用事件 → 失效该主体名下凭据 token 状态。
    # 暂不订阅：主体禁用由 parse_token 的 key 状态复核兜底（≤10s TTL）。
    del bus  # 显式占位，避免 lint 未用参数
    return None
