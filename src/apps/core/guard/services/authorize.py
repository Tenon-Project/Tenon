"""业务 API 的 Guard 授权辅助。

业务接口统一调用本模块：有回执先核销，没有回执则重新预检；只有 PASS 才
返回回执，其余结果抛 ``GuardRequired`` 携带预检详情，由 API 转换为 428。
"""
from __future__ import annotations

from collections.abc import Mapping

from src.apps.core.guard.contracts import (
    GuardActor,
    GuardIntent,
    GuardReceipt,
    GuardRequired,
    Risk,
    ScopeRef,
)
from src.apps.core.guard.services.entry import GuardEntry


def authorize(
    *,
    kind_id: str,
    payload: Mapping[str, object],
    actor: GuardActor,
    receipt_token: str = "",
    scope: ScopeRef | None = None,
    declared_risk: Risk | None = None,
) -> GuardReceipt:
    """核销回执或重新预检，非 PASS 时抛 ``GuardRequired``。"""
    entry = GuardEntry()
    if receipt_token:
        return entry.consume_receipt(
            receipt_token,
            kind_id=kind_id,
            payload=payload,
            user_id=actor.user_id,
        )
    result = entry.preflight(
        GuardIntent(
            kind_id=kind_id,
            payload=payload,
            scope=scope,
            declared_risk=declared_risk,
        ),
        actor,
    )
    if result.outcome.value != "pass" or result.receipt is None:
        raise GuardRequired(result)
    return result.receipt
