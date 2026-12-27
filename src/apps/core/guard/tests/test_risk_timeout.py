"""Guard 同步风险评估预算测试。"""
from __future__ import annotations

import contextvars
import time

from src.apps.core.guard.contracts import (
    ActorKind,
    GuardActor,
    GuardKindSpec,
    Risk,
    RiskAssessorSpec,
)
from src.apps.core.guard.registry import build_registry
from src.apps.core.guard.services.risk import assess_risk


class _Handlers:
    """测试用 Guard 类型处理器。"""

    def summary(self, payload):
        """返回确认摘要文本。"""
        return "demo"

    def execute(self, context):
        """执行确认操作（测试中为空实现）。"""
        return None


def test_slow_assessor_is_cut_off_at_budget() -> None:
    """超过同步预算的评估器不得阻塞请求线程，也不得贡献风险。"""
    marker: contextvars.ContextVar[str] = contextvars.ContextVar("marker")

    def slow_assessor(kind, payload):
        """故意超过 200ms 预算并远长于断言窗口。"""
        assert marker.get() == "request-context"
        time.sleep(1.2)
        return None

    kind = GuardKindSpec(
        id="demo.action",
        owner="guard",
        label_key="guard.kinds.demo",
        payload_schema=None,
        base_risk=Risk.MEDIUM,
        scope_kind="system",
        assessors=("slow",),
        grant_match_fields=(),
        handlers=_Handlers,
    )
    registry = build_registry(
        [kind],
        risk_assessors=(
            RiskAssessorSpec(id="slow", owner="guard", assessor=slow_assessor),
        ),
    )
    marker.set("request-context")
    started = time.monotonic()
    risk, findings = assess_risk(
        kind,
        {"name": "x"},
        GuardActor(kind=ActorKind.USER, user_id=1),
        registry,
    )
    elapsed = time.monotonic() - started

    assert elapsed < 0.9, elapsed
    assert risk == Risk.MEDIUM
    assert findings == ()
