"""风险评估管线。"""
from __future__ import annotations

import asyncio
import contextvars
import queue
import threading
import time
from collections.abc import Mapping

from src.apps.core.guard.config import get_agent_risk_bump_override
from src.apps.core.guard.contracts import (
    ActorKind,
    GuardActor,
    GuardKindSpec,
    Risk,
    RiskFinding,
)
from src.apps.core.guard.registry import GuardRegistry
from src.util.logger import Log

SYNC_ASSESSOR_BUDGET_SECONDS = 0.2
_ASSESSOR_SLOTS = threading.BoundedSemaphore(8)
_ASSESSOR_TIMEOUT = object()


def _invoke_assessor_with_budget(
    assessor,
    kind: GuardKindSpec,
    payload: Mapping[str, object],
    timeout: float,
):
    """在受控 daemon 线程中执行评估器，超时返回哨兵，不阻塞请求线程。"""
    if timeout <= 0 or not _ASSESSOR_SLOTS.acquire(blocking=False):
        return _ASSESSOR_TIMEOUT
    result: queue.Queue[tuple[bool, object]] = queue.Queue(maxsize=1)

    def _run() -> None:
        """在后台线程执行评估器并把结果或异常放入队列。"""
        try:
            result.put((True, assessor(kind, payload)))
        except Exception as exc:  # noqa: BLE001 - 评估器失败只降级
            result.put((False, exc))
        finally:
            _ASSESSOR_SLOTS.release()

    context = contextvars.copy_context()
    threading.Thread(
        target=lambda: context.run(_run),
        name="guard-assessor",
        daemon=True,
    ).start()
    try:
        ok, value = result.get(timeout=timeout)
    except queue.Empty:
        return _ASSESSOR_TIMEOUT
    if not ok:
        raise value
    return value


def assess_risk(
    kind: GuardKindSpec,
    payload: Mapping[str, object],
    actor: GuardActor,
    registry: GuardRegistry,
    declared_risk: Risk | None = None,
) -> tuple[Risk, tuple[RiskFinding, ...]]:
    """执行同步评估器并合并风险。"""
    floor = kind.base_risk
    findings: list[RiskFinding] = []
    deadline = time.monotonic() + SYNC_ASSESSOR_BUDGET_SECONDS
    for spec in registry.assessors_for(kind):
        assessor = spec.assessor
        if not callable(assessor):
            continue
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            Log.warning(f"Guard 评估器总预算耗尽，跳过 {spec.id}")
            continue
        started = time.monotonic()
        try:
            finding = _invoke_assessor_with_budget(
                assessor, kind, payload, remaining,
            )
        except Exception as exc:
            Log.warning(f"Guard 评估器 {spec.id} 执行失败: {exc}")
            continue
        elapsed = time.monotonic() - started
        if finding is _ASSESSOR_TIMEOUT:
            Log.warning(
                f"Guard 评估器 {spec.id} 超过同步预算: {elapsed:.3f}s"
            )
            continue
        if isinstance(finding, RiskFinding):
            findings.append(finding)

    risk = floor
    if declared_risk is not None and declared_risk > risk:
        risk = declared_risk
    for finding in findings:
        if finding.risk > risk:
            risk = finding.risk

    override = get_agent_risk_bump_override()
    bump = kind.agent_risk_bump if override is None else override
    if (
        bump
        and actor.kind in {ActorKind.AGENT, ActorKind.MCP}
        and risk < Risk.CRITICAL
    ):
        risk = Risk(int(risk) + 1)

    return risk, tuple(findings)


def assess_risk_async(
    kind: GuardKindSpec,
    payload: Mapping[str, object],
    actor: GuardActor,
    registry: GuardRegistry,
) -> tuple[Risk, tuple[RiskFinding, ...]]:
    """执行异步评估器（协程），按各自超时预算并发等待。

    同步上下文（HTTP / worker 线程）调用；事件循环内不可用。超时或异常
    的评估器被取消并跳过，不贡献风险。
    """
    specs = registry.async_assessors_for(kind)
    if not specs:
        return Risk.NONE, ()

    async def _run_one(spec) -> RiskFinding | None:
        """执行单个异步评估器：协程则 await，同步值直接返回。"""
        value = spec.assessor(kind, payload)
        if asyncio.iscoroutine(value):
            return await value
        return value

    async def _run_all() -> list[RiskFinding]:
        """并发运行全部评估器，按最大超时等待并取消超时任务。"""
        tasks = {
            asyncio.create_task(_run_one(spec)): spec
            for spec in specs
            if callable(spec.assessor)
        }
        if not tasks:
            return []
        timeout = max(spec.timeout_seconds for spec in specs)
        done, pending = await asyncio.wait(tasks.keys(), timeout=timeout)
        for task in pending:
            task.cancel()
        findings: list[RiskFinding] = []
        for task in done:
            try:
                finding = task.result()
            except Exception as exc:  # noqa: BLE001 - 单个评估器失败不阻断其它
                Log.warning(
                    f"Guard 异步评估器 {tasks[task].id} 执行失败: {exc}"
                )
                continue
            if isinstance(finding, RiskFinding):
                findings.append(finding)
        for task in pending:
            Log.warning(
                f"Guard 异步评估器 {tasks[task].id} 超过预算 "
                f"{max(spec.timeout_seconds for spec in specs):.1f}s"
            )
        return findings

    findings = tuple(asyncio.run(_run_all()))
    risk = Risk.NONE
    for finding in findings:
        if finding.risk > risk:
            risk = finding.risk
    return risk, findings


__all__ = ["assess_risk", "assess_risk_async"]
