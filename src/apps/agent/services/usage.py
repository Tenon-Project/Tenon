"""用量记账：把横切层的请求记录落成 `AgentActivity`。

为什么要落到数据库而不是只打日志：计费口径必须覆盖子代理、压缩摘要、
行内补全、终端审计这些「不产生会话消息」的调用。从消息表推导会漏掉它们。

为什么用 contextvar 传上下文：`apps/core/llm/governance.py` 的计量发生在
模型层，它只知道 provider / model / purpose，不知道「哪个用户、哪个会话」。
用 contextvar 让调用方在发起请求前设置本次运行的归属，模型层无需感知
业务表的形状，也不用把用户对象一路透传进 pydantic_ai。
"""
from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Iterator

from src.util.logger import Log


@dataclass(frozen=True)
class UsageContext:
    """一次 LLM 请求的归属上下文。

    Attributes
    ----------
    user_id:
        最终用户主键；系统路径（定时摘要）可为 None。
    session_id:
        会话主键。
    run_id:
        运行主键。
    client_ip:
        来源 IP。
    purpose:
        用途覆盖。默认 None 表示让模型层的 `purpose` 生效（chat /
        editor_assist 等由网关决定）；压缩摘要这类"同一会话内但用途
        不同"的调用在这里显式指定。
    """

    user_id: int | None = None
    session_id: int | None = None
    run_id: int | None = None
    client_ip: str = ""
    purpose: str | None = None


_usage_context: ContextVar[UsageContext | None] = ContextVar(
    "agent_usage_context", default=None,
)


def current_usage_context() -> UsageContext | None:
    """读取当前请求的归属上下文。

    Returns
    -------
    UsageContext | None
        未设置时返回 None。
    """
    return _usage_context.get()


@contextmanager
def usage_context(
    *,
    user_id: int | None = None,
    session_id: int | None = None,
    run_id: int | None = None,
    client_ip: str = "",
    purpose: str | None = None,
) -> Iterator[UsageContext]:
    """在作用域内设置用量归属。

    Parameters
    ----------
    user_id / session_id / run_id:
        归属标识。
    client_ip:
        来源 IP。
    purpose:
        用途覆盖；None 表示沿用模型层上报的用途。

    Yields
    ------
    UsageContext
        已设置的上下文。
    """
    token = _usage_context.set(UsageContext(
        user_id=user_id,
        session_id=session_id,
        run_id=run_id,
        client_ip=str(client_ip or ""),
        purpose=str(purpose) if purpose else None,
    ))
    try:
        yield _usage_context.get()  # type: ignore[misc]
    finally:
        _usage_context.reset(token)


def record_usage(record=None, **kwargs) -> None:
    """把一次请求的用量写入数据库。

    这是 `apps.core.llm.governance` 的计量回调实际调用的入口。两种调用
    形态都支持：
    - 出口契约：`sink(UsageRecord)`（位置参数，模型层这样调）
    - 直接调用：`record_usage(provider_key=..., model_name=..., ...)`

    设计上刻意**不让失败向上传播**：用量记账失败不应让已经成功的 LLM 请求
    变成错误，用户看到的是模型回答，不是记账异常。

    Parameters
    ----------
    record:
        `governance.UsageRecord` 快照；走出口链路时由模型层传入。
    **kwargs:
        直接调用时的关键字参数：provider_key / model_name / purpose /
        input_tokens / output_tokens / streamed / latency_ms / status /
        error_class。
    """
    values = dict(kwargs)
    if record is not None:
        # 出口契约：把快照展开成同一组字段名。
        values = {
            "provider_key": record.provider_key,
            "model_name": record.model_name,
            "purpose": record.purpose,
            "input_tokens": record.input_tokens,
            "output_tokens": record.output_tokens,
            "cached_tokens": record.cached_tokens,
            "reasoning_tokens": record.reasoning_tokens,
            "streamed": record.streamed,
            "latency_ms": record.latency_ms,
            # 正文快照必须显式透传：漏了它，审计只会留下一条空占位，
            # 正文管道就在这一步断掉（此前正是如此）。
            "request_body": record.request_body,
            "response_body": record.response_body,
            **values,
        }

    context = _usage_context.get()
    from src.apps.core.llm.governance import UsageRecord
    from datetime import datetime

    finished_at=record.finished_at if isinstance(record,UsageRecord) else values.get("request_finished_at")
    started_at=record.started_at if isinstance(record,UsageRecord) else values.get("request_started_at")
    try:
        from src.apps.agent import repositories as repo
        from src.apps.agent.models import ActivityStatus

        activity = repo.create_activity(
            request_finished_at=finished_at if isinstance(finished_at,datetime) else None,
            request_started_at=started_at if isinstance(started_at,datetime) else None,
            user_id=context.user_id if context else None,
            session_id=context.session_id if context else None,
            run_id=context.run_id if context else None,
            purpose=str(
                (context.purpose if context and context.purpose else None)
                or values.get("purpose") or "chat"
            ),
            provider_key=str(values.get("provider_key") or ""),
            model_name=str(values.get("model_name") or ""),
            input_tokens=int(values.get("input_tokens") or 0),
            output_tokens=int(values.get("output_tokens") or 0),
            # 缓存命中的 token 单价约为正常的 1/10，漏记会让成本统计偏高、
            # 也让前缀缓存优化的实际收益不可观测。
            cached_tokens=int(values.get("cached_tokens") or 0),
            reasoning_tokens=int(values.get("reasoning_tokens") or 0),
            duration_ms=int(values.get("latency_ms") or 0),
            streamed=bool(values.get("streamed")),
            status=str(values.get("status") or ActivityStatus.SUCCESS),
            error_class=str(values.get("error_class") or ""),
            client_ip=str(context.client_ip if context else ""),
        )
        if activity.user_id is not None and activity.session_id is not None:
            from src.apps.agent.tools.goal_store import record_session_usage

            try:
                record_session_usage(activity.user_id,activity.session_id,occurred_at=activity.request_started_at or activity.request_finished_at or activity.created_at)
            except Exception as error:
                Log.warning(f"[Agent] 目标用量更新失败 activity={activity.pk}: {error}")
        _attach_audit(activity, context, values)
    except Exception as error:  # noqa: BLE001 - 记账失败不能污染请求结果
        Log.warning(
            f"[Agent] 用量记账失败 provider={values.get('provider_key')}: {error}"
        )


def _attach_audit(activity, context: UsageContext | None, values: dict) -> None:
    """为活动行补写审计记录，并回填请求/响应正文。

    正文由计量出口携带（`governance` 的包装器在请求发出前 / 响应到达后
    捕获），这里负责落块：脱敏 → 内容寻址（zstd + sha256）→ S3存储，
    重复历史命中同一块，因此长会话的存储量不随轮次线性涨。

    两侧分工的由来：本函数原来只建一条 `complete=False` 的空记录，注释
    写着"调用方拿到后回填块"——但没有任何调用方回填过，于是每次请求都
    白写一行空审计、正文管道整体断链。现在回填就在这里闭环。

    Parameters
    ----------
    activity:
        刚创建的活动行。
    context:
        请求归属上下文。
    values:
        本次计量的字段集合（含 `request_body` / `response_body`）。
    """
    from src.apps.agent.repositories import audits as audit_repo
    from src.apps.agent.services import audit as audit_service

    request_body = values.get("request_body")
    response_body = values.get("response_body")
    request_id = f"activity:{activity.pk}"
    if request_body is None and response_body is None:
        # 没有正文可落（例如中转路径不带正文快照）：保留占位行，
        # 这样"发生过这次请求"这一事实仍在审计里。
        audit_repo.create_audit_record(
            activity=activity,
            session_id=activity.session_id,
            request_id=request_id,
            complete=False,
        )
        return
    # 落块会做压缩、哈希与对象存储上传——全是重 IO，且这里可能已经在
    # 线程池里（`record_usage` 的调用方决定），因此只在**同步**上下文
    # 直接执行；异步上下文下的调用方（网关的计算出口）不直接调本函数。
    audit_service.record_request(
        activity=activity,
        request_body=request_body,
        response_body=response_body,
        session_id=activity.session_id,
        request_id=request_id,
    )


def apply_governance_hook() -> None:
    """把用量记账挂到 `apps.core.llm.governance` 的计量出口。

    只挂一次（幂等）。这样模型层的计量不依赖 Agent 业务模块是否存在：
    网关可以独立用于行内补全、终端审计等场景，只有 Agent 在场时才落库。
    """
    from src.apps.core.llm import governance

    governance.set_usage_sink(record_usage)
    Log.info("[Agent] 用量记账已接入 LLM 计量出口")


__all__ = [
    "UsageContext",
    "apply_governance_hook",
    "current_usage_context",
    "record_usage",
    "usage_context",
]
