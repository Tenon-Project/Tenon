"""上下文压缩：把长对话折成摘要后继续工作。

为什么必须有：Agent 的多轮对话里，早期消息（尤其是工具输出）占据大量
上下文，但多数在后续轮次不再被引用。不压缩的后果是两头受损——成本随
轮次线性涨（虽然有前缀缓存缓解），且最终撞上上下文窗口上限。

压缩语义（与 pi 的 compaction、ZCode 的 context management 同构）：
- 保留边界之前的消息被折叠成**一条摘要消息**；
- 原始消息仍在库里（审计与回放不受影响），只是**后续 run 不再投喂**；
- 摘要之后的消息原样保留——最近的上下文最相关，绝不能摘要掉。

**摘要必须由模型生成**而不是规则截断：规则截断（"保留最近 N 条"）会把
因果链拦腰斩断——用户第 2 轮说的约束，到第 20 轮仍然是有效约束。模型
摘要把约束、决定、未完成项显式写下来，这些正是压缩后必须存活的。

`boundary_seq` 语义：压缩把 seq ≤ boundary 的消息折叠。写入会话元数据，
后续 `_stream_run` 构建上下文时跳过它们。重复压缩是幂等的（新的
boundary 只会更靠后）。
"""
from __future__ import annotations

from src.apps.agent import prompt_templates as templates

import json
from dataclasses import dataclass

from src.apps.agent import repositories as repo
from src.apps.agent.models import SessionState
from src.util.logger import Log


#: 压缩后最少保留的近期消息数。摘要之后的内容再少也要留：
#: 全部摘要掉会让模型失去"现在在说什么"的锚点。
MIN_RECENT_MESSAGES = 6

#: 触发压缩建议的最小消息数。低于它压缩没有收益（摘要本身也占 token）。
MIN_MESSAGES_FOR_COMPACTION = 12

#: 单次压缩的最小折叠批量。没有它，反复调用会每次折叠 1 条、生成一层
#: 新摘要——「摘要链」一层层套娃直到语义失真。少于该批量时跳过，
#: 等攒够再一次折完。
MIN_FOLD_BATCH = 4

#: 摘要消息的角色标记。
SUMMARY_ROLE = "system"

#: 摘要消息的 metadata 标记，用于识别"这是一条摘要"。
SUMMARY_MARKER = "compaction_summary"


@dataclass(frozen=True)
class CompactionResult:
    """一次压缩的结果。

    Attributes:
        boundary_seq: 折叠边界（seq ≤ boundary 的消息不再投喂）。
        summarized_count: 被折叠的消息数。
        summary: 生成的摘要文本。
    """

    boundary_seq: int
    summarized_count: int
    summary: str


def _records(messages):
    from src.apps.agent.security.sanitizer import sanitize_payload

    for message in messages:
        entry = {"role": message.role, "content": message.content_redacted or ""}
        if message.tool_calls:
            from src.apps.agent.services.tool_feedback import feedback_message, model_feedback

            evidence = sanitize_payload(message.tool_calls)
            for call in evidence if isinstance(evidence, list) else ():
                if not isinstance(call, dict) or call.get("status") not in ("failed", "denied", "cancelled", "timeout"):
                    continue
                result = call.get("result")
                feedback = model_feedback(
                    call.get("tool_name") or call.get("name") or "tool", result if isinstance(result, dict) else {},
                    status=call["status"], error=call.pop("error", ""), source=call.get("source_plugin_id", ""),
                )
                call["result"] = feedback_message(feedback)
            entry["tool_evidence"] = evidence
        yield entry


def _summary_prompt(records, title, previous=""):
    data = {"title": title, "messages": records}
    if previous:
        data["previous_summary"] = previous
    return templates.COMPACTION + "\n" + json.dumps(data, ensure_ascii=False)


def _fragments(record, budget):
    data = json.dumps(record, ensure_ascii=False)
    if len(data.encode()) <= budget:
        yield record
        return
    start = 0
    while start < len(data):
        low, high = start, min(len(data), start + budget)
        while low < high:
            end = (low + high + 1) // 2
            if len(json.dumps(data[start:end], ensure_ascii=False).encode()) <= budget - 128:
                low = end
            else:
                high = end - 1
        if low == start:
            raise ValueError("模型窗口不足以整理会话")
        yield {"role": record["role"], "json_fragment": data[start:low], "offset": start, "more": low < len(data)}
        start = low


async def generate_summary(model, messages: list, session_title: str, *, window_tokens=0) -> str:
    from pydantic_ai import Agent
    from src.apps.agent.llm import DEFAULT_CONTEXT_WINDOW

    agent = Agent(model=model, output_type=str)
    budget = int((window_tokens or DEFAULT_CONTEXT_WINDOW) * 0.7 * 2)
    available = budget - len(_summary_prompt([], session_title).encode())
    if available < 512:
        raise ValueError("模型窗口不足以整理会话")

    async def summarize(batch, previous):
        prompt = _summary_prompt(batch, session_title, previous)
        if len(prompt.encode()) > budget:
            raise ValueError("上一段摘要超过当前模型窗口")
        result = await agent.run(prompt)
        text = str(result.output or "").strip()
        if not text:
            raise ValueError("模型返回了空摘要")
        return text

    batch = []
    previous = ""
    remaining = available
    for record in _records(messages):
        for item in _fragments(record, available // 2):
            size = len(json.dumps(item, ensure_ascii=False).encode()) + 2
            if batch and size > remaining:
                previous = await summarize(batch, previous)
                batch = []
                remaining = budget - len(_summary_prompt([], session_title, previous).encode())
            batch.append(item)
            remaining -= size
    return await summarize(batch, previous)


def _estimated_tokens(message) -> int:
    text = message.content_redacted or ""
    if message.tool_calls:
        text += json.dumps(message.tool_calls, ensure_ascii=False, default=str)
    return 8 + (len(text.encode("utf-8")) + 2) // 3


async def compact(
    user,
    consumer,
    *,
    session_id: int,
    model,
    window_tokens: int = 0,
    automatic: bool = False,
) -> CompactionResult | None:
    """执行压缩：折叠旧消息、写摘要消息、更新会话边界。

    全部 ORM 操作经 `sync_to_async` 进入线程池：本函数被 consumer 在
    **事件循环线程**里 await，直接调同步 ORM 会抛
    `SynchronousOnlyOperation`——这在生产路径必然发生，不是测试环境特例。

    Args:
        user: 会话所属用户。
        consumer: consumer 实例，用于发事件。
        session_id: 会话主键。
        model: 模型对象。

    Returns:
        CompactionResult | None：压缩结果；消息太少不值得压缩时返回 None（并给客户端发说明）。

    Raises:
        ValueError: 模型摘要失败时抛出（调用方转成 run.failed）。
    """
    from asgiref.sync import sync_to_async

    session = await sync_to_async(repo.get_session, thread_sensitive=False)(user, session_id)
    metadata = dict(session.metadata or {})
    # 与 `messages_after_boundary` 同一口径：非法边界按 0（未压缩）处理，
    # 不能让脏数据把压缩流程整体打断。
    try:
        previous_boundary = int(metadata.get("compaction_boundary_seq") or 0)
    except (TypeError, ValueError):
        Log.warning("[Agent] compaction_boundary_seq 非法，按未压缩处理")
        previous_boundary = 0

    if previous_boundary:
        from src.apps.agent.models import AgentMessage

        if not await AgentMessage.objects.filter(
            pk=metadata.get("compaction_summary_message_id"), session_id=session_id, metadata__compaction_summary=True,
        ).aexists():
            raise ValueError("会话摘要已失效，请检查会话历史")
    recent = await sync_to_async(
        repo.list_messages, thread_sensitive=False,
    )(user, session_id, limit=500)
    original = [item for item in recent if not (item.metadata or {}).get(SUMMARY_MARKER)
                and item.seq > previous_boundary]
    retain = MIN_RECENT_MESSAGES
    if window_tokens:
        sizes = [_estimated_tokens(item) for item in original]
        summary_tokens = sum(_estimated_tokens(item) for item in recent
                             if item.pk == metadata.get("compaction_summary_message_id"))
        if automatic and sum(sizes) + summary_tokens < window_tokens * 0.8 and (len(recent) < 500 or recent[0].seq <= previous_boundary + 1):
            return None
        if sizes:
            retain = 1
            remaining = window_tokens // 2 - sizes[-1]
            for size in reversed(sizes[:-1]):
                if retain >= MIN_RECENT_MESSAGES or size > remaining:
                    break
                remaining -= size
                retain += 1
            if not automatic and retain == len(sizes):
                retain = max(1, len(sizes) // 2)
    if len(original) <= retain or (not window_tokens and len(recent) < MIN_MESSAGES_FOR_COMPACTION):
        if not automatic:
            await consumer.send_envelope("compaction.skipped", {
                "reason": "可整理的历史不足，已保留最近的消息",
                "message_count": len(original),
            })
        return None

    def _foldable() -> list:
        from src.apps.agent.models import AgentMessage
        from django.db.models import Q

        return list(AgentMessage.objects.filter(
            session_id=session_id, seq__gt=previous_boundary, seq__lt=original[-retain].seq,
        ).filter(Q(metadata__compaction_summary__isnull=True) | ~Q(metadata__compaction_summary=True))
            .order_by("seq", "id")[:500])

    to_summarize = await sync_to_async(_foldable, thread_sensitive=False)()
    if not to_summarize or (not window_tokens and len(to_summarize) < MIN_FOLD_BATCH):
        if not automatic:
            await consumer.send_envelope("compaction.skipped", {
                "reason": "可整理的历史不足", "foldable": len(to_summarize),
            })
        return None

    def _previous_summary():
        """取前次摘要，下一份摘要保留已有约束与事实。"""
        from src.apps.agent.models import AgentMessage

        return AgentMessage.objects.filter(pk=metadata.get("compaction_summary_message_id"),session_id=session_id,metadata__compaction_summary=True).first()

    previous=await sync_to_async(_previous_summary,thread_sensitive=False)()
    from src.apps.agent.services.usage import usage_context,current_usage_context

    usage=current_usage_context()
    with usage_context(user_id=int(user.pk),session_id=int(session_id),run_id=usage.run_id if usage and usage.user_id==user.pk and usage.session_id==int(session_id) else None,purpose="compact"):
        summary = await generate_summary(model, ([previous] if previous is not None else []) + to_summarize,
                                         session.title, window_tokens=window_tokens)
    boundary = int(to_summarize[-1].seq or 0)

    # 摘要作为一条 system 消息落库：它进入正常消息流，后续 run 会看到它
    # （在保留窗口之外的部分由 boundary 逻辑跳过原文、但摘要本身始终投喂）。
    def _write_boundary() -> None:
        """在同一事务保存摘要与边界，并保留并发更新的会话属性。"""
        from django.db import transaction

        from src.apps.agent.models import AgentSession,AgentMessage

        with transaction.atomic():
            locked=AgentSession.objects.select_for_update().filter(pk=session_id,user=user,state=SessionState.OPEN).first()
            if locked is None:
                raise ValueError("会话不存在，压缩中止")
            if int(locked.metadata.get("compaction_boundary_seq") or 0)!=previous_boundary or AgentMessage.objects.filter(session=locked,pk__in=[item.pk for item in to_summarize]).count()!=len(to_summarize):
                raise ValueError("会话历史已更新，请重新压缩")
            summary_message=repo.append_message(session_id,role=SUMMARY_ROLE,content=summary,metadata={SUMMARY_MARKER:True,"summarized_count":len(to_summarize),"covers_seq":[int(item.seq) for item in to_summarize]})
            locked.metadata={**locked.metadata,"compaction_boundary_seq":boundary,"compaction_summary_message_id":int(summary_message.pk)}
            locked.save(update_fields=["metadata","updated_at"])

    await sync_to_async(_write_boundary,thread_sensitive=False)()

    Log.info(
        f"[Agent] 上下文压缩完成 session={session_id} "
        f"折叠 {len(to_summarize)} 条（至 seq={boundary}），摘要 {len(summary)} 字符"
    )
    return CompactionResult(
        boundary_seq=boundary,
        summarized_count=len(to_summarize),
        summary=summary,
    )


def messages_after_boundary(messages: list, metadata: dict) -> list:
    """按会话元数据里的压缩边界过滤消息。

    在构建模型上下文前调用：`seq ≤ boundary` 的原始消息不再投喂
    （它们的内容已折叠进摘要）。摘要消息本身（带 SUMMARY_MARKER）始终
    投喂——它是接手者唯一的历史。

    边界值非法（脏数据、手工改库）时**当作不压缩**并记警告，而不是抛错：
    抛错会让整轮对话失败（用户看到"发不出消息"却不知道原因），而"多投喂
    一些历史"最多是多花点 token。可观测性由日志保证。

    Args:
        messages: 全部消息（正序）。
        metadata: 会话元数据；无 `compaction_boundary_seq` 时原样返回。

    Returns:
        list：过滤后的消息。
    """
    raw = metadata.get("compaction_boundary_seq")
    try:
        boundary = int(raw or 0)
    except (TypeError, ValueError):
        Log.warning(
            f"[Agent] compaction_boundary_seq 非法（{raw!r}），本轮按未压缩处理",
        )
        return messages
    if boundary <= 0:
        return messages
    summary_id=int(metadata.get("compaction_summary_message_id") or 0)
    return [
        item for item in messages
        if ((item.metadata or {}).get(SUMMARY_MARKER) is not True and int(item.seq or 0)>boundary)
        or ((item.metadata or {}).get(SUMMARY_MARKER) is True and (not summary_id or item.pk==summary_id))
    ]


__all__ = [
    "CompactionResult",
    "MIN_MESSAGES_FOR_COMPACTION",
    "MIN_RECENT_MESSAGES",
    "SUMMARY_MARKER",
    "SUMMARY_ROLE",
    "compact",
    "generate_summary",
    "messages_after_boundary",
]
