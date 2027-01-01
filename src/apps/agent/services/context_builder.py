"""把落库的消息重建为 pydantic_ai 的历史，供后续运行投喂。

为什么必须有这一层：消息表是**面向渲染**的投影（一条助手消息带着整轮的
正文与内联工具调用），而模型要的是**面向协议**的消息序列（每次工具调用
都是独立的 `ToolCallPart` + `ToolReturnPart` 配对）。两者形状不同，直接
把正文拼进 prompt 会让模型看不到工具调用发生过，也就无法在后续轮次里
引用工具结果。

重建规则（一一对应落库结构）：
- `role=user` → `ModelRequest([UserPromptPart])`
- 历史摘要作为助手交接记录，其余系统消息使用 `SystemPromptPart`。
- `role=assistant` 无工具调用 → `ModelResponse([TextPart])`
- `role=assistant` 有工具调用 → `ModelResponse([TextPart?, ToolCallPart...])`
  后接 `ModelRequest([ToolReturnPart...])`：工具结果在协议上属于**请求**
  侧（它是"给模型的输入"），这一点与落库结构不同，必须在这里补齐。

压缩边界由 `compaction.messages_after_boundary` 过滤：`seq ≤ boundary`
的原文不投喂，摘要消息始终投喂。
"""
from __future__ import annotations

from src.apps.agent import prompt_templates as templates
from src.apps.agent.services.tool_feedback import feedback_message, model_feedback

import json
from dataclasses import dataclass

from src.apps.agent.services.compaction import (
    SUMMARY_MARKER,
    messages_after_boundary,
)
from src.apps.agent.models import Role
from src.util.logger import Log

#: 单条消息投喂时的最大字符数。超长内容（通常是工具输出）截断后带标记，
#: 让模型知道"这里被截过"，而不是以为原文就这么短。
MAX_PART_CHARS = 60_000

#: 截断提示；模型看到它才知道该内容不完整。
TRUNCATION_NOTICE = "\n\n" + templates.TEXT["truncation"]


def form_user_content(content:str,values:object)->str:
    """保留表单的结构化原值供模型读取，不进入消息展示正文。"""
    if not isinstance(values,dict) or not values:
        return content
    return _clip(content+"\n\n["+templates.TEXT["form_values"]+"]\n"+json.dumps(values,ensure_ascii=False,sort_keys=True))


@dataclass(frozen=True)
class ContextWindow:
    """一次运行实际投喂的历史窗口。

    Attributes:
        messages: pydantic_ai 的历史消息序列。
        source_count: 参与重建的落库消息数（压缩过滤后）。
        summarized_count: 被压缩边界排除的原文条数，用于可观测与提示词说明。
    """

    messages: tuple[object, ...]
    source_count: int
    summarized_count: int


def _clip(text: str) -> str:
    """超长文本截断并标记。

    Args:
        text: 原始文本。

    Returns:
        str：截断后的文本；未超限时原样返回。
    """
    value = str(text or "")
    if len(value) <= MAX_PART_CHARS:
        return value
    return value[:MAX_PART_CHARS] + TRUNCATION_NOTICE


def _parse_args(raw: object) -> dict[str, object]:
    """把内联结构里的参数还原成 dict。

    Args:
        raw: `args` 字段；可能是 dict 或 JSON 字符串。

    Returns:
        dict[str, object]：参数；无法解析时返回空字典（工具调用本身仍会重建，只是没有参数）。
    """
    if isinstance(raw, dict):
        return dict(raw)
    if isinstance(raw, str) and raw.strip():
        try:
            parsed = json.loads(raw)
        except (TypeError, ValueError):
            return {}
        return dict(parsed) if isinstance(parsed, dict) else {}
    return {}


def build_message_history(
    messages: list,
    *,
    session_metadata: dict | None = None,
    pending_results: dict[str, object] | None = None,
) -> ContextWindow:
    """把落库消息重建为 pydantic_ai 的历史序列。

    Args:
        messages: 会话消息（正序，来自 `repo.list_messages`）。
        session_metadata: 会话元数据；用于读取压缩边界。None 表示不压缩。
        pending_results: 待闭合工具调用的结果表（`call_id → 结果载荷`），供审批续跑使用。
            挂起轮的 assistant 消息里有一个**没有返回值**的工具调用（它被
            审批挡住了）；续跑时把决策结果作为该调用的合成返回注入，否则
            pydantic_ai 会拒绝整段历史（unprocessed tool calls，实测 400）。

    Returns:
        ContextWindow：投喂窗口；没有任何可投喂内容时 `messages` 为空元组。

    Notes:
        重建失败的**单条**消息会被跳过并记警告，而不是让整轮运行失败：
        历史里一条结构异常的消息不该阻断用户继续对话。
    """
    from pydantic_ai.messages import (
        ModelRequest,
        ModelResponse,
        SystemPromptPart,
        TextPart,
        ToolCallPart,
        ToolReturnPart,
        UserPromptPart,
    )

    kept = messages_after_boundary(messages, dict(session_metadata or {}))
    kept = sorted(kept, key=lambda item: not (item.metadata or {}).get(SUMMARY_MARKER))
    summarized = len(messages) - len(kept)
    built: list[object] = []
    for record in kept:
        try:
            # 直接属性访问而不是 `getattr`：入参就是 `AgentMessage` 实例
            # （`repo.list_messages` 的返回值），字段是模型上声明好的。
            # 项目规范禁止用反射读写项目 dataclass / 模型字段——那种写法
            # 会让字段改名时静默退化成空值，而不是报错。
            role = str(record.role or "")
            content = _clip(str(record.content_redacted or ""))
            metadata = dict(record.metadata or {})
            if role == Role.USER:
                content = form_user_content(content,metadata.get("ui_response_values"))
                built.append(ModelRequest(parts=[UserPromptPart(content=content)]))
                continue
            if role == Role.SYSTEM:
                if metadata.get(SUMMARY_MARKER):
                    handoff = templates.HANDOFF.format(summary=content)
                    built.append(ModelResponse(parts=[TextPart(content=handoff)]))
                else:
                    built.append(ModelRequest(parts=[SystemPromptPart(content=content)]))
                continue
            if role != Role.ASSISTANT:
                continue

            parts: list[object] = []
            if content:
                parts.append(TextPart(content=content))
            returns: list[object] = []
            raw_calls = record.tool_calls
            if isinstance(raw_calls, list):
                for entry in raw_calls:
                    if not isinstance(entry, dict):
                        continue
                    call_id = str(entry.get("tool_call_id") or entry.get("call_id") or "")
                    tool_name = str(entry.get("tool_name") or entry.get("name") or "tool")
                    if not call_id:
                        # 没有调用标识就无法与结果配对，投喂它会得到一个
                        # 孤儿 tool-call（上游会直接报 400）。
                        Log.warning(
                            f"[Agent] 历史里的工具调用缺少 call_id，跳过 tool={tool_name}",
                        )
                        continue
                    parts.append(ToolCallPart(
                        tool_name=tool_name,
                        args=_parse_args(entry.get("args")),
                        tool_call_id=call_id,
                    ))
                    # 结果侧：优先级为 显式结果 > 续跑注入 > 无返回（跳过）。
                    # 无返回的调用若不闭合，整段历史会被 pydantic_ai 拒绝
                    # （unprocessed tool calls）——续跑场景由 pending_results
                    # 提供决策结果，普通历史则跳过（不该伪造"已返回空值"）。
                    result = entry.get("result")
                    error = str(entry.get("error") or "")
                    status = str(entry.get("status") or "")
                    injected = False
                    if result is None and not error and call_id in (pending_results or {}):
                        injected_payload = (pending_results or {})[call_id]
                        result = (
                            injected_payload
                            if isinstance(injected_payload, dict)
                            else {"value": injected_payload}
                        )
                        injected = True
                    if result is None and not error:
                        continue
                    payload = (
                        json.dumps(result, ensure_ascii=False, default=str)
                        if result is not None else error
                    )
                    if injected:
                        # 注入的结果语义：含 error 即失败（拒绝/执行失败），
                        # 否则成功。
                        outcome_value = "failed" if isinstance(result, dict) and result.get("error") else "success"
                    else:
                        outcome_value = "success" if status in ("completed", "success") else "failed"
                    if outcome_value == "failed":
                        feedback = model_feedback(
                            tool_name, result if isinstance(result, dict) else {}, error=error,
                            status=(str(result.get("outcome") or "failed") if injected else status or "failed"),
                            call_id=call_id,
                            risk=str(entry.get("risk_level") or ""), source=str(entry.get("source_plugin_id") or ""),
                        )
                        payload = feedback_message(feedback)
                    returns.append(ToolReturnPart(
                        tool_name=tool_name,
                        content=_clip(payload),
                        tool_call_id=call_id,
                        outcome=outcome_value,
                    ))
            if parts:
                built.append(ModelResponse(parts=parts))
            if returns:
                built.append(ModelRequest(parts=returns))
        except Exception as error:  # noqa: BLE001 — 单条历史异常不应中断运行
            Log.warning(f"[Agent] 历史消息重建失败（已跳过）: {error}")
    return ContextWindow(
        messages=tuple(built),
        source_count=len(kept),
        summarized_count=max(0, summarized),
    )


__all__ = [
    "MAX_PART_CHARS",
    "TRUNCATION_NOTICE",
    "ContextWindow",
    "build_message_history",
]
