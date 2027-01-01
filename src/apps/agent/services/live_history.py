from __future__ import annotations

import json
from dataclasses import dataclass, replace

from channels.db import database_sync_to_async
from django.db import transaction
from pydantic_ai import RunContext
from pydantic_ai.messages import ModelRequest, ModelResponse, TextPart, ToolReturnPart, UserPromptPart

from src.apps.agent import prompt_templates as templates
from src.apps.agent.models import AgentRun, RunStatus
from src.apps.agent.security.sanitizer import sanitize_payload, sanitize_text
from src.apps.agent.services.compaction import generate_summary
from src.apps.agent.services.usage import usage_context


@dataclass(frozen=True)
class ToolEvidence:
    role: str
    content_redacted: str
    tool_calls: list[dict]


@database_sync_to_async
def _checkpoint(profile, summary, last_call):
    with transaction.atomic():
        run = AgentRun.objects.select_for_update().filter(
            pk=profile.run_id, session_id=profile.session_id, session__user_id=profile.user_id,
            status=RunStatus.RUNNING,
        ).first()
        if run:
            run.metadata = {**run.metadata, "tool_handoff": {"summary": summary, "through": last_call}}
            run.save(update_fields=["metadata", "updated_at"])


async def fold_tool_history(ctx: RunContext, messages: list):
    profile = ctx.deps
    window = profile.context_window
    if not messages or not isinstance(messages[-1], ModelRequest):
        return messages
    if not any(isinstance(part, ToolReturnPart) for part in messages[-1].parts):
        return messages
    latest = list(messages[-1].parts)
    pending = {(part.tool_name, part.tool_call_id): index for index, part in enumerate(latest)
               if isinstance(part, ToolReturnPart)}
    changed = False
    for entry in reversed(profile.tool_call_log):
        if not pending:
            break
        index = pending.pop((entry["tool_name"], entry["tool_call_id"]), None)
        if index is not None and entry["status"] in ("failed", "denied", "timeout", "cancelled"):
            latest[index] = replace(latest[index], outcome="failed")
            changed = True
    if changed:
        messages = [*messages[:-1], replace(messages[-1], parts=latest)]
    if not window:
        return messages
    used = 0
    measured = 0
    candidates = []
    for index, message in enumerate(messages):
        if isinstance(message, ModelResponse):
            if message.usage.input_tokens:
                measured = message.usage.input_tokens + message.usage.output_tokens
        for position, part in enumerate(message.parts):
            if isinstance(part, ToolReturnPart):
                size = len(json.dumps(part.content, ensure_ascii=False, default=str).encode()) // 2
                used += size
                if index == len(messages) - 1:
                    measured += size
                    if part.outcome == "failed" and size < window // 2:
                        continue
                if size > 64 and not (isinstance(part.content, str) and part.content.startswith(
                    templates.TEXT["folded_tool"].split("{call_id}")[0]
                )):
                    candidates.append((index, position, part, size))
            elif isinstance(part, (TextPart, UserPromptPart)) and isinstance(part.content, str):
                used += len(part.content.encode()) // 2
    if not candidates or max(used, measured) < window * 0.8:
        return messages

    selected = []
    remaining = max(used, measured)
    for index, position, part, size in candidates:
        selected.append((index, position, part))
        remaining -= size
        if remaining <= window // 2:
            break
    evidence = [ToolEvidence("tool", "", [{
        "name": part.tool_name, "call_id": part.tool_call_id, "result": sanitize_payload(part.content),
    }]) for _, _, part in selected]
    with usage_context(user_id=profile.user_id, session_id=profile.session_id,
                       run_id=profile.run_id, purpose="compact"):
        summary = sanitize_text(await generate_summary(ctx.model, evidence, "", window_tokens=window))
    last = selected[-1][2].tool_call_id
    if profile.run_id:
        await _checkpoint(profile, summary, last)
    output = list(messages)
    for index, position, part in selected:
        parts = list(output[index].parts)
        content = (templates.HANDOFF.format(summary=summary) if part is selected[-1][2]
                   else templates.TEXT["folded_tool"].format(call_id=last))
        parts[position] = replace(part, content=content)
        output[index] = replace(output[index], parts=parts)
    return output
