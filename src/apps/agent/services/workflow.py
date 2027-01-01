"""当前会话工作流的授权读取。"""
from __future__ import annotations

from src.apps.agent import prompt_templates as templates
from src.apps.agent.services.tool_feedback import feedback_message, model_feedback
from src.apps.agent import repositories as repo
from src.apps.agent.models import AgentBackgroundTask, AgentMessage, AgentRun, AgentSession, RunStatus, SessionState
from src.apps.agent.security.sanitizer import sanitize_text
from src.apps.agent.services.subagent_runner import list_subagents
from django.db import transaction
from hashlib import sha256
from src.apps.agent.services.context_usage import latest_context
from src.apps.agent.services.planning import plan_payload, get_workflow_session
from src.apps.agent.tools import goal_store
from src.apps.user_manager.models import User


def read_workflow(user: User, session_id: int) -> dict[str, object]:
    """汇总本会话已有计划、目标、后台任务和上下文。"""
    session=get_workflow_session(user,session_id)
    goals=goal_store.list_goals(user,session_id=int(session.pk),limit=30)
    tasks=AgentBackgroundTask.objects.filter(session=session).order_by("-id")[:30]
    last_run = session.runs.order_by("-pk").first()
    interrupted = last_run and last_run.status == RunStatus.FAILED and last_run.metadata.get("interrupted")
    return {
        "interrupted_run_id": str(last_run.pk) if interrupted else None,
        "session_id":str(session.pk),
        "plan":plan_payload(session),
        "goals":[goal_store.view_of(item).as_payload() for item in goals],
        "tasks":[{"task_id":str(item.pk),"status":item.status,"command":item.command,"output_cursor":item.output_cursor} for item in tasks],
        "subagents": list_subagents(session.pk, user_id=user.pk),
        "context":latest_context(user.pk,str(session.pk)),
    }


def cancel_delegation(user_id, session_id, *, run_id=None):
    from asgiref.sync import async_to_sync
    from src.apps.agent.contracts import EventType
    from src.apps.agent.services.chat import _broadcast_session_event

    with transaction.atomic():
        session = AgentSession.objects.select_for_update().filter(
            pk=session_id, user_id=user_id, state=SessionState.OPEN,
        ).first()
        if session is None:
            return None
        active = session.runs.select_for_update().filter(
            status__in=(RunStatus.QUEUED, RunStatus.RUNNING), metadata__mcp_key_id__isnull=False,
        )
        if run_id is not None:
            active = active.filter(pk=run_id)
        run = active.order_by("-pk").first()
        if run is None or not repo.cancel_run(run.pk, reason="用户中止"):
            return None
        item = repo.append_message(
            session.pk, role="assistant", content="", run_id=run.pk,
            metadata={"run_status": "cancelled"}, idempotency_key=f"run-cancelled:{run.pk}",
        )
        payload = {"run_id": str(run.pk), "seq": item.seq}
        transaction.on_commit(lambda: async_to_sync(_broadcast_session_event)(
            str(session.pk), EventType.RUN_CANCELLED, payload,
        ))
        return payload


def steer(user: User, session_id: int, *, run_id: int | None = None, subagent_id: int | None = None, content: str, request_id: str) -> dict[str, object]:
    from src.apps.agent.services.planning import require_agent_user

    require_agent_user(user)
    if subagent_id is not None:
        from src.apps.agent.services.subagent_runner import steer_child

        return steer_child(subagent_id, user.pk, session_id, content=content, request_id=request_id)
    key = "steer:" + sha256(f"{user.pk}:{session_id}:{request_id}".encode()).hexdigest()
    text = sanitize_text(content.strip())
    if not text or not request_id.strip():
        raise ValueError("指令和请求编号不能为空")
    with transaction.atomic():
        session = AgentSession.objects.select_for_update().filter(
            pk=session_id, user=user, state=SessionState.OPEN,
        ).first()
        if session is None:
            raise repo.NotFound("会话不存在")
        run = AgentRun.objects.select_for_update().filter(pk=run_id, session=session).first()
        if run is None:
            raise repo.NotFound("任务不存在")
        item = AgentMessage.objects.filter(session=session, idempotency_key=key).first()
        if item is not None:
            if item.run_id != run.pk or item.content_redacted != text:
                raise repo.VersionConflict("请求编号已用于另一条指令")
        else:
            if run.status != RunStatus.RUNNING or not run.user_message:
                raise repo.VersionConflict("任务已结束或当前无法调整")
            item = repo.append_message(
                session.pk, role="user", content=text, run_id=run.pk,
                idempotency_key=key, metadata={"steering": True},
            )
        return {"message_id": str(item.pk), "seq": item.seq, "run_id": str(run.pk),
                "content": item.content_redacted, "created_at": item.created_at.isoformat()}


def pending_instructions(run_id: int, after: int):
    return AgentMessage.objects.filter(
        run_id=run_id, role="user", metadata__steering=True, seq__gt=after,
    ).order_by("seq")


def finish_or_continue(session_id, run_id, after, *, text, tool_calls, metadata, token_usage, on_completed=None):
    with transaction.atomic():
        session = AgentSession.objects.select_for_update().get(pk=session_id)
        run = AgentRun.objects.select_for_update().get(pk=run_id, session=session)
        if run.status != RunStatus.RUNNING:
            return None, []
        instructions = list(pending_instructions(run_id, after).values_list("seq", "content_redacted"))
        if instructions:
            return None, instructions
        item = repo.append_message(
            session_id, role="assistant", content=text, run_id=run_id,
            tool_calls=tool_calls or None, metadata=metadata, idempotency_key=f"run-complete:{run_id}",
        )
        repo.complete_run(run_id, token_usage=token_usage)
        if on_completed is not None:
            on_completed(run)
        return item, []


def prepare_turn(user: User, session_id: int, content: str, *, resume_id: int | None = None):
    import json

    from src.apps.agent.services.planning import require_agent_user
    from src.apps.agent.security.sanitizer import sanitize_payload

    require_agent_user(user)
    with transaction.atomic():
        session = AgentSession.objects.select_for_update().filter(
            pk=session_id, user=user, state=SessionState.OPEN,
        ).first()
        if session is None:
            raise repo.NotFound("会话不存在")
        if session.runs.filter(status__in=[RunStatus.QUEUED, RunStatus.RUNNING]).exists():
            raise repo.VersionConflict("当前会话已有任务正在运行")
        if resume_id is None:
            run = repo.create_run(session.pk, user_message=content)
            message = repo.append_message(session.pk, role="user", content=content, run_id=run.pk)
            return run.pk, content, message.seq
        previous = session.runs.select_for_update().order_by("-pk").first()
        if (previous is None or previous.pk != resume_id or previous.status != RunStatus.FAILED
                or not previous.metadata.get("interrupted")):
            raise repo.VersionConflict("该任务不可恢复或已恢复")
        first_id = previous.metadata.get("original_run_id", previous.pk)
        from src.apps.agent.models import AgentToolCall

        calls = AgentToolCall.objects.filter(
            run__session=session, run_id__gte=first_id, user=user,
        ).order_by("-pk").values("tool_name", "call_id", "status", "args_redacted", "result_redacted",
                                  "error_message", "source_plugin_id", "risk_level")
        evidence = []
        for call in calls[:51]:
            raw = call.pop("result_redacted")
            error = call.pop("error_message")
            if call["status"] in ("failed", "timeout", "denied", "cancelled"):
                feedback = model_feedback(call["tool_name"], raw or {}, status=call["status"], error=error,
                                     call_id=call["call_id"], source=call["source_plugin_id"], risk=call["risk_level"])
                result = feedback_message(feedback)
            else:
                result = json.dumps(sanitize_payload(raw), ensure_ascii=False)
            args = sanitize_payload(call.pop("args_redacted"))
            refs = {key: value for key, value in args.items()
                    if key in {"path", "target", "node_uuid", "idempotency_key"} or key.endswith("_id")}
            evidence.append({**call, "references": refs, "result": result[:1500], "truncated": len(result) > 1500})
        prompt = templates.RECOVERY.format(evidence=json.dumps({
            "plan": plan_payload(session), "tool_handoff": previous.metadata.get("tool_handoff"),
            "calls": evidence[:50][::-1], "truncated": len(evidence) > 50,
        }, ensure_ascii=False))
        run = repo.create_run(session.pk, user_message=previous.user_message, idempotency_key=f"resume:{previous.pk}")
        run.metadata = {"resumed_from": previous.pk, "original_run_id": first_id}
        run.save(update_fields=["metadata"])
        seq = AgentMessage.objects.filter(session=session).order_by("-seq").values_list("seq", flat=True).first()
        return run.pk, prompt, seq or 0
