from __future__ import annotations

import asyncio
import hashlib
import json
from dataclasses import replace
from datetime import timedelta
from importlib.resources import files
from types import MappingProxyType

from django.db import transaction
from django.utils import timezone

from src.apps.agent import repositories as repo
from src.apps.agent.contracts import EventType, MAX_CONTENT_LENGTH
from src.apps.agent.llm import resolve_model, split_model_selection
from src.apps.agent.models import AgentMessage, AgentRun, AgentSession, RunStatus, SessionState
from src.apps.agent.security.sanitizer import sanitize_text
from src.apps.agent.services.model_access import ensure_model_allowed
from src.apps.agent.services.planning import require_agent_user
from src.apps.agent.services.run_failure import record_run_failure
from src.apps.agent.services.workflow import cancel_delegation, prepare_turn, steer
from src.apps.agent.tools.base import RiskLevel, ToolSpec
from src.apps.agent.tools.modes import resolve_key_resource_scope
from src.apps.agent.tools.registry import RegisteredTool
from src.apps.core.api_key.models import ApiKey, _RiskMax
from src.apps.user_manager.models import User
from src.apps.mcp.services import triggers
from src.apps.workers.task_queue import TaskQueue, WorkerQueueUnavailable, task_handler

TASK = "mcp.agent.run"


def _credential(user_id, **identity):
    key = ApiKey.objects.select_related("subject_user").filter(
        **identity, subject_user_id=user_id, subject_user__disable=False,
    ).first()
    if (not key or not key.is_usable or _RiskMax.level(key.risk_max) < _RiskMax.level("write")
            or resolve_key_resource_scope(key.scope_restrictions).restricted):
        raise PermissionError("委托凭据无效或资源范围不匹配")
    require_agent_user(key.subject_user)
    return key


def _caller(context):
    if context.audit_extra.get("channel") != "mcp":
        raise PermissionError("缺少 MCP 身份")
    return _credential(context.user_id, client_id=context.audit_extra.get("mcp_client_id"))


def _owned(key, task_id):
    if not str(task_id).isdecimal() or not 0 < int(task_id) < 2**63:
        raise ValueError("无效任务编号")
    run = AgentRun.objects.filter(
        pk=task_id, session__user_id=key.subject_user_id, session__state=SessionState.OPEN,
        metadata__mcp_key_id=str(key.pk), metadata__mcp_key_version=key.version,
    ).first()
    if run is None:
        raise PermissionError("委托任务不存在或无权访问")
    return run


def _snapshot(run):
    data = {"agent_task_id": str(run.pk), "session_id": str(run.session_id), "status": run.status}
    data["queued_messages"] = len(run.metadata.get("pending_messages", []))
    if run.metadata.get("next_run_id"):
        data["next_agent_task_id"] = str(run.metadata["next_run_id"])
    if run.status == RunStatus.COMPLETED:
        data["answer"] = AgentMessage.objects.filter(run=run, role="assistant").order_by("-seq").values_list(
            "content_redacted", flat=True,
        ).first() or ""
    if run.status == RunStatus.FAILED:
        data["interrupted"] = bool(run.metadata.get("interrupted"))
        data["error"] = sanitize_text(run.error_message)
    data["subagents"] = [
        {"subagent_id": str(child.pk), "role": child.role_key, "status": child.status}
        for child in run.subagents.order_by("-pk")[:50]
    ]
    data["operations"] = list(run.tool_calls.order_by("-pk").values("tool_name", "status")[:20])
    return data


def _enqueue_run(run_id):
    key = f"mcp-agent:{run_id}"
    TaskQueue.enqueue(queue="mcp", task_type=TASK, payload={"run_id": run_id},
                      idempotency_key=key, coalesce_key=key)


def recover_pending():
    now = timezone.now()
    pending = AgentRun.objects.filter(
        status=RunStatus.QUEUED, metadata__mcp_key_id__isnull=False,
        updated_at__lt=now - timedelta(minutes=1),
    )
    for run_id in list(pending.order_by("updated_at", "pk").values_list("pk", flat=True)[:100]):
        if pending.filter(pk=run_id).update(updated_at=now):
            _enqueue_run(run_id)


def _dispatch(run):
    try:
        _enqueue_run(run.pk)
    except WorkerQueueUnavailable:
        return _snapshot(run)
    except Exception:
        with transaction.atomic():
            session = AgentSession.objects.select_for_update().get(pk=run.session_id)
            if session.runs.select_for_update().filter(pk=run.pk, status=RunStatus.QUEUED).exists():
                record_run_failure(run.pk, error="委托任务派发失败")
    run.refresh_from_db()
    return _snapshot(run)


def _submit(args, context):
    run, created = _reserve(_caller(context), args)
    return _dispatch(run) if created else _snapshot(run)


def _reserve(key, args, *, origin="mcp-delegate"):
    text = sanitize_text(args["task"].strip())
    if not text or not args["request_id"].strip():
        raise ValueError("任务和请求编号不能为空")
    provider, model = split_model_selection(args.get("model", ""))
    request = hashlib.sha256(f"{key.pk}:{args['request_id']}".encode()).hexdigest()
    digest = hashlib.sha256(json.dumps(dict(args), sort_keys=True, ensure_ascii=False).encode()).hexdigest()
    with transaction.atomic():
        user = User.objects.select_for_update().get(pk=key.subject_user_id, disable=False)
        session, created = AgentSession.objects.get_or_create(
            user=user, idempotency_key=f"{origin}:{request}",
            defaults={"title": text[:80], "mode": args.get("mode", "build"), "provider_key": provider,
                      "model_name": model, "metadata": {"mcp_request_hash": digest}},
        )
        if not created:
            if session.metadata.get("mcp_request_hash") != digest or session.state != SessionState.OPEN:
                raise ValueError("请求编号已使用")
            run = session.runs.filter(idempotency_key="initial").first()
            if run is None:
                raise ValueError("原任务已移除")
            return _owned(key, run.pk), False
        run = AgentRun.objects.create(
            session=session, status=RunStatus.QUEUED, user_message=text, idempotency_key="initial",
            metadata={"mcp_key_id": str(key.pk), "mcp_key_version": key.version},
        )
        repo.append_message(session.pk, role="user", content=text, run_id=run.pk)
    return run, True


def _status(args, context):
    return _snapshot(_owned(_caller(context), args["agent_task_id"]))


def _steer(args, context):
    key = _caller(context)
    run = _owned(key, args["agent_task_id"])
    if "subagent_id" in args:
        child_id = int(args["subagent_id"])
        if not 0 < child_id < 2**63 or not run.subagents.filter(pk=child_id).exists():
            raise PermissionError("子代理不属于该委托任务")
        return steer(key.subject_user, run.session_id, subagent_id=child_id, content=args["content"],
                     request_id=args["request_id"])
    return steer(key.subject_user, run.session_id, run_id=run.pk, content=args["content"],
                 request_id=args["request_id"])


def _enqueue(args, context):
    key = _caller(context)
    text = sanitize_text(args["content"].strip())
    if not text or not args["request_id"].strip():
        raise ValueError("消息和请求编号不能为空")
    run = _owned(key, args["agent_task_id"])
    with transaction.atomic():
        session = AgentSession.objects.select_for_update().get(pk=run.session_id, state=SessionState.OPEN)
        run = session.runs.select_for_update().get(pk=run.pk)
        pending = list(run.metadata.get("pending_messages", []))
        seen = dict(run.metadata.get("queue_receipts", {}))
        digest = hashlib.sha256(text.encode()).hexdigest()
        request_id = args["request_id"]
        if request_id in seen:
            if seen[request_id] != digest:
                raise ValueError("请求编号已用于其他消息")
            return _snapshot(run)
        if run.status not in {RunStatus.QUEUED, RunStatus.RUNNING}:
            raise ValueError("该任务已结束")
        pending.append({"content": text, "request_id": request_id})
        seen[request_id] = digest
        run.metadata = {**run.metadata, "pending_messages": pending, "queue_receipts": seen}
        run.save(update_fields=["metadata"])
    return _snapshot(run)


def _reserve_follow_up(current):
    session = current.session
    pending = list(current.metadata.get("pending_messages", []))
    if not pending or current.metadata.get("next_run_id"):
        return
    message = pending.pop(0)
    next_run = AgentRun.objects.create(
        session=session, status=RunStatus.QUEUED, user_message=message["content"],
        idempotency_key=f"followup:{current.pk}",
        metadata={"mcp_key_id": current.metadata["mcp_key_id"], "mcp_key_version": current.metadata["mcp_key_version"],
                  "pending_messages": pending, "queue_receipts": current.metadata.get("queue_receipts", {})},
    )
    repo.append_message(session.pk, role="user", content=message["content"], run_id=next_run.pk)
    current.metadata = {**current.metadata, "pending_messages": [], "next_run_id": next_run.pk}
    current.save(update_fields=["metadata"])


def _resume(args, context):
    key = _caller(context)
    previous = _owned(key, args["agent_task_id"])
    with transaction.atomic():
        session = AgentSession.objects.select_for_update().get(pk=previous.session_id, state=SessionState.OPEN)
        previous.refresh_from_db()
        if previous.metadata.get("next_run_id"):
            return _snapshot(_owned(key, previous.metadata["next_run_id"]))
        run_id, prompt, seq = prepare_turn(key.subject_user, session.pk, "", resume_id=previous.pk)
        run = session.runs.get(pk=run_id)
        run.status = RunStatus.QUEUED
        run.started_at = None
        run.metadata = {
            **run.metadata, "mcp_key_id": str(key.pk), "mcp_key_version": key.version,
            "resume_prompt": prompt, "resume_seq": seq, "pending_messages": previous.metadata.get("pending_messages", []),
            "queue_receipts": previous.metadata.get("queue_receipts", {}),
        }
        run.save(update_fields=["status", "started_at", "metadata"])
        previous.metadata = {**previous.metadata, "pending_messages": [], "next_run_id": run.pk}
        previous.save(update_fields=["metadata"])
    return _dispatch(run)


def _cancel(args, context):
    key = _caller(context)
    run = _owned(key, args["agent_task_id"])
    cancel_delegation(key.subject_user_id, run.session_id, run_id=run.pk)
    run.refresh_from_db()
    return _snapshot(run)


def _validate(run):
    return _credential(run.session.user_id, pk=run.metadata["mcp_key_id"], version=run.metadata["mcp_key_version"])


def _claim(run_id):
    with transaction.atomic():
        run = AgentRun.objects.select_for_update().filter(
            pk=run_id, status=RunStatus.QUEUED, metadata__mcp_key_id__isnull=False,
        ).first()
        if not run:
            return None
        run.status = RunStatus.RUNNING
        run.started_at = timezone.now()
        run.save(update_fields=["status", "started_at", "updated_at"])
    return run


class _Events:
    def __init__(self, session_id):
        self.session_id = str(session_id)

    async def send_envelope(self, event_type, payload):
        from src.apps.agent.services.chat import _broadcast_session_event

        if event_type not in {EventType.RUN_COMPLETED, EventType.RUN_FAILED, EventType.RUN_CANCELLED}:
            await _broadcast_session_event(self.session_id, event_type, payload)


async def _execute(run, session, owner, resolved, seq):
    from src.apps.agent.services import chat
    from src.apps.agent.services.tool_catalog import available_tools

    def authorized(spec):
        if not AgentRun.objects.filter(pk=run.pk, status=RunStatus.RUNNING, session__state=SessionState.OPEN).exists():
            return False
        current = _validate(run).subject_user
        if spec.risk_level not in {RiskLevel.READ, RiskLevel.WRITE} or spec.requires_approval or spec.requires_two_factor:
            return False
        return any(candidate.name == spec.name and replace(candidate, handler=spec.handler) == spec
                   for candidate in available_tools(current, "full_access"))

    def configure(profile):
        allowed = tuple(spec.name for spec in available_tools(_validate(run).subject_user, profile.mode)
                        if spec.risk_level in {RiskLevel.READ, RiskLevel.WRITE}
                        and not spec.requires_approval and not spec.requires_two_factor)
        return replace(profile, tool_catalog=allowed, tool_authorizer=authorized)

    events = _Events(session.pk)
    await events.send_envelope(EventType.RUN_STARTED, {
        "run_id": str(run.pk), "seq": seq, "model": resolved.display_name, "context_window": resolved.context_window,
    })
    task = asyncio.create_task(chat._stream_run(
        events, owner, str(session.pk), run.pk, resolved, run.metadata.get("resume_prompt", run.user_message),
        session.title, configure_profile=configure, on_completed=_reserve_follow_up,
    ))
    try:
        while not task.done():
            done, _ = await asyncio.wait({task}, timeout=3)
            if not done and not await AgentRun.objects.filter(pk=run.pk, status=RunStatus.RUNNING).aexists():
                task.cancel()
        await asyncio.gather(task, return_exceptions=False)
    except asyncio.CancelledError:
        if not task.cancelled():
            raise
    finally:
        if not task.done():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)


@task_handler(TASK)
def handle_delegation(payload):
    if not isinstance(payload, dict) or set(payload) != {"run_id"} or type(payload["run_id"]) is not int:
        raise ValueError("委托任务参数无效")
    run = _claim(payload["run_id"])
    if run is None:
        return {"skipped": True}
    try:
        owner = _validate(run).subject_user
        session = repo.get_session(owner, run.session_id)
        if session.state != SessionState.OPEN:
            raise ValueError("会话不可用")
        resolved = resolve_model(session.provider_key, session.model_name, purpose="chat")
        ensure_model_allowed(owner.pk, resolved.provider_key, resolved.model_name)
        seq = run.metadata.get("resume_seq")
        if seq is None:
            seq = AgentMessage.objects.get(run=run, role="user", metadata__steering__isnull=True).seq
        asyncio.run(_execute(run, session, owner, resolved, seq))
    except Exception:
        record_run_failure(run.pk, error="委托任务无法执行，请检查连接、模型和权限")
    run.refresh_from_db()
    if run.status == RunStatus.COMPLETED:
        next_run = AgentRun.objects.filter(
            session_id=run.session_id, pk=run.metadata.get("next_run_id"), status=RunStatus.QUEUED,
        ).first()
        if next_run:
            _dispatch(next_run)
    return {"agent_task_id": str(run.pk), "status": run.status}


_DESCRIPTIONS = json.loads(files("src.apps.mcp").joinpath("prompt_templates/delegation.json").read_text(encoding="utf-8"))


def _operation(name, handler, properties, required):
    spec = ToolSpec(name=name, description=_DESCRIPTIONS[name], handler=handler, category="agent",
                    required_permission="agent.use", risk_level=RiskLevel.WRITE, timeout_seconds=30,
                    parameters_schema={"type": "object", "properties": properties, "required": required,
                                       "additionalProperties": False})
    return RegisteredTool(module_id="mcp.agent", spec=spec)


_ID = {"type": "string", "pattern": "^[1-9][0-9]{0,18}$"}
_TEXT = {"type": "string", "minLength": 1, "maxLength": MAX_CONTENT_LENGTH}
_REQUEST = {"type": "string", "minLength": 1, "maxLength": 128}
_SOURCE = {"type": "string", "enum": ["webhook", "email", "pull_request"]}
OPERATIONS = MappingProxyType({item.spec.name: item for item in (
    _operation("agent_trigger_create", triggers.create, {
        "source": {"type": "string", "enum": ["interval", *_SOURCE["enum"]]},
        "interval_seconds": {"type": "integer", "minimum": 1, "maximum": 2147483647},
        "start_at": {"type": "string", "maxLength": 64}, "task": _TEXT, "request_id": _REQUEST,
        "model": {"type": "string", "maxLength": 300}, "mode": {"type": "string", "enum": ["build", "plan"]},
    }, ["source", "task", "request_id"]),
    _operation("agent_trigger_list", triggers.listing, {"after": _ID}, []),
    _operation("agent_trigger_change", triggers.change, {
        "trigger_id": _ID, "expected_version": {"type": "integer", "minimum": 1},
        "status": {"type": "string", "enum": ["active", "paused", "cancelled"]},
    }, ["trigger_id", "status", "expected_version"]),
    _operation("agent_trigger_fire", triggers.fire, {
        "trigger_id": _ID, "source": _SOURCE, "event_id": _REQUEST, "content": _TEXT,
    }, ["trigger_id", "source", "event_id", "content"]),
    _operation("agent_delegate", _submit, {"task": _TEXT, "request_id": _REQUEST, "model": {"type": "string", "maxLength": 300},
                         "mode": {"enum": ["build", "plan"], "type": "string"}}, ["task", "request_id"]),
    _operation("agent_task_status", _status, {"agent_task_id": _ID}, ["agent_task_id"]),
    _operation("agent_task_steer", _steer, {"agent_task_id": _ID, "subagent_id": _ID, "content": _TEXT, "request_id": _REQUEST},
               ["agent_task_id", "content", "request_id"]),
    _operation("agent_task_queue", _enqueue, {"agent_task_id": _ID, "content": _TEXT, "request_id": _REQUEST},
               ["agent_task_id", "content", "request_id"]),
    _operation("agent_task_resume", _resume, {"agent_task_id": _ID}, ["agent_task_id"]),
    _operation("agent_task_cancel", _cancel, {"agent_task_id": _ID}, ["agent_task_id"]),
)})
