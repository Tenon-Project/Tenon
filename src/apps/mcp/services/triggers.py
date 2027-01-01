from __future__ import annotations

import hashlib
import json
import time
from datetime import datetime, timezone

from django.db import transaction

from src.apps.agent.contracts import MAX_CONTENT_LENGTH
from src.apps.agent.models import AgentJob, AgentRun
from src.apps.agent.security.sanitizer import sanitize_text
from src.apps.workers.task_queue import TaskQueue, task_handler

SCOPE = "mcp_agent_trigger"
TASK = "mcp.agent.trigger"


def _digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def _jobs(key):
    return AgentJob.objects.filter(scope=SCOPE, owner_id=key.subject_user_id,
        payload__key=str(key.pk), payload__key_version=key.version)


def _view(job):
    due = job.payload.get("next")
    return {
        "trigger_id": str(job.pk), "status": job.status, "version": job.version,
        "task": job.payload["task"], "source": job.payload["source"],
        "interval_seconds": job.payload.get("interval_seconds"),
        "next_at": datetime.fromtimestamp(due, timezone.utc).isoformat() if due and job.status == "active" else None,
        "last_agent_task_id": (job.result or {}).get("agent_task_id"),
    }


def create(args, context):
    from src.apps.mcp.services.delegation import _caller

    key = _caller(context)
    periodic = args["source"] == "interval"
    if periodic != ("interval_seconds" in args) or not periodic and "start_at" in args:
        raise ValueError("周期触发需要间隔，事件触发不接受时间参数")
    task = sanitize_text(args["task"].strip())
    if not task or not args["request_id"].strip():
        raise ValueError("任务和请求编号不能为空")
    data = {"key": str(key.pk), "key_version": key.version, "source": args["source"],
            "task": task, "model": args.get("model", ""), "mode": args.get("mode", "build"),
            "fingerprint": _digest(args)}
    if periodic:
        interval = args["interval_seconds"]
        due = int(time.time()) + interval
        if "start_at" in args:
            start = datetime.fromisoformat(args["start_at"])
            if start.tzinfo is None:
                raise ValueError("首次运行时间必须包含时区")
            due = int(start.timestamp())
        data.update(interval_seconds=interval, next=due)
    job, _ = AgentJob.objects.get_or_create(
        idempotency_key="trigger:" + _digest([str(key.pk), key.version, args["request_id"]]),
        defaults={"owner_id": key.subject_user_id, "scope": SCOPE, "status": "active", "payload": data},
    )
    if job.payload["fingerprint"] != data["fingerprint"]:
        raise ValueError("请求编号已用于其他触发配置")
    return _view(job)


def listing(args, context):
    from src.apps.mcp.services.delegation import _caller

    query = _jobs(_caller(context)).order_by("pk")
    if "after" in args:
        query = query.filter(pk__gt=_identifier(args["after"]))
    rows = list(query[:51])
    return {"items": [_view(job) for job in rows[:50]], "next": str(rows[49].pk) if len(rows) > 50 else None}


def _identifier(value):
    if not 0 < int(value) < 2**63:
        raise ValueError("无效的触发器编号")
    return int(value)


@transaction.atomic
def change(args, context):
    from src.apps.mcp.services.delegation import _caller

    job = _jobs(_caller(context)).select_for_update().filter(pk=_identifier(args["trigger_id"])).first()
    if job is None:
        raise PermissionError("触发器不存在或无权访问")
    if job.status == args["status"]:
        return _view(job)
    if job.version != args["expected_version"] or job.status == "cancelled":
        raise ValueError("触发器已变更，请重新读取")
    job.status = args["status"]
    job.version += 1
    job.save(update_fields=["status", "version", "updated_at"])
    return _view(job)


def _reserve(job, key, event_id, task):
    from src.apps.mcp.services.delegation import _reserve

    run, created = _reserve(key, {
        "task": task, "model": job.payload["model"], "mode": job.payload["mode"],
        "request_id": _digest([job.pk, event_id]),
    }, origin="trigger")
    if created:
        job.result = {"agent_task_id": str(run.pk)}
        job.save(update_fields=["result", "payload", "updated_at"])
    return run, created


def fire(args, context):
    from src.apps.mcp.services.delegation import _caller, _dispatch, _snapshot, _DESCRIPTIONS

    key = _caller(context)
    if not args["event_id"].strip():
        raise ValueError("事件编号不能为空")
    with transaction.atomic():
        job = _jobs(key).select_for_update().filter(pk=_identifier(args["trigger_id"]), status="active",
                                                    payload__source=args["source"]).first()
        if job is None or job.payload["source"] == "interval":
            raise PermissionError("触发器不可用或事件来源不符")
        event = json.dumps({"source": args["source"], "content": sanitize_text(args["content"])}, ensure_ascii=False)
        prompt = job.payload["task"] + "\n\n" + _DESCRIPTIONS["event_input"] + "\n" + event
        if len(prompt) > MAX_CONTENT_LENGTH:
            raise ValueError("任务与事件内容超过消息容量")
        run, created = _reserve(job, key, args["event_id"], prompt)
    return _dispatch(run) if created else _snapshot(run)


@task_handler("agent.trigger_tick")
def tick(payload):
    from src.apps.mcp.services.delegation import recover_pending

    if payload != {}:
        raise ValueError("定时唤醒不接受外部参数")
    recover_pending()
    now = int(time.time())
    due = AgentJob.objects.filter(scope=SCOPE, status="active", payload__source="interval",
                                  payload__next__lte=now).order_by("updated_at", "pk")
    for job in due.only("pk", "payload", "version")[:100]:
        TaskQueue.enqueue(queue="mcp", task_type=TASK,
            payload={"id": job.pk, "version": job.version, "due": job.payload["next"]},
            idempotency_key=f"trigger:{job.pk}:{job.version}:{job.payload['next']}:{now // 60}")


@task_handler(TASK)
def handle(payload):
    from src.apps.mcp.services.delegation import _credential, _dispatch, _snapshot

    if not isinstance(payload, dict) or set(payload) != {"id", "version", "due"} or any(
        type(value) is not int for value in payload.values()
    ):
        raise ValueError("触发任务参数无效")
    now = int(time.time())
    with transaction.atomic():
        job = AgentJob.objects.select_for_update().filter(pk=payload["id"], scope=SCOPE,
            version=payload["version"], status="active", payload__source="interval",
            payload__next=payload["due"]).first()
        if not job or payload["due"] > now:
            return {"skipped": True}
        data = job.payload
        try:
            key = _credential(job.owner_id, pk=data["key"], version=data["key_version"])
        except PermissionError:
            job.status = "paused"
            job.version += 1
            job.save(update_fields=["version", "status", "updated_at"])
            return {"paused": True}
        interval = data["interval_seconds"]
        data["next"] += ((now - payload["due"]) // interval + 1) * interval
        previous = (job.result or {}).get("agent_task_id")
        if previous and AgentRun.objects.filter(pk=previous, status__in=("queued", "running", "waiting_approval")).exists():
            job.save(update_fields=["payload", "updated_at"])
            return {"overlap": True}
        run, created = _reserve(job, key, payload["due"], data["task"])
    return _dispatch(run) if created else _snapshot(run)
