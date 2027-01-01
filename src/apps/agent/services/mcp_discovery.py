from __future__ import annotations

import asyncio
import json
from hashlib import sha256

from django.db import transaction

from src.apps.agent import repositories as repo
from src.apps.agent.models import AgentJob
from src.apps.agent.services.extensions import get_extension
from src.apps.user_manager.models import User
from src.apps.workers.task_queue import TaskQueue, task_handler
from src.util.logger import Log

TASK = "agent.mcp.discover"
SCOPE = "mcp_discovery"


def _server(user, server_id, version):
    server = get_extension(user, "mcp", str(server_id))
    if server.version != version or not server.enabled:
        raise repo.VersionConflict("连接已更改或停用")
    from src.apps.agent.services.mcp_stdio import check_target

    check_target(user, server.transport_type, server.metadata)
    return server


def _snapshot(job):
    return {
        "job_id": str(job.pk), "status": job.status,
        "tools": job.result.get("tools", []) if job.status == "succeeded" else [],
        "error": job.error_message,
    }


def submit(user, server_id, *, expected_version, request_id):
    server = _server(user, server_id, expected_version)
    key = sha256(f"{user.pk}:{server.pk}:{server.version}:{request_id}".encode()).hexdigest()
    with transaction.atomic():
        job, created = AgentJob.objects.get_or_create(
            owner=user, scope=SCOPE, idempotency_key=f"discover:{key}",
            defaults={"timeout_seconds": 90, "payload": {"server_id": server.pk, "version": server.version}},
        )
    if created or job.status == "queued":
        try:
            TaskQueue.enqueue(queue="default", task_type=TASK, payload={"job_id": job.pk},
                              idempotency_key=f"agent-mcp-discovery:{job.pk}")
        except Exception as error:
            Log.warning(f"MCP 工具发现派发失败 job={job.pk} type={type(error).__name__}")
            AgentJob.objects.filter(pk=job.pk, status="queued").update(status="failed", error_message="任务派发失败")
        job.refresh_from_db()
    return _snapshot(job)


def read(user, server_id, *, job_id):
    job = AgentJob.objects.filter(pk=job_id, owner=user, scope=SCOPE).first()
    if not job or str(job.payload["server_id"]) != str(server_id):
        raise repo.NotFound("任务不存在")
    _server(user, server_id, job.payload["version"])
    return _snapshot(job)


async def _http_tools(endpoint, headers):
    from src.apps.agent.tools.mcp_bridge import mcp_client

    async with mcp_client(endpoint, headers) as client:
        return await client.list_tools()


def discover(server, *, user=None):
    from mcp_types import Tool

    from src.apps.agent.serializers import AgentMcpMetadataSerializer
    from src.apps.agent.services.mcp_credentials import redact_echo, resolve_headers
    from src.apps.agent.security.sanitizer import sanitize_text
    from src.apps.agent.services import mcp_stdio

    headers = {}
    if server.transport_type == "stdio":
        receipt = mcp_stdio.run(server, user, timeout_seconds=50)
        if receipt["outcome"] != "success":
            raise ValueError("沙箱连接失败")
        tools = []
        for line in receipt["stdout"].splitlines():
            response = json.loads(line)
            page = response.get("result", {}).get("tools")
            if "error" in response or not isinstance(page, list):
                raise ValueError("MCP 工具目录无效")
            tools.extend(Tool.model_validate(item) for item in page)
    elif server.transport_type == "http":
        headers = resolve_headers(server)
        tools = asyncio.run(_http_tools(server.endpoint_url, headers))
    else:
        raise ValueError("连接类型无效")
    entries = []
    for tool in tools:
        schema = json.dumps(tool.input_schema, ensure_ascii=False)
        if headers and (redact_echo(schema, headers) != schema or redact_echo(tool.name, headers) != tool.name):
            raise ValueError("工具声明包含连接凭据")
        description = sanitize_text(redact_echo(tool.description or "", headers))
        entries.append({"name": tool.name, "description": description, "input_schema": tool.input_schema})
    serializer = AgentMcpMetadataSerializer(data={"tools": entries})
    serializer.is_valid(raise_exception=True)
    return serializer.validated_data["tools"]


@task_handler(TASK)
def handle_discovery(payload):
    if not isinstance(payload, dict) or set(payload) != {"job_id"} or type(payload["job_id"]) is not int:
        raise ValueError("工具发现任务参数无效")
    job = AgentJob.objects.filter(pk=payload["job_id"], scope=SCOPE).first()
    if not job or not repo.advance_job(job.pk, "running"):
        return {"skipped": True}
    try:
        user = User.objects.get(pk=job.owner_id, disable=False)
        server = _server(user, job.payload["server_id"], job.payload["version"])
        tools = discover(server, user=user)
        _server(user, server.pk, server.version)
    except Exception as error:
        Log.warning(f"MCP 工具发现失败 job={job.pk} type={type(error).__name__}")
        repo.advance_job(job.pk, "failed", error_message="连接不可用或工具声明无效")
        return {"job_id": job.pk, "success": False}
    saved = repo.advance_job(job.pk, "succeeded", result={"tools": tools})
    return {"job_id": job.pk, "success": saved, "count": len(tools)}
