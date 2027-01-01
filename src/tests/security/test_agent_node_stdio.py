import os
from pathlib import Path
import shutil
import subprocess
import sys
from uuid import uuid4

import pytest

from src.apps.agent.models import AgentMcpServer
from src.apps.agent.services import mcp_discovery, mcp_stdio
from src.apps.agent.tests.security.test_personal_extensions import actors, body, client, endpoint
from src.apps.agent.tests.test_tools import nodes
from src.apps.agent.tools.base import ToolContext
from src.apps.agent.tools.mcp_bridge import _specs_for_server
from src.apps.core.realtime.gateway_client import GatewayRpcResult

pytestmark = pytest.mark.django_db


def config(node):
    data = body("mcp")
    data.pop("endpoint_url")
    data["transport_type"] = "stdio"
    data["metadata"].update(node_uuid=str(node.uuid), command=["python", "-u", "-c", PROGRAM])
    return data


def test_target_validation_and_revocation(actors, nodes, monkeypatch):
    first, second = nodes
    root = actors["root"]
    api = client(root)
    data = config(first)
    assert client(actors["owner"]).post(endpoint("mcp"), data, format="json").status_code == 403
    invalid = config(first)
    invalid["metadata"]["node_uuid"] = "bad"
    assert api.post(endpoint("mcp"), invalid, format="json").status_code == 400
    http = body("mcp")
    http["metadata"]["node_uuid"] = str(first.uuid)
    assert api.post(endpoint("mcp"), http, format="json").status_code == 400
    response = api.post(endpoint("mcp"), data, format="json")
    assert response.status_code == 200, response.content
    assert response.json()["data"]["metadata"]["node_uuid"] == str(first.uuid)
    server = AgentMcpServer.objects.get(owner=root)
    spec = _specs_for_server(server)[0]
    monkeypatch.setattr(mcp_stdio.default_stdio_rpc, "run", lambda *a, **kw: pytest.fail("unauthorized dispatch"))
    with pytest.raises(PermissionError):
        spec.handler({}, ToolContext(user=root, user_id=root.pk, scope_node_uuids=(str(second.uuid),)))
    monkeypatch.setattr(mcp_discovery.TaskQueue, "enqueue", lambda **kw: None)
    job = mcp_discovery.submit(root, server.pk, expected_version=server.version, request_id=uuid4())
    monkeypatch.setattr(mcp_stdio.default_resource_authz_service, "can_node", lambda *a: False)
    assert not mcp_discovery.handle_discovery({"job_id": int(job["job_id"])})["success"]
    with pytest.raises(PermissionError):
        spec.handler({}, ToolContext(user=root, user_id=root.pk))


PROGRAM = """
import json
hello = json.loads(input())
print(json.dumps({'jsonrpc':'2.0','id':0,'result':{
    'protocolVersion':hello['params']['protocolVersion'],'capabilities':{'tools':{}}}}))
assert json.loads(input())['method'] == 'notifications/initialized'
message = json.loads(input())
if message['method'] == 'tools/list':
    result = {'tools':[{'name':'query','inputSchema':{'type':'object'}}]}
else:
    result = {'content':[{'type':'text','text':message['params']['arguments']['text']}]}
print(json.dumps({'jsonrpc':'2.0','id':1,'result':result}))
"""

DRIVER = """
import asyncio, sys
from node_agent.gen.tenon_proto.tenon.node.v1.stdio_pb2 import McpSessionRequest
from node_agent.services.stdio_session import run_session
request = McpSessionRequest.FromString(sys.stdin.buffer.read())
response = asyncio.run(run_session(request))
sys.stdout.buffer.write(response.SerializeToString())
"""


def test_wire_roundtrip_to_node_container(actors, nodes, monkeypatch):
    if not shutil.which("docker") or subprocess.run(
        ["docker", "image", "inspect", "python:3.11-slim"], capture_output=True,
    ).returncode:
        pytest.skip("python:3.11-slim required")
    root = actors["root"]
    node = nodes[0]
    data = config(node)
    response = client(root).post(endpoint("mcp"), data, format="json")
    assert response.status_code == 200, response.content
    server = AgentMcpServer.objects.get(owner=root)
    received = []

    def transport(target, method, request, *, actor_user_id, response_cls, **kwargs):
        assert method == "/tenon.node.v1.StdioService/RunMcpSession"
        assert actor_user_id == root.pk and target == str(node.uuid)
        received.append(request.WhichOneof("operation"))
        raw = subprocess.run(
            [sys.executable, "-c", DRIVER], cwd=Path(__file__).resolve().parents[3] / "node",
            env={**os.environ, "TENON_MCP_SANDBOX_IMAGE": "python:3.11-slim"},
            input=request.SerializeToString(), capture_output=True, check=True, timeout=30,
        ).stdout
        return GatewayRpcResult(True, 0, "", raw, 1, message=response_cls.FromString(raw))

    monkeypatch.setattr(mcp_stdio.default_stdio_rpc._client, "invoke_unary_sync", transport)
    assert mcp_discovery.discover(server, user=root)[0]["name"] == "query"
    spec = _specs_for_server(server)[0]
    result = spec.handler({"text": "确认 stdio"}, ToolContext(user=root, user_id=root.pk))
    assert result["result"] == "确认 stdio"
    assert received == ["list_tools", "call"]
