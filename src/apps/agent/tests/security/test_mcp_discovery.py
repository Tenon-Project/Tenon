from uuid import uuid4
from types import SimpleNamespace

import pytest

from src.apps.agent.models import AgentMcpServer
from src.apps.agent.services import mcp_discovery as discovery, mcp_sandbox
from src.apps.agent.tests.security.test_history_search_api import users, client_for


def test_discovery_scopes_and_stale_results(users, monkeypatch):
    member, other, denied = users
    server = AgentMcpServer.objects.create(
        owner=member, scope="user", server_key="docs", endpoint_url="https://docs/mcp", transport_type="http",
    )
    queue = []
    monkeypatch.setattr(discovery.TaskQueue, "enqueue", lambda **kwargs: queue.append(kwargs["payload"]))
    url = f"/api/agent/mcp/servers/{server.pk}/discovery"
    data = {"expected_version": 1, "request_id": str(uuid4())}
    assert client_for(other).post(url, data, format="json").status_code == 404
    assert client_for(denied).post(url, data, format="json").status_code == 403
    assert client_for(member).post(url, {**data, "command": "id"}, format="json").status_code == 400
    response = client_for(member).post(url, data, format="json")
    assert response.status_code == 200, response.content
    result = response.json()["data"]
    assert result["status"] == "queued"
    assert client_for(member).post(url, data, format="json").json()["data"] == result
    assert queue[0] == {"job_id": int(result["job_id"])}
    monkeypatch.setattr(discovery, "discover", lambda server, *, user: [{"name": "lookup"}])
    assert discovery.handle_discovery(queue[0])["count"] == 1
    assert discovery.handle_discovery(queue[0]) == {"skipped": True}
    query = {"job_id": result["job_id"]}
    assert client_for(other).get(url, query).status_code == 404
    assert client_for(member).get(url, query).json()["data"]["tools"] == [{"name": "lookup"}]
    server.refresh_from_db()
    assert not server.metadata
    server.version += 1
    server.save(update_fields=["version"])
    assert client_for(member).get(url, query).status_code == 409
    assert client_for(member).post(url, data, format="json").status_code == 409


def test_discovery_fails_closed_without_returning_remote_error(users, monkeypatch):
    server = AgentMcpServer.objects.create(owner=users[0], scope="user", server_key="local")
    monkeypatch.setattr(discovery.TaskQueue, "enqueue", lambda **kwargs: None)
    job = discovery.submit(users[0], server.pk, expected_version=1, request_id=uuid4())
    def failed(server, *, user):
        raise RuntimeError("synthetic-secret")
    monkeypatch.setattr(discovery, "discover", failed)
    payload = {"job_id": int(job["job_id"])}
    assert not discovery.handle_discovery(payload)["success"]
    result = discovery.read(users[0], server.pk, **payload)
    assert result["status"] == "failed" and "synthetic-secret" not in str(result)
    with pytest.raises(ValueError):
        discovery.handle_discovery({**payload, "server_id": 42})


def test_stdio_discovery_paginates_in_same_container(monkeypatch):
    monkeypatch.setenv(mcp_sandbox.IMAGE_ENV, "python:3.11-slim")
    if not mcp_sandbox.sandbox_available():
        pytest.skip("需要本地 Docker 和 python:3.11-slim 镜像")
    program = """
import json
hello = json.loads(input())
print(json.dumps({"jsonrpc": "2.0", "id": 0, "result": {
    "protocolVersion": hello["params"]["protocolVersion"], "capabilities": {"tools": {}}
}}))
assert json.loads(input())["method"] == "notifications/initialized"
for index in [1, 2]:
    message = json.loads(input())
    assert message["method"] == "tools/list"
    if index == 2:
        assert message["params"]["cursor"] == "second"
    result = {"tools": [{"name": "tool" + str(index), "inputSchema": {"type": "object"}}]}
    if index == 1:
        result["nextCursor"] = "second"
    print(json.dumps({"jsonrpc": "2.0", "id": message["id"], "result": result}))
"""
    server = SimpleNamespace(transport_type="stdio", metadata={"command": ["python", "-u", "-c", program]})
    assert [entry["name"] for entry in discovery.discover(server)] == ["tool1", "tool2"]
