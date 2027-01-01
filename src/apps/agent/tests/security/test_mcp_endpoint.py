import asyncio

import pytest

from src.apps.agent.services import mcp_endpoint
from src.apps.agent.serializers import AgentMcpCreateSerializer
from src.apps.agent.tools.mcp_bridge import _invoke_mcp_tool
from src.apps.core.validation.network_rules import ResolvedOutboundUrl, SSRFBlockedError


@pytest.mark.parametrize("endpoint", ["http://mcp-service:8080/mcp", "http://192.168.0.4/mcp", "http://[fd11::1]/mcp", "https://mcp-service/mcp"])
def test_mcp_accepts_internal_names_and_addresses(endpoint):
    serializer = AgentMcpCreateSerializer(data={
        "server_key": "internal", "display_name": "内部服务", "transport_type": "http", "endpoint_url": endpoint,
    })
    assert serializer.is_valid(), serializer.errors


@pytest.mark.parametrize("endpoint", ["http://8.8.8.8/mcp", "http://169.254.169.254/", "https://user:pass@mcp/", "http://mcp:0", "ftp://mcp"])
def test_mcp_invalid_endpoint(endpoint):
    with pytest.raises(ValueError):
        mcp_endpoint.validate_endpoint(endpoint)


@pytest.mark.parametrize("host", ["mcp", "tools.corp.example.com", "example.com"])
def test_http_target_is_checked_after_dns_resolution(monkeypatch, host):
    url = f"http://{host}:8080/path"
    for ip in ("172.16.1.42", "8.8.8.8"):
        target = ResolvedOutboundUrl(host=host, address=ip, port=8080, url=url, scheme="http")
        monkeypatch.setattr(mcp_endpoint, "resolve_outbound_url", lambda value: target)
        if ip == "172.16.1.42":
            assert mcp_endpoint.resolve_endpoint(url) == target
        else:
            with pytest.raises(SSRFBlockedError):
                mcp_endpoint.resolve_endpoint(url)


def test_credentials_never_reach_plaintext_transport():
    with pytest.raises(ValueError, match="HTTPS"):
        asyncio.run(_invoke_mcp_tool("http://mcp", "probe", {}, {"Authorization": "secret"}))
