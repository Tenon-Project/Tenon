"""认证 HTTP 端口的 Secret 注入、入参校验与出口策略绑定测试。"""

from types import SimpleNamespace
from unittest.mock import patch

import pytest

from src.apps.plugin.core.authenticated_http_adapter import AuthenticatedHttpPortAdapter
from src.apps.plugin.core.capabilities import build_runtime_capability_set
from src.apps.plugin.core.sdk_adapter import PluginCapabilityGateway
from src.apps.plugin.ports.authenticated_http import AuthenticatedHttpRequest
from src.apps.plugin.ports.network import HttpResponse
from src.plugin_sdk.service import PluginService
from src.plugin_sdk.testing.fake_host import FakeHost


class _FakeSecretPort:
    """基于字典的假 Secret 端口，支持预置与按引用解析。"""

    def __init__(self):
        """初始化以三元组为键的值存储。"""
        self.values = {}

    def store(self, plugin_id: str, namespace: str, key: str, value: str) -> None:
        """预置一条 Secret 值。"""
        self.values[(plugin_id, namespace, key)] = value

    def resolve(self, request):
        """按请求上下文解析出对应的 Secret 值与引用串。"""
        value = self.values[(request.plugin_id, request.namespace, request.key)]
        return SimpleNamespace(
            plugin_id=request.plugin_id,
            namespace=request.namespace,
            key=request.key,
            secret_ref=(
                f"plugin-secret://{request.plugin_id}/{request.namespace}/{request.key}"
            ),
            value=value,
        )


class _RecordingSession:
    """记录最后一次请求参数的假 HTTP 会话。"""

    def __init__(self):
        """初始化各请求参数的占位值。"""
        self.last_method = ""
        self.last_url = ""
        self.last_headers = {}
        self.last_json = None
        self.last_params = None

    def request(self, method, url, *, headers, json=None, params=None):
        """记录请求参数并返回固定的 200 JSON 响应。"""
        self.last_method = method
        self.last_url = url
        self.last_headers = dict(headers)
        self.last_json = json
        self.last_params = params
        return HttpResponse(200, {"content-type": "application/json"}, "{}", b"{}")


def test_authenticated_http_resolves_secret_inside_adapter():
    """验证 Secret 在适配器内部解析并注入认证头，且明文不出现在请求 repr 中。"""
    secret_port = _FakeSecretPort()
    secret_port.store("sample-connector", "project-p1", "conn-c1", "secret-token")
    session = _RecordingSession()
    request = AuthenticatedHttpRequest(
        plugin_id="sample-connector",
        egress="private_api",
        method="GET",
        url="https://service.example/api/about",
        secret_ref="plugin-secret://sample-connector/project-p1/conn-c1",
        authorization_scheme="Token",
    )

    response = AuthenticatedHttpPortAdapter(
        secret_port=secret_port,
        session=session,
    ).request(request)

    assert response.status_code == 200
    assert session.last_headers["Authorization"] == "Token secret-token"
    assert "secret-token" not in repr(request)


def test_authenticated_http_allows_anonymous_when_secret_ref_empty():
    """空 secret_ref 表示匿名请求，不得注入 Authorization。

    公开数据集清单这类请求本就不需要凭据；若强制要求 Secret，插件只能逼
    用户为公开资源也配置令牌，或者绕过宿主自行发请求。
    """
    secret_port = _FakeSecretPort()
    session = _RecordingSession()
    request = AuthenticatedHttpRequest(
        plugin_id="sample-connector",
        egress="public_api",
        method="GET",
        url="https://service.example/api/public",
        secret_ref="",
        authorization_scheme="",
    )

    response = AuthenticatedHttpPortAdapter(
        secret_port=secret_port,
        session=session,
    ).request(request)

    assert response.status_code == 200
    assert "Authorization" not in session.last_headers


def test_authenticated_http_still_rejects_malformed_secret_ref():
    """非空 secret_ref 仍必须是插件 Secret 引用。"""
    with pytest.raises(ValueError, match="secret_ref"):
        AuthenticatedHttpRequest(
            plugin_id="sample-connector",
            egress="public_api",
            method="GET",
            url="https://service.example/api/public",
            secret_ref="plain-token",
            authorization_scheme="Bearer",
        )


def test_authenticated_http_forwards_normalized_query_params():
    """验证查询参数被规范化为字典后透传给底层会话。"""
    secret_port = _FakeSecretPort()
    secret_port.store("sample-connector", "project-p1", "conn-c1", "secret-token")
    session = _RecordingSession()
    request = AuthenticatedHttpRequest(
        plugin_id="sample-connector",
        egress="private_api",
        method="GET",
        url="https://service.example/api/items",
        secret_ref="plugin-secret://sample-connector/project-p1/conn-c1",
        authorization_scheme="Token",
        params=(("page", "2"), ("page_size", "50")),
    )

    AuthenticatedHttpPortAdapter(secret_port=secret_port, session=session).request(request)

    assert request.params == (("page", "2"), ("page_size", "50"))
    assert session.last_params == {"page": "2", "page_size": "50"}


def test_authenticated_http_rejects_secret_owned_by_another_plugin():
    """验证引用其他插件所属的 Secret 时被拒绝，防止跨插件凭据窃取。"""
    request = AuthenticatedHttpRequest(
        plugin_id="sample-connector",
        egress="private_api",
        method="GET",
        url="https://service.example/api/about",
        secret_ref="plugin-secret://other-plugin/project-p1/conn-c1",
        authorization_scheme="Bearer",
    )

    with pytest.raises(PermissionError, match="secret_owner_mismatch"):
        AuthenticatedHttpPortAdapter(
            secret_port=_FakeSecretPort(),
            session=_RecordingSession(),
        ).request(request)


@pytest.mark.parametrize(
    "changes",
    (
        {"plugin_id": ""},
        {"egress": ""},
        {"method": "TRACE"},
        {"url": "file:///etc/passwd"},
        {"url": "https://user:pass@service.example/api"},
        # 空 secret_ref 表示匿名请求（合法）；非法的是非空但不符合前缀格式的值。
        {"secret_ref": "plain-token"},
        {"authorization_scheme": "Token\r\nX-Leak: yes"},
        {"params": (("bad\nname", "value"),)},
        {"params": (("name", "bad\rvalue"),)},
    ),
)
def test_authenticated_http_request_rejects_invalid_inputs(changes):
    """验证请求对象拒绝非法方法、非 HTTPS、凭据内嵌 URL、CRLF 注入等入参。"""
    values = {
        "plugin_id": "sample-connector",
        "egress": "private_api",
        "method": "GET",
        "url": "https://service.example/api/about",
        "secret_ref": "plugin-secret://sample-connector/project-p1/conn-c1",
        "authorization_scheme": "Token",
    }
    values.update(changes)

    with pytest.raises(ValueError):
        AuthenticatedHttpRequest(**values)


def test_plugin_service_authenticated_http_wrapper_checks_permission_and_calls_host():
    """验证 SDK 包装器校验显式权限后才调用宿主，通配权限不放行。"""
    host = FakeHost(plugin_id="sample-connector").grant(
        "plugin.authenticated_http.request"
    )
    service = PluginService("sample-connector")
    service.set_context(host.context())

    service.host_authenticated_http_request(
        egress="private_api",
        method="GET",
        url="https://service.example/api/about",
        secret_ref="plugin-secret://sample-connector/project-p1/conn-c1",
        authorization_scheme="Token",
    )

    assert host.gateway.calls[-1][0] == "authenticated_http.request"

    denied = PluginService("sample-connector")
    denied.set_context(
        FakeHost(plugin_id="sample-connector").grant("plugin.*").context()
    )
    with pytest.raises(PermissionError, match="plugin.authenticated_http.request"):
        denied.host_authenticated_http_request(
            egress="private_api",
            method="GET",
            url="https://service.example/api/about",
            secret_ref="plugin-secret://sample-connector/project-p1/conn-c1",
            authorization_scheme="Token",
        )


def test_runtime_gateway_binds_authenticated_request_to_declared_egress():
    """验证运行时网关按清单声明的出口策略绑定适配器实例。"""
    manifest = {
        "network": {
            "egress": [{
                "name": "private_api",
                "schemes": ["https"],
                "hosts": ["service.example"],
                "methods": ["GET"],
            }],
        },
    }
    capabilities = build_runtime_capability_set(
        "sample-connector",
        manifest,
        ["network.access", "plugin.authenticated_http.request"],
    )
    context = SimpleNamespace(
        capability_set=capabilities,
        permissions=["network.access", "plugin.authenticated_http.request"],
        has_permission=capabilities.has_permission,
    )
    plugin = SimpleNamespace(plugin_id="sample-connector", context=context)
    gateway = PluginCapabilityGateway(plugin, manifest)
    request = AuthenticatedHttpRequest(
        plugin_id="sample-connector",
        egress="private_api",
        method="GET",
        url="https://service.example/api/about",
        secret_ref="plugin-secret://sample-connector/project-p1/conn-c1",
        authorization_scheme="Token",
    )

    with patch.object(
        AuthenticatedHttpPortAdapter,
        "request",
        return_value={"ok": True},
    ) as request_call:
        assert gateway.call("authenticated_http.request", request) == {"ok": True}

    bound_adapter = request_call.call_args.args[0]
    assert bound_adapter.egress == "private_api"


def test_runtime_gateway_isolates_host_http_file_reads_from_plugin_sandbox(tmp_path, monkeypatch):
    """验证宿主侧 HTTP 适配器在沙箱内执行时仍受文件访问限制约束。"""
    from src.apps.plugin.core.sandbox import enter_plugin_context, exit_plugin_context, runtime_guard

    outside_file = tmp_path / "host-package-data.bin"
    outside_file.write_bytes(b"host-only")
    manifest = {
        "network": {
            "egress": [{
                "name": "private_api",
                "schemes": ["https"],
                "hosts": ["service.example"],
                "methods": ["GET"],
            }],
        },
    }
    permissions = ["network.access", "plugin.authenticated_http.request"]
    capabilities = build_runtime_capability_set("sample-connector", manifest, permissions)
    context = SimpleNamespace(
        capability_set=capabilities,
        permissions=permissions,
        has_permission=capabilities.has_permission,
    )
    gateway = PluginCapabilityGateway(
        SimpleNamespace(plugin_id="sample-connector", context=context),
        manifest,
    )
    request = AuthenticatedHttpRequest(
        plugin_id="sample-connector",
        egress="private_api",
        method="GET",
        url="https://service.example/api/about",
        secret_ref="plugin-secret://sample-connector/project-p1/conn-c1",
        authorization_scheme="Token",
    )
    monkeypatch.setattr(
        AuthenticatedHttpPortAdapter,
        "request",
        lambda self, request: outside_file.read_bytes(),
    )

    token = enter_plugin_context(
        "sample-connector",
        permissions,
        str(tmp_path / "plugin"),
        False,
    )
    try:
        with runtime_guard():
            assert gateway.call("authenticated_http.request", request) == b"host-only"
            with pytest.raises(PermissionError, match="无权访问文件"):
                outside_file.read_bytes()
    finally:
        exit_plugin_context(token)


def test_runtime_gateway_rejects_plugin_wildcard_for_authenticated_http():
    """验证 plugin.* 通配权限不能替代认证 HTTP 的显式权限声明。"""
    capabilities = build_runtime_capability_set(
        "sample-connector",
        {},
        ["plugin.*"],
    )
    context = SimpleNamespace(
        capability_set=capabilities,
        permissions=["plugin.*"],
        has_permission=lambda _permission: True,
    )
    gateway = PluginCapabilityGateway(
        SimpleNamespace(plugin_id="sample-connector", context=context),
        {},
    )
    request = AuthenticatedHttpRequest(
        plugin_id="sample-connector",
        egress="private_api",
        method="GET",
        url="https://service.example/api/about",
        secret_ref="plugin-secret://sample-connector/project-p1/conn-c1",
        authorization_scheme="Token",
    )

    with pytest.raises(PermissionError, match="显式权限"):
        gateway.call("authenticated_http.request", request)
