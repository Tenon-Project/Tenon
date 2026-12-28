"""出口策略在允许私网时仍必须拒绝本机与云元数据。

``allow_private_network`` 的语义是「允许访问内网服务」，不是「跳过所有地址
判定」。若在该开关下直接 return，插件只要拿到任意域名就能访问 ``127.0.0.1``
或云元数据端点——通配 DNS（``127-0-0-1.nip.io``）与控制恶意解析的域名都能
做到这一点。

本机地址是唯一例外：同机部署的 Gitea / Milvus / Ollama 必须可用，因此只有
在出口策略里**逐一列举**该主机时才放行，通配 ``*`` 不构成授权。
"""
from __future__ import annotations

import socket
from unittest.mock import patch

import pytest

from src.apps.plugin.core.network_policy import (
    NetworkPolicyError,
    NetworkRequestPolicy,
    _assert_host_is_public,
)


def _policy(hosts: tuple[str, ...] = ("*",), *, allow_private: bool = True) -> NetworkRequestPolicy:
    """构造一份用于判定的网络出口策略。"""
    return NetworkRequestPolicy(
        schemes=("http", "https"),
        hosts=hosts,
        methods=("GET", "POST"),
        allow_private_network=allow_private,
    )


def _resolves_to(*addresses: str):
    """构造一个把任意主机解析到给定地址的 patcher。"""
    infos = [
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, 0))
        for address in addresses
    ]
    return patch(
        "src.apps.plugin.core.network_policy.socket.getaddrinfo",
        return_value=infos,
    )


@pytest.mark.parametrize(
    "host",
    (
        "127.0.0.1",
        "169.254.169.254",
        "0.0.0.0",
        "0.0.0.1",
        "192.0.0.192",
        "100.100.100.200",
        "168.63.129.16",
        "localhost",
        "cvat.localhost",
        # IPv6 内嵌 IPv4：标志位反映外层形态，必须解包后复判。
        "::ffff:100.100.100.200",
        "::ffff:169.254.169.254",
        "2002:a9fe:a9fe::1",
    ),
)
def test_private_egress_still_rejects_local_and_metadata(host: str) -> None:
    """即使声明允许私网，本机与元数据地址也必须拒绝。"""
    with pytest.raises(NetworkPolicyError):
        _assert_host_is_public(host, True, _policy())


@pytest.mark.parametrize(
    "host",
    (
        # urlparse 不解码 host，客户端却会解码后连接。
        "%31%32%37.0.0.1",
        "127%2e0%2e0%2e1",
        "%6c%6f%63%61%6c%68%6f%73%74",
        "%31%36%39.254.169.254",
        "1%32%37.0.0.1",
        "127.0.0.%31",
    ),
)
def test_percent_encoded_host_is_rejected(host: str) -> None:
    """百分号编码主机必须在 validate_url 处就被拒绝。"""
    from src.apps.plugin.core.network_policy import validate_url

    with pytest.raises(NetworkPolicyError):
        validate_url("GET", f"http://{host}:8080/", _policy())


@pytest.mark.parametrize(
    "url",
    (
        # urllib3 把反斜杠当 authority 终止符，urlparse 不这样认为：
        # 校验收到的 host 是 `169.254.169.254\a.invalid`，客户端却连 169.254.169.254。
        "http://169.254.169.254\\a.invalid/latest/meta-data/",
        "http://127.0.0.1\\a.invalid/internal",
        "http://100.100.100.200\\a.invalid/latest/meta-data/",
        "http://cvat.internal\\a.invalid/",
    ),
)
def test_backslash_in_host_is_rejected(url: str) -> None:
    """反斜杠会让校验与客户端解析出不同的 host，必须直接拒绝。"""
    from src.apps.plugin.core.network_policy import validate_url

    with pytest.raises(NetworkPolicyError):
        validate_url("GET", url, _policy())


@pytest.mark.parametrize(
    ("host", "resolved"),
    (
        # 通配 DNS 把地址编码进子域，字面量校验无法覆盖。
        ("127-0-0-1.nip.io", "127.0.0.1"),
        ("169-254-169-254.sslip.io", "169.254.169.254"),
        ("localtest.me", "127.0.0.1"),
        ("evil.example.com", "100.100.100.200"),
        ("evil.example.com", "::ffff:100.100.100.200"),
    ),
)
def test_private_egress_rejects_domains_resolving_to_local_or_metadata(
    host: str, resolved: str,
) -> None:
    """域名解析结果落在本机或元数据时必须拒绝。"""
    with _resolves_to(resolved):
        with pytest.raises(NetworkPolicyError):
            _assert_host_is_public(host, True, _policy())


@pytest.mark.parametrize(
    "host",
    ("192.168.1.50", "10.0.0.5", "172.16.3.9", "cvat.internal"),
)
def test_private_egress_still_allows_internal_services(host: str) -> None:
    """内网服务地址必须继续放行，否则内网 CVAT / Gitea 无法使用。"""
    with _resolves_to("192.168.1.50"):
        _assert_host_is_public(host, True, _policy())


@pytest.mark.parametrize(
    "host",
    ("localhost", "127.0.0.1"),
)
def test_explicitly_listed_loopback_is_authorized(host: str) -> None:
    """显式列举的本机主机是授权边界，同机部署的服务必须可用。"""
    with _resolves_to("127.0.0.1"):
        _assert_host_is_public(host, True, _policy(("gitea", "localhost", "127.0.0.1")))


def test_wildcard_does_not_authorize_loopback() -> None:
    """通配出口不构成本机访问授权。"""
    with _resolves_to("127.0.0.1"):
        with pytest.raises(NetworkPolicyError):
            _assert_host_is_public("localhost", True, _policy())


def test_public_only_egress_still_rejects_private_addresses() -> None:
    """未开启私网权限时，内网地址照旧拒绝。"""
    with pytest.raises(NetworkPolicyError):
        _assert_host_is_public("192.168.1.50", False, _policy(allow_private=False))


def test_exempt_network_releases_fake_ip_resolution() -> None:
    """部署层登记的豁免范围必须放行 Fake-IP 解析结果。

    本机 Surge/Clash 类代理会把外部域名解析到 198.18.0.0/15 这类保留段；
    若出口策略在解析结果上仍按保留地址拒绝，插件出站访问会全部失败，
    豁免配置形同虚设。
    """
    from src.apps.plugin.core import network_policy

    fake_ip = "198.18.0.212"
    policy = _policy(hosts=("huggingface.co",), allow_private=False)
    with patch.object(
        network_policy, "socket",
    ) as socket_module:
        socket_module.getaddrinfo.return_value = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", (fake_ip, 443)),
        ]
        socket_module.gaierror = socket.gaierror
        with pytest.raises(NetworkPolicyError):
            network_policy._assert_host_is_public("huggingface.co", False, policy)

        with patch(
            "src.apps.core.validation.network_rules.is_exempt_ip",
            return_value=True,
        ):
            network_policy._assert_host_is_public("huggingface.co", False, policy)


def test_cross_origin_redirect_strips_every_credential_shape() -> None:
    """跨源重定向必须丢掉全部凭据形态，而不只是 authorization 头。"""
    from src.apps.plugin.core.port_adapters import _strip_authorization

    kwargs = {
        'headers': {
            'Authorization': 'Bearer token',
            'X-Api-Key': 'sk-ant-secret',
            'Cookie': 'session=abc',
            'Accept': 'application/json',
        },
        'cookies': {'session': 'abc'},
        'auth': ('user', 'password'),
        'json': {'prompt': 'sensitive'},
        'timeout': 5,
    }

    stripped = _strip_authorization(kwargs)

    assert stripped['headers'] == {'Accept': 'application/json'}
    assert 'cookies' not in stripped
    assert 'auth' not in stripped
    assert stripped['timeout'] == 5


def test_redirect_downgrades_body_for_302() -> None:
    """302 之后应改为 GET 并丢弃请求体，避免把业务数据重放到第三方。"""
    from unittest.mock import patch

    from src.apps.plugin.core.port_adapters import NetworkPortAdapter

    class _Response:
        """模拟 requests 响应对象，按状态码标记重定向属性。"""

        def __init__(self, status_code, headers=None):
            """按状态码与响应头初始化假响应。"""
            self.status_code = status_code
            self.headers = headers or {}
            self.is_redirect = status_code in {301, 302, 303, 307, 308}
            self.is_permanent_redirect = status_code in {301, 308}
            self.text = ''
            self.content = b''

    recorded: list[tuple[str, str, dict]] = []
    calls = {'count': 0}

    class _Cookies:
        """占位的 Cookie 容器，仅提供 clear 方法。"""

        def clear(self):
            """不做任何事的占位实现。"""
            pass

    class _Session:
        """首次返回重定向、之后返回 200 的假会话。"""

        cookies = _Cookies()
        trust_env = True

        def request(self, method, url, **kwargs):
            """记录请求参数并按调用次序返回预设响应。"""
            recorded.append((method, url, dict(kwargs)))
            calls['count'] += 1
            if calls['count'] == 1:
                return _Response(302, {'Location': 'https://other.example/next'})
            return _Response(200)

    adapter = NetworkPortAdapter(egress_definition={
        'hosts': ['*'], 'schemes': ['https'], 'methods': ['GET', 'POST'],
        'allow_private_network': False,
    })

    # 用固定公网解析结果，避免本机 DNS 劫持影响判定。
    with _resolves_to('93.184.216.34'), patch('requests.Session', return_value=_Session()):
        adapter.request('POST', 'https://origin.example/start', json={'prompt': 'secret'})

    assert len(recorded) == 2
    second_method, _second_url, second_kwargs = recorded[1]
    assert second_method == 'GET'
    assert 'json' not in second_kwargs


def test_opt_in_reject_redirect_never_replays_trusted_identity():
    """验证开启拒绝重定向后不发出第二次请求，也不重放可信身份头。"""
    from unittest.mock import MagicMock, patch
    from src.apps.plugin.core.port_adapters import NetworkPortAdapter

    response = MagicMock(status_code=307, headers={"Location": "https://other.example/next"},
                         is_redirect=True, is_permanent_redirect=False)
    session = MagicMock()
    session.request.return_value = response
    adapter = NetworkPortAdapter(egress_definition={
        "hosts": ["*"], "schemes": ["https"], "methods": ["POST"], "allow_private_network": False,
    })
    with _resolves_to("93.184.216.34"), patch("requests.Session", return_value=session):
        with pytest.raises(PermissionError):
            adapter.request("POST", "https://origin.example/start", reject_redirects=True,
                            headers={"X-WEBAUTH-USER": "example-user"})
    assert session.request.call_count == 1
    response.close.assert_called_once()


@pytest.mark.parametrize(
    "extra",
    (
        # 代理参数会把请求整体导到任意地址，含云元数据与本机服务。
        {"proxies": {"http": "http://169.254.169.254:80"}},
        {"verify": False},
        {"cert": "/tmp/client.pem"},
        {"hooks": {"response": []}},
    ),
)
def test_network_request_rejects_target_rewriting_kwargs(extra: dict) -> None:
    """只允许不影响连接目标的参数，其余一律拒绝。"""
    from unittest.mock import patch

    from src.apps.plugin.core.port_adapters import NetworkPortAdapter

    adapter = NetworkPortAdapter(egress_definition={
        "hosts": ["example.com"],
        "schemes": ["http"],
        "methods": ["GET"],
        "allow_private_network": False,
    })

    # 必须在发出任何请求前拒绝：若只是让请求失败，代理参数已经生效过。
    with patch("requests.Session") as session_class:
        with pytest.raises(PermissionError):
            adapter.request("GET", "http://example.com/x", **extra)
    session_class.assert_not_called()
