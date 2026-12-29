"""受控出站解析测试：未配置 DNS 地址拒绝、精确私网源组、不安全 URL 预拒绝与 TLS 固定连接。"""

from __future__ import annotations

import shutil
import ssl
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx
import pytest

from src.apps.core.validation.network_rules import ResolvedOutboundUrl, SSRFBlockedError
from src.apps.package_proxy.services import outbound


@pytest.mark.parametrize("address", [
    "127.0.0.1", "169.254.169.254", "169.254.170.2", "100.100.100.200",
    "0.0.0.0", "224.0.0.1", "192.168.1.20", "10.0.0.1", "::1",
    "::ffff:127.0.0.1", "fc00::1", "fd00:ec2::254", "fe80::1",
])
def test_unconfigured_dns_addresses_rejected(monkeypatch, address):
    """未配置的 DNS 解析地址（回环/链路本地/元数据等）一律拒绝。"""
    monkeypatch.setattr(outbound, "resolve_outbound_url", lambda url, **kw:
                        ResolvedOutboundUrl("cdn.example", address, 443, url, "https"))
    with pytest.raises(SSRFBlockedError):
        outbound.resolve_target("https://cdn.example/package.whl")


def test_exact_configured_private_origin_only(monkeypatch):
    """仅精确匹配的私网源组 origin 放行，其余拒绝。"""
    def resolve(url, **kwargs):
        """解析替身：按 origin 拆分并返回固定内网地址。"""
        scheme, host, port = outbound.origin(url)
        return ResolvedOutboundUrl(host, "192.168.1.20", port, url, scheme)

    monkeypatch.setattr(outbound, "resolve_outbound_url", resolve)
    configured = outbound.origin("https://internal.example:8443/simple")
    assert outbound.resolve_target("https://internal.example:8443/file.whl",
                                   private_origins=(configured,)).address == "192.168.1.20"
    for url in ("https://internal.example/file.whl", "https://other.example:8443/file.whl"):
        with pytest.raises(SSRFBlockedError):
            outbound.resolve_target(url, private_origins=(configured,))


@pytest.mark.parametrize("url", [
    "http://index.example/simple", "https://user:pw@index.example/simple",
    "https://@index.example/simple", "https://localhost/simple",
    "https://a.localhost/simple", "https://index.example:65536/package",
])
def test_insecure_urls_reject_before_dns(monkeypatch, url):
    """不安全 URL（http/凭证/localhost/非法端口）在 DNS 前拒绝。"""
    monkeypatch.setattr(outbound, "resolve_outbound_url",
                        lambda *a, **k: pytest.fail("invalid URL reached DNS"))
    with pytest.raises(SSRFBlockedError):
        outbound.resolve_target(url)


def test_pinned_tls_connection_preserves_original_host_and_sni(tmp_path):
    """用本地证书对固定地址执行真实 TLS 握手，校验 Host 与 SNI 保留原始主机名。"""
    openssl = shutil.which("openssl")
    if not openssl:
        pytest.skip("openssl is required for the isolated TLS test")
    key, cert = tmp_path / "key.pem", tmp_path / "cert.pem"
    name = "nonexistent-mirror.pin.invalid"
    subprocess.run([
        openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-subj", f"/CN={name}", "-addext", f"subjectAltName=DNS:{name}",
        "-keyout", str(key), "-out", str(cert),
    ], check=True, capture_output=True)
    observed = {}

    class Handler(BaseHTTPRequestHandler):
        """本地 TLS 测试服务器请求处理器。"""

        def do_GET(self):
            """记录 Host/路径并返回固定响应体。"""
            observed["host"] = self.headers["Host"]
            observed["path"] = self.path
            self.send_response(200)
            self.send_header("Content-Length", "3")
            self.end_headers()
            self.wfile.write(b"end")

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    context.set_servername_callback(lambda sock, hostname, ctx: observed.update(sni=hostname))
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    url = f"https://{name}:{port}/package.whl"
    target = ResolvedOutboundUrl(name, "127.0.0.1", port, url, "https")
    try:
        # 合成传输测试故意提供一次性本地地址；
        # 上面的公共解析器测试在生产中会拒绝这种地址。
        trust = ssl.create_default_context(cafile=str(cert))
        transport = outbound.PinnedTransport(target, inner=httpx.HTTPTransport(verify=trust, trust_env=False))
        with httpx.Client(transport=transport, trust_env=False) as client:
            assert client.get(url).content == b"end"
            with pytest.raises(SSRFBlockedError):
                client.get(f"https://different.pin.invalid:{port}/package.whl")
        assert observed == {"host": f"{name}:{port}", "sni": name, "path": "/package.whl"}
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
