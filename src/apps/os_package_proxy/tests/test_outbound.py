"""使用本地网络协议夹具验证代理认证、数字目标和 TLS 连接语义。"""
import base64
import contextlib
import http.server
import pathlib
import selectors
import shutil
import socket
import socketserver
import ssl
import subprocess
import threading

import pytest
from src.apps.core.outbound import proxy
from src.apps.core.validation.network_rules import ResolvedOutboundHost, ResolvedOutboundUrl
from src.apps.core.outbound.credentials import encrypt_pair, decrypt_pair


def test_secrets_are_not_echoed() -> None:
    creds = ("operator","isolated-test-passphrase")
    sealed = encrypt_pair("test_os_repo_proxy",creds)
    assert creds[1] not in sealed
    assert decrypt_pair("test_os_repo_proxy",sealed)==creds
    assert creds[1] not in repr(proxy.ProxyRoute("https://relay.example",creds))
    with pytest.raises(ValueError):
        proxy.proxy_endpoint("https://operator:pwd@relay.example")


@contextlib.contextmanager
def serving(server):
    """只监听回环，测试结束释放端口和线程。"""
    with server:
        thread = threading.Thread(target=server.serve_forever,daemon=True)
        thread.start()
        try:
            yield server.server_address[1]
        finally:
            server.shutdown()
            thread.join(3)


def copy_duplex(left: socket.socket, right: socket.socket) -> None:
    """夹具内连接两个固定回环流；不接受外部目标。"""
    with selectors.DefaultSelector() as sel:
        sel.register(left, selectors.EVENT_READ,right)
        sel.register(right, selectors.EVENT_READ,left)
        while events:=sel.select(3):
            for key,_ in events:
                chunk=key.fileobj.recv(65536)
                if not chunk:
                    return
                key.data.sendall(chunk)


@pytest.mark.parametrize("scheme",["http","https","socks5","socks5h"])
@pytest.mark.parametrize("remote_dns",[False,True])
def test_connect_auth_tls_and_pinned_host(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch,scheme: str,remote_dns: bool) -> None:
    """真实 CONNECT、内层证书和 HTTP Host 都绑定到各自的对象。"""
    openssl = shutil.which("openssl")
    assert openssl, "TLS 验收需要 openssl"
    cert,key=tmp_path/"cert",tmp_path/"key"
    subprocess.run([openssl,"req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=origin.example",
                    "-addext","subjectAltName=DNS:origin.example,DNS:relay.example","-keyout",str(key),"-out",str(cert)],check=True,capture_output=True)
    seen=[]
    class Origin(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append((self.headers["Host"],self.headers.get("Proxy-Authorization")))
            self.send_response(200);self.send_header("Content-Length","5");self.end_headers();self.wfile.write(b"index")
        def log_message(self,*args):
            pass
    origin=http.server.ThreadingHTTPServer(("127.0.0.1",0),Origin)
    tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);tls.load_cert_chain(cert,key)
    origin.socket=tls.wrap_socket(origin.socket,server_side=True)
    with serving(origin) as port:
        destination = "origin.example" if remote_dns else "127.0.0.1"
        class Connect(socketserver.StreamRequestHandler):
            def handle(self):
                line=self.rfile.readline(2048).strip()
                headers=http.client.parse_headers(self.rfile)
                seen.append((line, headers["Proxy-Authorization"]))
                if line!=f"CONNECT {destination}:{port} HTTP/1.1".encode():
                    return
                with socket.create_connection(("127.0.0.1",port),timeout=2) as peer:
                    self.wfile.write(b"HTTP/1.1 200 OK\r\n\r\n")
                    copy_duplex(self.connection,peer)
        class FixedSocks(socketserver.StreamRequestHandler):
            # Protocol fixture, not a forward proxy: the sole possible destination
            # is our already-open, fixed ephemeral loopback TLS origin.
            def handle(self):
                inp=self.rfile;out=self.wfile
                if inp.read(1)!=bytes([5]):return
                count=inp.read(1)
                if not count or 2 not in inp.read(count[0]):return
                out.write(bytes([5,2]))
                if inp.read(1)!=bytes([1]):return
                n=inp.read(1)
                if not n or inp.read(n[0])!=b"proxy":return
                n=inp.read(1)
                if not n or inp.read(n[0])!=b"example":return
                out.write(bytes([1,0]))
                if inp.read(3)!=bytes([5,1,0]):return
                at=inp.read(1)
                if at==bytes([1]):host=socket.inet_ntoa(inp.read(4))
                elif at==bytes([3]):host=inp.read(inp.read(1)[0]).decode("ascii")
                else:return
                dest=int.from_bytes(inp.read(2),"big")
                if (host,dest)!=(destination,port):return
                seen.append(("dns_socks" if remote_dns else "numeric_socks",dest))
                with socket.create_connection(("127.0.0.1",port),timeout=2) as peer:
                    out.write(bytes([5,0,0,1,127,0,0,1,0,1]))
                    copy_duplex(self.connection,peer)
        relay=socketserver.ThreadingTCPServer(("127.0.0.1",0),FixedSocks if scheme.startswith("socks") else Connect)
        if scheme=="https":relay.socket=tls.wrap_socket(relay.socket,server_side=True)
        with serving(relay) as proxy_port:
            monkeypatch.setattr(proxy.ProxyRoute,"resolve",lambda _:(scheme,ResolvedOutboundHost("relay.example","127.0.0.1",proxy_port)))
            target=ResolvedOutboundUrl("origin.example","127.0.0.1",port,f"https://origin.example:{port}/index","https")
            route=proxy.ProxyRoute(scheme+"://relay.example",("proxy","example"))
            import httpx
            transport=proxy.TunnelTransport(proxy.ProxyDnsTarget(target.host,port) if remote_dns else target,route,tls=ssl.create_default_context(cafile=str(cert)))
            with httpx.Client(transport=transport,trust_env=False,timeout=3) as client:
                assert client.get(target.url).content==b"index"
    first=(("dns_socks" if remote_dns else "numeric_socks"),port) if scheme.startswith("socks") else (f"CONNECT {destination}:{port} HTTP/1.1".encode(),"Basic "+base64.b64encode(b"proxy:example").decode())
    assert seen == [first,
                    (f"origin.example:{port}",None)]
