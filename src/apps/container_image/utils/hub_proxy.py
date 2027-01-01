"""Docker Hub 独立出站代理。只允许官方认证、仓库和镜像内容域名。"""
from __future__ import annotations

import io
import re
from urllib.parse import urlsplit

import httpx
import requests

from src.apps.core.outbound.credentials import decrypt_pair
from src.apps.core.outbound.proxy import ProxyDnsTarget, ProxyRoute, TunnelTransport

HUB_REGISTRY = "registry-1.docker.io"
HUB_ALIASES = {"docker.io", "index.docker.io", HUB_REGISTRY}
HUB_AUTH_HOST = "auth.docker.io"
HUB_AUTH_URL = f"https://{HUB_AUTH_HOST}/token"
HUB_PROXY_SECRET_DOMAIN = "docker_hub_proxy_credential"
HUB_BLOB_HOSTS = {"production.cloudfront.docker.com", "production.cloudflare.docker.com"}
_R2_BLOB_HOST = re.compile(r"docker-images-prod\.[a-f0-9]{32}\.r2\.cloudflarestorage\.com\Z")


def default_hub_account():
    """获取默认全局 Hub 账户；未启用认证时代理也可独立使用。"""
    from src.apps.container_image.models import DockerRegistryAccount
    return DockerRegistryAccount.objects.filter(is_default=True, registry_url="docker.io", scope="global").first()


def registry_account_matches(registry: str, account) -> bool:
    """只有目标仓库与全局账户一致才可使用其秘密。"""
    if not account or account.scope != "global":
        return False
    value = account.registry_url.lower().strip().rstrip("/")
    if value.startswith(("http://", "https://")):
        value = urlsplit(value).netloc
    normalized = HUB_REGISTRY if value in HUB_ALIASES else value
    return normalized == registry.lower()


def hub_proxy_route(account) -> ProxyRoute | None:
    """部署默认账户的专属代理，不向其他仓库或节点下发。"""
    if not account or not account.proxy_url:
        return None
    if not account.is_default or account.registry_url != "docker.io" or account.scope != "global":
        raise ValueError("仅默认 Docker Hub 全局账户可配置专用代理")
    credentials = decrypt_pair(HUB_PROXY_SECRET_DOMAIN, account.encrypted_proxy_credentials) if account.encrypted_proxy_credentials else None
    return ProxyRoute(account.proxy_url, credentials)


def official_hub_url(url: str, *, blob: bool = False) -> str:
    """校验固定官方 HTTPS 主机，不允许本机 DNS 污染参与代理 CONNECT。"""
    if not isinstance(url, str) or any(ord(c) <= 32 or ord(c) == 127 for c in url):
        raise ValueError("Docker Hub 出站地址无效")
    p = urlsplit(url)
    host = p.hostname or ""
    if p.scheme != "https" or p.port not in (None, 443) or p.username is not None or p.password is not None or p.fragment:
        raise ValueError("Docker Hub 仅允许官方 HTTPS 出站地址")
    if host == HUB_REGISTRY:
        return host
    if host == HUB_AUTH_HOST and p.path == "/token":
        return host
    if blob and (host in HUB_BLOB_HOSTS or _R2_BLOB_HOST.fullmatch(host)):
        return host
    raise ValueError("Docker Hub 出站目的地不在官方允许列表")


class _BodyReader(io.RawIOBase):
    """将 httpx 流式块适配为 S3 SDK 所需的可读二进制文件。"""

    def __init__(self, response: httpx.Response):
        self.chunks = iter(response.iter_bytes())
        self.pending = b""

    def readable(self):
        return True

    def readinto(self, buffer):
        if not buffer:
            return 0
        while not self.pending:
            self.pending = next(self.chunks, b"")
            if not self.pending:
                return 0
        n = min(len(buffer), len(self.pending))
        buffer[:n] = self.pending[:n]
        self.pending = self.pending[n:]
        return n


class HubProxyResponse:
    """保留现有 Registry 客户端所需的响应接口并管理流式连接。"""

    def __init__(self, response: httpx.Response, client: httpx.Client, stream: bool):
        self.response = response
        self.client = client
        self.status_code = response.status_code
        self.headers = response.headers
        self.raw = io.BufferedReader(_BodyReader(response)) if stream else None

    @property
    def content(self):
        return self.response.content

    @property
    def text(self):
        return self.response.text

    def json(self):
        return self.response.json()

    def close(self):
        try:
            if self.raw:
                self.raw.close()
            self.response.close()
        finally:
            self.client.close()


class HubProxySession:
    """与现有 requests 调用形状兼容的官方 Hub 专用传输，不使用环境代理。"""

    def __init__(self, route: ProxyRoute):
        self.route = route

    def get(self, url, **kwargs):
        return self.request("GET", url, **kwargs)

    def request(self, method, url, *, headers=None, params=None, auth=None, stream=False, timeout=(5, 10), allow_redirects=False, blob=False):
        if allow_redirects or method not in {"GET", "HEAD"}:
            raise ValueError("Docker Hub 专用代理不允许自动跳转或写操作")
        host = official_hub_url(url, blob=blob)
        clean_headers = httpx.Headers(headers or {})
        if auth and (host != HUB_AUTH_HOST or urlsplit(url).path != "/token"):
            raise ValueError("Docker Hub 凭证只能发送给官方 Token 服务")
        if host != HUB_REGISTRY:
            clean_headers.pop("Authorization", None)
        clean_headers.pop("Proxy-Authorization", None)
        clean_headers.pop("Cookie", None)
        client = None
        try:
            connect, read = timeout if isinstance(timeout, tuple) else (timeout, timeout)
            client = httpx.Client(transport=TunnelTransport(ProxyDnsTarget(host), self.route),
                                  timeout=httpx.Timeout(read, connect=connect), follow_redirects=False, trust_env=False)
            request = client.build_request(method, url, headers=clean_headers, params=params)
            response = client.send(request, auth=auth, stream=stream)
            wrapped = HubProxyResponse(response, client, stream)
            if not stream:
                client.close()
            return wrapped
        except httpx.TimeoutException as exc:
            if client:
                client.close()
            raise requests.Timeout("Docker Hub 专用代理连接超时") from exc
        except (httpx.HTTPError, ValueError, OSError) as exc:
            if client:
                client.close()
            raise requests.ConnectionError("Docker Hub 专用代理连接失败") from exc
