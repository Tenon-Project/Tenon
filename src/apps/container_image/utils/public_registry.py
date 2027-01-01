import re
from urllib.parse import quote, urlsplit, urljoin

import requests
from src.apps.container_image.utils.hub_proxy import HUB_REGISTRY, HUB_AUTH_HOST, HubProxySession, official_hub_url
from src.apps.core.outbound.proxy import ProxyRoute

from src.apps.container_image.utils.registry_storage import registry_blob_object
from src.apps.core.validation.network_rules import (
    SSRFBlockedError,
    assert_outbound_host,
    assert_outbound_url,
)
from src.util.s3Utils import file_exists_in_s3, upload_stream_to_s3


MANIFEST_ACCEPT = ", ".join([
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.docker.distribution.manifest.v2+json",
])

REFERENCE_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._:/@-]{0,511}$")


class RegistryImportError(RuntimeError):
    """公网镜像仓库导入异常，携带国际化消息键和参数。"""

    def __init__(self, message: str, msg_key: str = "api.containerImage.importFailed", msg_params: dict | None = None):
        """初始化导入异常。

        Args:
            message: 错误详情文本。
            msg_key: 国际化消息键。
            msg_params: 国际化消息模板参数。
        """
        super().__init__(message)
        self.msg_key = msg_key
        self.msg_params = msg_params or {}


def parse_image_reference(reference: str, *, hub_proxy: bool = False) -> dict:
    """解析公网容器镜像引用并执行出站安全校验。

    Args:
        reference: 原始镜像引用字符串（如 ``nginx:latest`` 或 ``host/repo@sha256:...``）。

    Returns:
        包含 ``registry``、``repository``、``tag``、``digest`` 和 ``reference`` 的字典。

    Raises:
        RegistryImportError: 镜像引用格式非法、缺少仓库或主机存在 SSRF 风险。
    """
    reference = (reference or "").strip()
    if not reference or "://" in reference or not REFERENCE_RE.match(reference):
        raise RegistryImportError("镜像引用格式不正确", "api.containerImage.sourceReferenceInvalid")

    digest = ""
    if "@" in reference:
        reference, digest = reference.rsplit("@", 1)

    tag = "latest"
    last_slash = reference.rfind("/")
    last_colon = reference.rfind(":")
    if last_colon > last_slash:
        tag = reference[last_colon + 1:]
        reference = reference[:last_colon]

    parts = reference.split("/")
    first = parts[0]
    if "." in first or ":" in first or first == "localhost":
        registry = first
        repository = "/".join(parts[1:])
    else:
        registry = "registry-1.docker.io"
        repository = reference

    if registry in ("docker.io", "index.docker.io"):
        registry = "registry-1.docker.io"
    if registry == "registry-1.docker.io" and "/" not in repository:
        repository = f"library/{repository}"

    if not repository:
        raise RegistryImportError("镜像仓库不能为空", "api.containerImage.sourceRepositoryRequired")

    try:
        # 只有固定的官方 Hub 域名走专用代理时，才让代理解析 DNS。
        if not (hub_proxy and registry == HUB_REGISTRY):
            assert_outbound_host(registry.split(":")[0])
    except SSRFBlockedError as exc:
        raise RegistryImportError(str(exc), "api.containerImage.sourceReferenceInvalid") from exc

    return {
        "registry": registry,
        "repository": repository,
        "tag": tag,
        "digest": digest,
        "reference": digest or tag,
    }


def _parse_www_authenticate(header: str) -> dict:
    """解析 Docker Registry 返回的 ``WWW-Authenticate`` 响应头。

    Args:
        header: ``WWW-Authenticate`` 头内容。

    Returns:
        包含认证方案及参数键值对的字典。
    """
    if not header:
        return {}
    scheme, _, params = header.partition(" ")
    parsed = {"scheme": scheme}
    current = []
    in_quote = False
    pairs = []
    for char in params:
        if char == '"':
            in_quote = not in_quote
        if char == "," and not in_quote:
            pairs.append("".join(current).strip())
            current = []
            continue
        current.append(char)
    if current:
        pairs.append("".join(current).strip())
    for pair in pairs:
        key, _, value = pair.partition("=")
        if key:
            parsed[key.strip()] = value.strip().strip('"')
    return parsed


class PublicRegistryClient:
    """Docker Registry v2 API 客户端，支持匿名和认证访问。

    当提供 username/password 时，在 Bearer token 认证流程中携带 Basic Auth，
    使 Docker Hub 等仓库的认证拉取生效（提升速率限制、访问私有仓库）。
    """

    def __init__(self, registry: str, repository: str, *, username: str = "", password: str = "", proxy_route: ProxyRoute | None = None):
        """初始化公网镜像仓库客户端。

        Args:
            registry: 仓库主机地址。
            repository: 仓库路径名。
            username: 可选认证用户名。
            password: 可选认证密码。
        """
        self.registry = registry
        self.repository = repository
        self.base_url = f"https://{registry}"
        if proxy_route and registry != HUB_REGISTRY:
            raise ValueError("Docker Hub 专用代理不能用于其他仓库")
        self.proxy_route = proxy_route
        self.session = HubProxySession(proxy_route) if proxy_route else requests.Session()
        self.token = None
        self.username = username
        self.password = password

    def clone(self):
        """克隆当前客户端以供并发工作线程独立使用连接会话。

        Returns:
            共享认证配置与缓存 token 的新 ``PublicRegistryClient`` 实例。
        """
        client = PublicRegistryClient(self.registry, self.repository, username=self.username, password=self.password, proxy_route=self.proxy_route)
        client.token = self.token
        return client

    def _headers(self, accept: str | None = None) -> dict:
        """构建请求头，按需附加 ``Accept`` 和 Bearer Token。

        Args:
            accept: 可选 ``Accept`` 媒体类型头。

        Returns:
            HTTP 请求头字典。
        """
        headers = {}
        if accept:
            headers["Accept"] = accept
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        return headers

    def _request(self, method: str, path: str, *, accept: str | None = None, stream: bool = False):
        """向公网镜像仓库发起 HTTP 请求（禁用自动重定向，手动校验重定向目标）。

        Args:
            method: HTTP 方法。
            path: 请求路径。
            accept: Accept 头。
            stream: 是否以流方式读取响应。

        Returns:
            HTTP 响应对象。

        Raises:
            RegistryImportError: 请求失败或重定向目标不安全时抛出。
        """
        url = f"{self.base_url}{path}"
        response = self.session.request(
            method,
            url,
            headers=self._headers(accept),
            stream=stream,
            timeout=(10, 120),
            allow_redirects=False,
        )
        if response.status_code == 401:
            try:
                self._authorize(response.headers.get("WWW-Authenticate", ""))
            finally:
                response.close()
            response = self.session.request(
                method,
                url,
                headers=self._headers(accept),
                stream=stream,
                timeout=(10, 120),
                allow_redirects=False,
            )
        # Docker Hub 的 Blob 通常 307 到官方 CDN；显式跟随并移除 Registry Bearer。
        if self.registry == HUB_REGISTRY and "/blobs/" in path:
            for _ in range(4):
                if not 300 <= response.status_code < 400:
                    break
                redirect_url = urljoin(url, response.headers.get("Location", ""))
                response.close()
                try:
                    host = official_hub_url(redirect_url, blob=True)
                    if host == HUB_AUTH_HOST:
                        raise ValueError("Blob 不得跳转到认证服务")
                    if not self.proxy_route:
                        assert_outbound_url(redirect_url)
                except (ValueError, SSRFBlockedError) as exc:
                    raise RegistryImportError("Docker Hub Blob 跳转地址不安全", "api.containerImage.redirectBlocked") from exc
                url = redirect_url
                response = self.session.request(method, url, headers={}, stream=stream, timeout=(10, 120), allow_redirects=False,
                                                **({"blob": True} if self.proxy_route else {}))
            if 300 <= response.status_code < 400:
                response.close()
                raise RegistryImportError("Docker Hub Blob 跳转次数超限", "api.containerImage.redirectBlocked")
        elif 300 <= response.status_code < 400 and "Location" in response.headers:
            redirect_url = response.headers["Location"]
            try:
                assert_outbound_url(redirect_url)
            except SSRFBlockedError:
                raise RegistryImportError("重定向目标地址不安全", "api.containerImage.redirectBlocked")
        if response.status_code >= 400:
            body = response.text[:200] if not stream else ""
            response.close()
            raise RegistryImportError(
                f"公网镜像仓库请求失败: {response.status_code} {body}",
                "api.containerImage.publicRegistryRequestFailed",
                {"status": response.status_code, "detail": body},
            )
        return response

    def _authorize(self, header: str):
        """处理公网镜像仓库的 Bearer Token 鉴权流程。

        当配置了 username/password 时，在请求 token 时携带 Basic Auth，
        使 Docker Hub 等仓库的认证拉取生效。

        Args:
            header: WWW-Authenticate 响应头。

        Raises:
            RegistryImportError: 鉴权信息不完整或 realm 地址不安全时抛出。
        """
        challenge = _parse_www_authenticate(header)
        realm = challenge.get("realm")
        if not realm:
            raise RegistryImportError("公网镜像仓库鉴权信息不完整", "api.containerImage.publicRegistryAuthInvalid")
        try:
            if self.registry == HUB_REGISTRY and official_hub_url(realm) != HUB_AUTH_HOST:
                raise ValueError("Docker Hub Token 服务非官方地址")
            if not self.proxy_route:
                assert_outbound_url(realm)
        except (ValueError, SSRFBlockedError) as exc:
            raise RegistryImportError(f"鉴权 realm 地址不安全: {exc}", "api.containerImage.authRealmBlocked") from exc
        params = {
            "service": challenge.get("service", ""),
            "scope": challenge.get("scope") or f"repository:{self.repository}:pull",
        }
        auth = (self.username, self.password) if self.username and self.password else None
        response = self.session.get(realm, params={k: v for k, v in params.items() if v}, auth=auth, timeout=(10, 60),
                                    allow_redirects=self.registry != HUB_REGISTRY)
        if response.status_code >= 400:
            raise RegistryImportError(
                f"公网镜像仓库Token获取失败: {response.status_code}",
                "api.containerImage.publicRegistryTokenFailed",
                {"status": response.status_code},
            )
        data = response.json()
        self.token = data.get("token") or data.get("access_token")
        if not self.token:
            raise RegistryImportError("公网镜像仓库Token为空", "api.containerImage.publicRegistryTokenEmpty")

    def get_manifest(self, reference: str) -> tuple[bytes, str, str]:
        """拉取指定标签或摘要对应的 Manifest。

        Args:
            reference: 镜像标签或摘要。

        Returns:
            ``(manifest_bytes, media_type, docker_content_digest)`` 三元组。
        """
        path = f"/v2/{quote(self.repository, safe='/')}/manifests/{quote(reference, safe=':@')}"
        response = self._request("GET", path, accept=MANIFEST_ACCEPT)
        data = response.content
        media_type = response.headers.get("Content-Type", "").split(";")[0]
        digest = response.headers.get("Docker-Content-Digest", "")
        response.close()
        return data, media_type, digest

    def copy_blob_to_s3(self, digest: str) -> tuple[str, int]:
        """将远端仓库中的 Blob 流式写入 S3 对象存储。

        Args:
            digest: 目标 Blob 摘要。

        Returns:
            ``(object_name, size)`` 二元组；对象已存在时大小返回 ``-1``。

        Raises:
            RegistryImportError: 写入 S3 失败时抛出。
        """
        object_name = registry_blob_object(digest)
        if file_exists_in_s3(object_name):
            return object_name, -1
        path = f"/v2/{quote(self.repository, safe='/')}/blobs/{quote(digest, safe=':')}"
        response = self._request("GET", path, stream=True)
        length = int(response.headers.get("Content-Length") or -1)
        content_type = response.headers.get("Content-Type") or "application/octet-stream"
        raw = response.raw
        if not self.proxy_route:
            raw.decode_content = True
        try:
            ok = upload_stream_to_s3(raw, object_name, length=length, content_type=content_type)
        finally:
            response.close()
        if not ok:
            raise RegistryImportError(
                f"Blob写入S3存储失败: {digest}",
                "api.containerImage.publicRegistryBlobSaveFailed",
                {"digest": digest},
            )
        return object_name, max(length, 0)


def default_target_from_source(reference: str, *, hub_proxy: bool = False) -> tuple[str, str]:
    """根据源镜像引用推导本地仓库中的默认目标仓库与标签。

    Args:
        reference: 公网源镜像引用。

    Returns:
        ``(repository, tag)`` 二元组。
    """
    parsed = parse_image_reference(reference, hub_proxy=hub_proxy)
    repository = parsed["repository"]
    if parsed["registry"] != "registry-1.docker.io":
        host = urlsplit(f"//{parsed['registry']}").netloc.replace(":", "_")
        repository = f"{host}/{repository}"
    return repository, parsed["tag"]
