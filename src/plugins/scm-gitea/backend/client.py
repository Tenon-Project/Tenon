"""Gitea REST API 客户端封装。

通过插件 SDK 的受控出口（egress）调用 Gitea API，统一处理 base URL
与路径校验、服务令牌注入、HTTP 状态码判定与 JSON 解析。
"""

from __future__ import annotations

import re
from hashlib import sha256
from collections.abc import Callable, Mapping
from urllib.parse import urlsplit


GITEA_EGRESS = "gitea_api"
DEFAULT_API_BASE_URL = "http://gitea:3000/api/v1"
LOCAL_DEVELOPMENT_API_BASE_URLS = frozenset(
    {
        "http://localhost:33000/api/v1",
        "http://127.0.0.1:33000/api/v1",
    }
)
ALLOWED_METHODS = frozenset({"GET", "POST", "PATCH", "PUT", "DELETE"})
_ENCODED_PATH_SEPARATOR_OR_DOT = re.compile(r"%(?:2e|2f|5c)", re.IGNORECASE)


class GiteaApiError(RuntimeError):
    """Gitea API 调用失败异常，可携带 HTTP 状态码。

    Attributes:
        status_code: 失败响应的 HTTP 状态码，未获取到时为 ``None``。
    """

    def __init__(self, message: str, *, status_code: int | None = None):
        """初始化异常并记录可选的 HTTP 状态码。

        Args:
            message: 异常描述信息。
            status_code: 关联的 HTTP 状态码，可选。
        """
        self.status_code = status_code
        super().__init__(message)


class GiteaClient:
    """Gitea REST API 客户端：负责 URL/路径校验、令牌注入与响应解析。"""

    def __init__(
        self,
        *,
        request: Callable[..., object],
        token_provider: Callable[[], str],
        base_url: str = DEFAULT_API_BASE_URL,
        timeout_seconds: int = 15,
    ):
        """初始化客户端并校验 base URL。

        Args:
            request: 底层 HTTP 请求回调（插件 SDK 受控出口）。
            token_provider: 服务令牌提供函数，返回 Gitea API token。
            base_url: Gitea API 基址，默认生产内网地址。
            timeout_seconds: 请求超时秒数，实际取值钳制在 1~30。
        """
        self._request = request
        self._token_provider = token_provider
        self._base_url = _validate_base_url(base_url)
        self._timeout_seconds = max(1, min(int(timeout_seconds), 30))
        self._resolved_token: str | None = None

    def _service_token(self) -> str:
        """惰性解析并缓存 Gitea 服务令牌。

        Returns:
            非空的服务令牌字符串。

        Raises:
            GiteaApiError: 令牌提供函数返回空值。
        """
        if self._resolved_token is None:
            token = str(self._token_provider() or "").strip()
            if not token:
                raise GiteaApiError("Gitea service token is unavailable")
            self._resolved_token = token
        return self._resolved_token

    def immutable_tree_cache_scope(self) -> tuple[str, str]:
        """Namespace immutable Git metadata by endpoint and current service identity."""
        return self._base_url, sha256(self._service_token().encode("utf-8")).hexdigest()

    def request(self, method: str, path: str, *, json: object = None, params: Mapping | None = None):
        """发起一次 Gitea API 请求并解析 JSON 响应。

        Args:
            method: HTTP 方法，须在 ``ALLOWED_METHODS`` 内（大小写不敏感）。
            path: Gitea API 相对路径，须以单个 ``/`` 开头且已规范化。
            json: 请求体 JSON 数据，``None`` 表示不带请求体。
            params: 查询参数字典，空或 ``None`` 时省略。

        Returns:
            响应 JSON 解析结果；204 无内容响应返回 ``None``。

        Raises:
            ValueError: HTTP 方法不受支持或路径不合法。
            GiteaApiError: 响应状态码不在 2xx 范围、响应缺少状态码
                或响应体不是合法 JSON。
        """
        normalized_method = str(method or "").upper()
        if normalized_method not in ALLOWED_METHODS:
            raise ValueError("method is not allowed")
        normalized_path = _validate_relative_api_path(path)
        token = self._service_token()

        kwargs = {
            "egress": GITEA_EGRESS,
            "headers": {
                "Authorization": f"token {token}",
                "Accept": "application/json",
            },
            "timeout": self._timeout_seconds,
        }
        if json is not None:
            kwargs["json"] = json
        if params:
            kwargs["params"] = dict(params)
        response = self._request(
            normalized_method,
            f"{self._base_url}{normalized_path}",
            **kwargs,
        )
        status_code = _status_code(response)
        if status_code < 200 or status_code >= 300:
            raise GiteaApiError(
                f"Gitea API request failed: HTTP {status_code}",
                status_code=status_code,
            )
        if status_code == 204:
            return None
        try:
            return response.json()
        except Exception as exc:
            raise GiteaApiError("Gitea API returned invalid JSON") from exc

    def get_optional(self, path: str):
        """发起 GET 请求，资源不存在（404）时返回 ``None`` 而非抛错。

        Args:
            path: Gitea API 相对路径。

        Returns:
            响应 JSON；当响应为 404 时返回 ``None``。

        Raises:
            GiteaApiError: 除 404 以外的请求失败。
        """
        try:
            return self.request("GET", path)
        except GiteaApiError as exc:
            if exc.status_code == 404:
                return None
            raise


def _validate_base_url(value: object) -> str:
    """校验 Gitea API base URL。

    生产环境必须使用 ``http://gitea:3000/api/v1``（Docker 内部网络）。
    本地开发环境允许 loopback HTTP（如 ``http://127.0.0.1:33000/api/v1``）。

    Args:
        value: 待校验的 base URL 原始值。

    Returns:
        去除尾部斜杠后的合法 base URL。

    Raises:
        ValueError: 协议、路径、认证信息或主机端口不合法。
    """
    raw = str(value or "").rstrip("/")
    parsed = urlsplit(raw)
    if parsed.scheme != "http" or parsed.path.rstrip("/") != "/api/v1":
        raise ValueError("base_url must be http://gitea:3000/api/v1")
    if parsed.query or parsed.fragment or parsed.username or parsed.password:
        raise ValueError("base_url must be http://gitea:3000/api/v1")
    if parsed.hostname == "gitea" and parsed.port == 3000:
        return "http://gitea:3000/api/v1"
    if raw in LOCAL_DEVELOPMENT_API_BASE_URLS:
        return raw
    raise ValueError("base_url must be http://gitea:3000/api/v1")


def _validate_relative_api_path(value: object) -> str:
    """校验 Gitea API 相对路径，防止绝对 URL、查询串与路径穿越。

    Args:
        value: 待校验的路径原始值。

    Returns:
        已通过校验的规范化相对路径。

    Raises:
        ValueError: 路径不以单个 ``/`` 开头、包含 scheme/netloc/query/
        fragment、反斜杠、编码的分隔符或点号，或含空路径段。
    """
    path = str(value or "")
    parsed = urlsplit(path)
    if (
        not path.startswith("/")
        or path.startswith("//")
        or parsed.scheme
        or parsed.netloc
        or parsed.query
        or parsed.fragment
        or "\\" in path
        or _ENCODED_PATH_SEPARATOR_OR_DOT.search(path)
    ):
        raise ValueError("path must be a relative Gitea API path")
    segments = path.split("/")[1:]
    if not segments or any(segment in {"", ".", ".."} for segment in segments):
        raise ValueError("path must be a normalized Gitea API path")
    return path


def _status_code(response: object) -> int:
    """从响应对象提取整型 HTTP 状态码。

    Args:
        response: 底层 HTTP 响应对象，需具备 ``status_code`` 属性。

    Returns:
        整型状态码。

    Raises:
        GiteaApiError: 响应缺少状态码或状态码无法转为整数。
    """
    try:
        return int(response.status_code)
    except (TypeError, ValueError, AttributeError) as exc:
        raise GiteaApiError("Gitea API response has no status code") from exc


__all__ = [
    "ALLOWED_METHODS",
    "DEFAULT_API_BASE_URL",
    "GITEA_EGRESS",
    "GiteaApiError",
    "GiteaClient",
]
