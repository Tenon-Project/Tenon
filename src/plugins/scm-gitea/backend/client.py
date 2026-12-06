from __future__ import annotations

import re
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
    def __init__(self, message: str, *, status_code: int | None = None):
        self.status_code = status_code
        super().__init__(message)


class GiteaClient:
    def __init__(
        self,
        *,
        request: Callable[..., object],
        token_provider: Callable[[], str],
        base_url: str = DEFAULT_API_BASE_URL,
        timeout_seconds: int = 15,
    ):
        self._request = request
        self._token_provider = token_provider
        self._base_url = _validate_base_url(base_url)
        self._timeout_seconds = max(1, min(int(timeout_seconds), 30))
        self._resolved_token: str | None = None

    def _service_token(self) -> str:
        if self._resolved_token is None:
            token = str(self._token_provider() or "").strip()
            if not token:
                raise GiteaApiError("Gitea service token is unavailable")
            self._resolved_token = token
        return self._resolved_token

    def request(self, method: str, path: str, *, json: object = None, params: Mapping | None = None):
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
