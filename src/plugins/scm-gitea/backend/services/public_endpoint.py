from __future__ import annotations

import re
import uuid
from dataclasses import dataclass
from urllib.parse import urlsplit

from .external_url import normalized_origin, require_public_url_scheme


GITEA_PUBLIC_URL_STYLE_SUBDOMAIN = "subdomain"
GITEA_PUBLIC_URL_STYLE_BASE_PATH = "base_path"
GITEA_PUBLIC_URL_STYLE_VALUES = frozenset(
    {GITEA_PUBLIC_URL_STYLE_SUBDOMAIN, GITEA_PUBLIC_URL_STYLE_BASE_PATH}
)
GITEA_PUBLIC_URL_STYLE_SETTING_KEY = "public_url_style"
GITEA_PUBLIC_BASE_PATH_SETTING_KEY = "public_base_path"
DEFAULT_GITEA_PUBLIC_BASE_PATH = "/plugins/gitea"
GITEA_ROUTE_SEGMENT = "gitea"
_PATH = re.compile(r"/[A-Za-z0-9._~-]+(?:/[A-Za-z0-9._~-]+)*")


def _canonical_project_id(value: object) -> str:
    text = str(value or "")
    try:
        normalized = str(uuid.UUID(text))
    except (AttributeError, TypeError, ValueError) as error:
        raise ValueError("project_id must be a UUID") from error
    if normalized != text:
        raise ValueError("project_id must use canonical UUID form")
    return normalized


def _base_path(value: object) -> str:
    text = str(value or "").strip()
    if not _PATH.fullmatch(text) or text.endswith("/") or "//" in text:
        raise ValueError("Gitea public base path is invalid")
    return text


def _git_path_segment(value: object) -> str:
    if type(value) is not str or not re.fullmatch(r"[A-Za-z0-9._-]{1,100}", value) or value in {".", ".."}:
        raise ValueError("Gitea clone path is invalid")
    return value


def deployment_gitea_public_base_path(value: object = "") -> str:
    """返回管理员配置或默认的 Gitea 对外挂载路径。

    插件运行在沙箱内，读取进程环境变量会被宿主拒绝，因此部署挂载路径只能
    由管理员配置传入；未配置时使用默认值。

    Args:
        value: 管理员配置的对外基址（可含路径）。

    Returns:
        规范化后的基址路径。
    """
    configured = str(value or "").strip()
    if configured:
        return _base_path(configured)
    return _base_path(DEFAULT_GITEA_PUBLIC_BASE_PATH)


def _origin(value: object) -> str:
    parsed = urlsplit(str(value or ""))
    if (
        not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or parsed.path not in {"", "/"}
    ):
        raise ValueError("Gitea public URL must be an origin")
    require_public_url_scheme(parsed, field="Gitea public URL")
    return normalized_origin(parsed)


@dataclass(frozen=True)
class GiteaPublicEndpoint:
    """Generate the administrator-selected Gitea project entry URL."""

    public_url: str
    url_style: str = GITEA_PUBLIC_URL_STYLE_BASE_PATH
    base_path: str = DEFAULT_GITEA_PUBLIC_BASE_PATH

    def __post_init__(self) -> None:
        if self.url_style not in GITEA_PUBLIC_URL_STYLE_VALUES:
            raise ValueError("Gitea public URL style is invalid")
        _origin(self.public_url)
        _base_path(self.base_path)

    @property
    def origin(self) -> str:
        return _origin(self.public_url)

    @property
    def normalized_base_path(self) -> str:
        return _base_path(self.base_path)

    def path_for(self, project_id: object | None = None) -> str:
        if self.url_style == GITEA_PUBLIC_URL_STYLE_SUBDOMAIN:
            if project_id is not None:
                _canonical_project_id(project_id)
            return "/"
        if project_id is None:
            return self.normalized_base_path
        return (
            f"{self.normalized_base_path}/{_canonical_project_id(project_id)}"
            f"/{GITEA_ROUTE_SEGMENT}"
        )

    def url_for(self, project_id: object | None = None) -> str:
        return f"{self.origin}{self.path_for(project_id)}"

    def clone_url_for(
        self, project_id: object, organization: object, repository: object
    ) -> str:
        return f"{self.repository_url_for(project_id, organization, repository)}.git"

    def repository_url_for(
        self, project_id: object, organization: object, repository: object
    ) -> str:
        return f"{self.organization_url_for(project_id, organization)}/{_git_path_segment(repository)}"

    def organization_url_for(self, project_id: object, organization: object) -> str:
        organization_name = _git_path_segment(organization)
        path = self.path_for(project_id)
        prefix = self.origin if path == "/" else f"{self.origin}{path}"
        return f"{prefix}/{organization_name}"


__all__ = [
    "DEFAULT_GITEA_PUBLIC_BASE_PATH",
    "deployment_gitea_public_base_path",
    "GITEA_PUBLIC_BASE_PATH_SETTING_KEY",
    "GITEA_PUBLIC_URL_STYLE_BASE_PATH",
    "GITEA_PUBLIC_URL_STYLE_SETTING_KEY",
    "GITEA_PUBLIC_URL_STYLE_SUBDOMAIN",
    "GITEA_PUBLIC_URL_STYLE_VALUES",
    "GiteaPublicEndpoint",
]
