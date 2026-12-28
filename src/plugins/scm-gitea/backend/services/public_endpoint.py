"""Gitea 对外访问端点的生成与校验。

根据管理员配置的公开 URL 风格（子域名或基路径），推导项目入口地址、
组织地址与仓库克隆地址，并统一校验 origin 与挂载路径合法性。
"""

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
    """校验并返回规范形式的 UUID 字符串。

    Args:
        value: 待校验的项目 ID 原始值。

    Returns:
        规范形式的 UUID 字符串。

    Raises:
        ValueError: 值不是合法 UUID，或未采用规范小写形式。
    """
    text = str(value or "")
    try:
        normalized = str(uuid.UUID(text))
    except (AttributeError, TypeError, ValueError) as error:
        raise ValueError("project_id must be a UUID") from error
    if normalized != text:
        raise ValueError("project_id must use canonical UUID form")
    return normalized


def _base_path(value: object) -> str:
    """校验并返回 Gitea 对外挂载基路径。

    Args:
        value: 待校验的基路径原始值。

    Returns:
        去除首尾空白后的合法基路径。

    Raises:
        ValueError: 路径不符合允许字符集、以 ``/`` 结尾或含连续斜杠。
    """
    text = str(value or "").strip()
    if not _PATH.fullmatch(text) or text.endswith("/") or "//" in text:
        raise ValueError("Gitea public base path is invalid")
    return text


def _git_path_segment(value: object) -> str:
    """校验 Git 路径片段（组织名或仓库名）。

    Args:
        value: 待校验的路径片段。

    Returns:
        合法的 Git 路径片段。

    Raises:
        ValueError: 值不是字符串、长度超限、含非法字符或为 ``.``/``..``。
    """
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
    """把原始 URL 规范化为纯 origin（不含路径、查询与凭据）。

    Args:
        value: 待解析的 URL 字符串。

    Returns:
        规范化的 origin 字符串。

    Raises:
        ValueError: URL 缺少主机名、携带凭据/查询/片段/多余路径，
            或协议不符合对外访问要求。
    """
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
    """按管理员选择的 URL 风格生成 Gitea 项目入口地址。

    Attributes:
        public_url: 管理员配置的 Gitea 对外访问基址（origin）。
        url_style: URL 风格，取 ``subdomain`` 或 ``base_path``。
        base_path: 基路径风格下的挂载路径。
    """

    public_url: str
    url_style: str = GITEA_PUBLIC_URL_STYLE_BASE_PATH
    base_path: str = DEFAULT_GITEA_PUBLIC_BASE_PATH

    def __post_init__(self) -> None:
        """构造后校验 URL 风格、origin 与基路径的合法性。

        Raises:
            ValueError: URL 风格不在允许集合内，或 origin/基路径非法。
        """
        if self.url_style not in GITEA_PUBLIC_URL_STYLE_VALUES:
            raise ValueError("Gitea public URL style is invalid")
        _origin(self.public_url)
        _base_path(self.base_path)

    @property
    def origin(self) -> str:
        """返回规范化的公开访问 origin。"""
        return _origin(self.public_url)

    @property
    def normalized_base_path(self) -> str:
        """返回规范化后的挂载基路径。"""
        return _base_path(self.base_path)

    def path_for(self, project_id: object | None = None) -> str:
        """返回指定项目（或站点根）的访问路径。

        Args:
            project_id: 项目 UUID，``None`` 表示站点根路径。

        Returns:
            子域名风格下返回 ``/``；基路径风格下返回含项目段的完整路径。

        Raises:
            ValueError: project_id 不是规范 UUID。
        """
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
        """返回指定项目（或站点根）的完整访问 URL。

        Args:
            project_id: 项目 UUID，``None`` 表示站点根。

        Returns:
            origin 与访问路径拼接后的完整 URL。
        """
        return f"{self.origin}{self.path_for(project_id)}"

    def clone_url_for(
        self, project_id: object, organization: object, repository: object
    ) -> str:
        """返回仓库的 Git 克隆地址（带 ``.git`` 后缀）。

        Args:
            project_id: 项目 UUID。
            organization: Gitea 组织名。
            repository: Gitea 仓库名。

        Returns:
            完整的仓库克隆 URL。
        """
        return f"{self.repository_url_for(project_id, organization, repository)}.git"

    def repository_url_for(
        self, project_id: object, organization: object, repository: object
    ) -> str:
        """返回仓库的 Web 访问地址。

        Args:
            project_id: 项目 UUID。
            organization: Gitea 组织名。
            repository: Gitea 仓库名。

        Returns:
            完整的仓库 Web URL。
        """
        return f"{self.organization_url_for(project_id, organization)}/{_git_path_segment(repository)}"

    def organization_url_for(self, project_id: object, organization: object) -> str:
        """返回 Gitea 组织的访问地址。

        Args:
            project_id: 项目 UUID。
            organization: Gitea 组织名。

        Returns:
            完整的组织 URL。
        """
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
