"""仓库服务。

负责 Gitea 仓库的创建与绑定、归档、克隆地址派生与自愈，
以及 SSH 域名/端口等部署设置的校验。
"""

from __future__ import annotations

from src.plugin_sdk.optional_member import read_optional_member
import re
import uuid
from collections.abc import Mapping
from urllib.parse import urlsplit

from ..serializers import repository_slug
from .external_url import normalized_origin, require_public_url_scheme
from .public_endpoint import (
    DEFAULT_GITEA_PUBLIC_BASE_PATH,
    GITEA_PUBLIC_URL_STYLE_BASE_PATH,
    GiteaPublicEndpoint,
)


# 组织名、分支名与主机名的合法字符集约束。
_ORGANIZATION = re.compile(r"^sm-p-[0-9a-f]{32}$")
_BRANCH = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,99}$")
_HOSTNAME = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")


class RepositoryService:
    """仓库服务：管理仓库绑定生命周期与克隆地址。"""

    def __init__(
        self,
        *,
        client,
        store,
        public_url: str,
        ssh_domain: str,
        ssh_port: int,
        public_url_style: str = GITEA_PUBLIC_URL_STYLE_BASE_PATH,
        public_base_path: str = DEFAULT_GITEA_PUBLIC_BASE_PATH,
    ):
        """初始化服务并校验部署设置。

        Args:
            client: Gitea API 客户端。
            store: 仓库绑定存储仓储。
            public_url: Gitea 对外访问基址。
            ssh_domain: SSH 克隆域名。
            ssh_port: SSH 克隆端口。
            public_url_style: 公开 URL 风格。
            public_base_path: 基路径风格下的挂载路径。

        Raises:
            ValueError: public_url、ssh_domain 或 ssh_port 不合法。
        """
        self._client = client
        self._store = store
        self._public_url = _public_url(public_url)
        self._public_endpoint = GiteaPublicEndpoint(
            public_url,
            url_style=public_url_style,
            base_path=public_base_path,
        )
        self._ssh_domain = validate_ssh_domain(ssh_domain)
        self._ssh_port = _ssh_port(ssh_port)

    def ensure_repository(
        self,
        *,
        owner_plugin_id: str = "",
        project_id: object,
        code_repository_id: object,
        organization_name: str,
        repository_name: object,
        description: object = "",
        default_branch: object = "main",
    ) -> dict:
        """确保代码仓库在 Gitea 侧存在并落库绑定记录。

        Args:
            owner_plugin_id: 归属调用插件标识，用于归属校验。
            project_id: 项目 UUID。
            code_repository_id: 代码仓库 UUID。
            organization_name: Gitea 组织名（``sm-p-<hex>`` 形式）。
            repository_name: 仓库 slug。
            description: 仓库描述，不超过 2048 字符。
            default_branch: 默认分支名，默认 ``main``。

        Returns:
            仓库绑定记录字典（已存在且归属匹配时直接返回）。

        Raises:
            ValueError: 项目退役围栏激活、字段非法、描述过长或
                Gitea 响应与请求的组织/名称不一致。
            PermissionError: 既有绑定归属其他调用插件或其他项目。
        """
        fence = read_optional_member(self._store, lambda member: member.project_retirement_fenced, None)
        if callable(fence) and fence(str(project_id)) is True:
            raise ValueError("project repository retirement fence is active")
        existing = self._store.get_repository_binding(str(code_repository_id))
        if existing:
            if owner_plugin_id and str(existing.get("owner_plugin_id") or "") != owner_plugin_id:
                raise PermissionError("repository binding belongs to another caller")
            if str(existing.get("project_id")) != str(project_id):
                raise PermissionError("repository binding belongs to another project")
            return dict(existing)
        _uuid(code_repository_id, "code_repository_id")
        _uuid(project_id, "project_id")
        organization = _organization_name(organization_name)
        name = repository_slug(repository_name)
        branch = _branch(default_branch)
        normalized_description = str(description or "").strip()
        if len(normalized_description) > 2048:
            raise ValueError("repository description is too long")

        path = f"/repos/{organization}/{name}"
        remote = self._client.get_optional(path)
        if remote is None:
            remote = self._client.request(
                "POST",
                f"/orgs/{organization}/repos",
                json={
                    "name": name,
                    "description": normalized_description,
                    "private": True,
                    "auto_init": True,
                    "default_branch": branch,
                },
            )
        remote_id = _remote_repository_id(remote)
        remote_name = str((remote or {}).get("name") or "")
        remote_owner = str(((remote or {}).get("owner") or {}).get("login") or "")
        if remote_name != name or remote_owner != organization:
            raise ValueError("Gitea repository response does not match requested owner/name")
        https_url, ssh_url = self._derived_clone_urls(project_id, organization, name)
        return self._store.save_repository_binding({
            "owner_plugin_id": str(owner_plugin_id),
            "project_id": str(project_id),
            "code_repository_id": str(code_repository_id),
            "gitea_repository_id": remote_id,
            "organization_name": organization,
            "repository_name": name,
            "default_branch": str((remote or {}).get("default_branch") or branch),
            "https_clone_url": https_url,
            "ssh_clone_url": ssh_url,
            "state": "active",
        })

    def _derived_clone_urls(self, project_id: object, organization: str, name: str) -> tuple[str, str]:
        """按当前设置与仓库身份派生 https/ssh 克隆地址（唯一的地址推导处）。"""
        return (
            self._public_endpoint.clone_url_for(str(project_id or ""), organization, name),
            f"ssh://git@{self._ssh_domain}:{self._ssh_port}/{organization}/{name}.git",
        )

    def archive_repository(self, *, code_repository_id: object) -> dict:
        """归档 Gitea 仓库并更新绑定状态。

        Args:
            code_repository_id: 代码仓库 UUID。

        Returns:
            状态更新为 archived 的绑定记录。

        Raises:
            LookupError: 仓库绑定不可用。
            ValueError: 仓库处于删除中/已删除状态，或归档响应的
                仓库 ID 与绑定不一致。
        """
        binding = self._store.get_repository_binding(str(code_repository_id))
        if not binding:
            raise LookupError("repository binding is unavailable")
        if binding.get("state") in {"deleting", "deleted"}:
            raise ValueError("repository retirement fence is active")
        organization = _organization_name(binding.get("organization_name"))
        name = repository_slug(binding.get("repository_name"))
        remote = self._client.request(
            "PATCH",
            f"/repos/{organization}/{name}",
            json={"archived": True},
        )
        if _remote_repository_id(remote) != int(binding["gitea_repository_id"]):
            raise ValueError("Gitea archived repository id mismatch")
        updated = dict(binding)
        updated["state"] = "archived"
        return self._store.save_repository_binding(updated)

    def reconcile_clone_urls(self, binding: Mapping[str, object]) -> dict[str, object]:
        """按当前设置重算克隆地址，并自愈设置变更后遗留的快照。

        克隆地址由「部署设置 × 仓库身份」派生：``ssh_domain``、``ssh_port``、
        ``public_url`` 变更后，创建时落库的快照即过期（例如网关主机从单标签
        别名改为多标签域名）。读取前统一按当前设置重算，有差异时回写绑定行，
        保证所有消费方拿到当前可达的地址；身份字段非法时直接报错，不静默改写。
        """
        data = dict(binding)
        organization = _organization_name(data.get("organization_name"))
        name = repository_slug(data.get("repository_name"))
        project_id = str(data.get("project_id") or "")
        https_url, ssh_url = self._derived_clone_urls(project_id, organization, name)
        if data.get("https_clone_url") == https_url and data.get("ssh_clone_url") == ssh_url:
            return data
        data["https_clone_url"] = https_url
        data["ssh_clone_url"] = ssh_url
        return self._store.save_repository_binding(data)


def _remote_repository_id(payload: object) -> int:
    """从 Gitea 仓库响应中提取正整数仓库 ID。

    Args:
        payload: Gitea 仓库响应字典，须含 ``id`` 字段。

    Returns:
        正整数仓库 ID。

    Raises:
        ValueError: 响应不是字典、id 为布尔值、无法转整数或非正数。
    """
    if not isinstance(payload, dict) or isinstance(payload.get("id"), bool):
        raise ValueError("Gitea repository response id is invalid")
    try:
        value = int(payload["id"])
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError("Gitea repository response id is invalid") from exc
    if value <= 0:
        raise ValueError("Gitea repository response id is invalid")
    return value


def _uuid(value: object, field: str) -> str:
    """把原始值解析为规范 UUID 字符串。

    Args:
        value: 待解析的原始值。
        field: 用于错误提示的字段名。

    Returns:
        规范形式的 UUID 字符串。

    Raises:
        ValueError: 值无法解析为 UUID。
    """
    try:
        return str(uuid.UUID(str(value)))
    except (TypeError, ValueError, AttributeError) as exc:
        raise ValueError(f"{field} must be a UUID") from exc


def _organization_name(value: object) -> str:
    """校验 Gitea 组织名格式（``sm-p-<32 位十六进制>``）。

    Args:
        value: 待校验的组织名原始值。

    Returns:
        合法的组织名。

    Raises:
        ValueError: 组织名不符合格式。
    """
    text = str(value or "")
    if not _ORGANIZATION.fullmatch(text):
        raise ValueError("organization_name is invalid")
    return text


def _branch(value: object) -> str:
    """校验默认分支名，防路径穿越与危险序列。

    Args:
        value: 待校验的分支名原始值。

    Returns:
        合法的分支名。

    Raises:
        ValueError: 分支名含 ``..``、以 ``.``/``/`` 结尾、含 ``//``
        或 ``@{``，或不符合字符集。
    """
    text = str(value or "")
    if (
        not _BRANCH.fullmatch(text)
        or ".." in text
        or text.endswith(".")
        or text.endswith("/")
        or "//" in text
        or "@{" in text
    ):
        raise ValueError("default_branch is invalid")
    return text


def _public_url(value: object) -> str:
    """校验公开 URL 为纯 origin 并补尾部斜杠。

    Args:
        value: 待校验的 URL 原始值。

    Returns:
        以 ``/`` 结尾的规范化 origin。

    Raises:
        ValueError: URL 缺少主机名、携带凭据/查询/片段/多余路径，
            或协议不符合要求。
    """
    text = str(value or "")
    parsed = urlsplit(text)
    if (
        not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
        or parsed.path not in {"", "/"}
    ):
        raise ValueError("public_url must be an HTTPS origin or local HTTP test origin")
    require_public_url_scheme(parsed, field="public_url")
    return f"{normalized_origin(parsed)}/"


def validate_ssh_domain(value: object) -> str:
    """校验 SSH 域名格式。

    Args:
        value: 待校验的域名原始值。

    Returns:
        小写规范化的域名字符串。

    Raises:
        ValueError: 域名不符合主机名格式或含 ``..``。
    """
    text = str(value or "").strip().lower()
    if not _HOSTNAME.fullmatch(text) or ".." in text:
        raise ValueError("ssh_domain is invalid")
    return text


def _ssh_port(value: object) -> int:
    """校验 SSH 端口在 1~65535 范围内。

    Args:
        value: 待校验的端口原始值。

    Returns:
        合法端口整数。

    Raises:
        ValueError: 值为布尔、无法转整数或超出端口范围。
    """
    if isinstance(value, bool):
        raise ValueError("ssh_port is invalid")
    try:
        port = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError("ssh_port is invalid") from exc
    if port < 1 or port > 65535:
        raise ValueError("ssh_port is invalid")
    return port


__all__ = ["RepositoryService", "validate_ssh_domain"]
