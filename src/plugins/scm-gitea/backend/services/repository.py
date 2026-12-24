from __future__ import annotations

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


_ORGANIZATION = re.compile(r"^sm-p-[0-9a-f]{32}$")
_BRANCH = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,99}$")
_HOSTNAME = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")


class RepositoryService:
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
        fence = getattr(self._store, "project_retirement_fenced", None)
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
    try:
        return str(uuid.UUID(str(value)))
    except (TypeError, ValueError, AttributeError) as exc:
        raise ValueError(f"{field} must be a UUID") from exc


def _organization_name(value: object) -> str:
    text = str(value or "")
    if not _ORGANIZATION.fullmatch(text):
        raise ValueError("organization_name is invalid")
    return text


def _branch(value: object) -> str:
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
    text = str(value or "").strip().lower()
    if not _HOSTNAME.fullmatch(text) or ".." in text:
        raise ValueError("ssh_domain is invalid")
    return text


def _ssh_port(value: object) -> int:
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
