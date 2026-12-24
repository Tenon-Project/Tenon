"""Gitea 实际用户的宿主专用临时 SSH 会话公钥。"""

from __future__ import annotations

import hashlib
import hmac
import re
from collections.abc import Callable, Mapping
from uuid import UUID

from ..client import GiteaApiError
from ..serializers import repository_slug, stable_project_organization, stable_user_name
from .deploy_key import DeployKeyService

_TITLE = re.compile(r"tenon-(ws|editor)-v1-([0-9]{1,12})-([0-9a-f]{32})-([0-9a-f]{32})\Z")
MAX_TTL = 120


def _id(value: object) -> str:
    if type(value) is not str or str(UUID(value)) != value:
        raise ValueError("workspace SSH session identity is invalid")
    return value


def _fingerprint(value: object) -> str:
    if type(value) is not str or not value.startswith("ssh-ed25519 ") or len(value) > 256:
        raise ValueError("workspace SSH public key is invalid")
    return DeployKeyService.fingerprint(value)


def authorize_workspace_repository(client, store, *, caller: str, user_id: int, project_id: str,
                                   repository_id: str, operation: str) -> str:
    """实时检查实际 Gitea collaborator 权限，不向客户端泄漏服务 Token。"""
    if caller not in {"training-workspace", "training-core"} or type(user_id) is not int or user_id < 1:
        raise PermissionError("trusted workspace caller is required")
    project_id, repository_id = _id(project_id), _id(repository_id)
    if operation not in {"read", "write"}:
        raise PermissionError("workspace Git operation is invalid")
    repository = store.get_repository_binding(repository_id)
    if (not repository or repository.get("owner_plugin_id") != "training-workspace" or
            repository.get("project_id") != project_id or repository.get("state") != "active"):
        raise PermissionError("workspace Git repository is unavailable")
    username = stable_user_name(user_id)
    mapping = store.get_user_mapping(user_id)
    if (not mapping or mapping.get("username") != username or mapping.get("state") != "active"
            or type(mapping.get("gitea_user_id")) is not int or mapping["gitea_user_id"] < 1):
        raise PermissionError("workspace Git user mapping is inactive")
    organization = stable_project_organization(project_id)
    if repository.get("organization_name") != organization:
        raise PermissionError("workspace Git organization differs")
    name = repository_slug(repository.get("repository_name"))
    permission = client.request("GET", f"/repos/{organization}/{name}/collaborators/{username}/permission")
    allowed = {"read", "write", "admin", "owner"} if operation == "read" else {"write", "admin", "owner"}
    if (type(permission) is not dict or type(permission.get("user")) is not dict
            or permission["user"].get("login") != username
            or permission["user"].get("id") != mapping["gitea_user_id"]):
        raise PermissionError("workspace Git repository permission is denied")
    if permission.get("permission") in allowed:
        return username
    # Gitea reports "none" for unit-scoped organization teams. Check actual
    # team membership and repository assignment, not merely the desired role.
    if _has_native_code_team_access(client, store, project_id=project_id, organization=organization,
            repository=repository, username=username, gitea_user_id=mapping["gitea_user_id"], allowed=allowed):
        return username
    raise PermissionError("workspace Git repository permission is denied")


def _has_native_code_team_access(client, store, *, project_id: str, organization: str,
                                 repository: Mapping, username: str, gitea_user_id: int,
                                 allowed: set[str]) -> bool:
    candidates = {}
    for role in ("admin", "write", "read"):
        mapping = store.get_team_mapping(project_id, role)
        if (type(mapping) is dict and mapping.get("project_id") == project_id
                and mapping.get("role") == role and mapping.get("team_name") == f"sm-{role}"
                and type(mapping.get("team_id")) is int and mapping["team_id"] > 0
                and mapping.get("permission") in allowed):
            candidates[mapping["team_id"]] = mapping["team_name"]
    if not candidates:
        return False
    repository_id = repository.get("gitea_repository_id")
    name = repository_slug(repository.get("repository_name"))
    if type(repository_id) is not int or repository_id < 1:
        return False
    # The organization-scoped directory establishes the actual owning org.
    for page in range(1, 21):
        teams = client.request("GET", f"/orgs/{organization}/teams", params={"page": page, "limit": 100})
        if type(teams) is not list or len(teams) > 100:
            return False
        for team in teams:
            if type(team) is not dict or type(team.get("id")) is not int:
                return False
            team_id = team["id"]
            if candidates.get(team_id) != team.get("name"):
                continue
            # A team-global none is meaningful only with a concrete repo.code unit.
            units = team.get("units_map")
            if team.get("permission") != "none" or type(units) is not dict or units.get("repo.code") not in allowed:
                continue
            try:
                member = client.request("GET", f"/teams/{team_id}/members/{username}")
            except GiteaApiError as exc:
                if exc.status_code == 404:
                    continue
                raise
            if (type(member) is not dict or member.get("id") != gitea_user_id
                    or member.get("login") != username or member.get("active") is not True):
                continue
            # Verify the specific repository is actually assigned to the team.
            # includes_all_repositories alone is not sufficient proof.
            try:
                assigned = client.request("GET", f"/teams/{team_id}/repos/{organization}/{name}")
            except GiteaApiError as exc:
                if exc.status_code == 404:
                    continue
                raise
            if (type(assigned) is dict and assigned.get("id") == repository_id
                    and assigned.get("full_name") == f"{organization}/{name}"):
                return True
        if len(teams) < 100:
            break
    return False


class WorkspaceSshSessionService:
    """只写 Gitea 用户公钥；签名标题使到期清理不会误删普通用户密钥。"""

    def __init__(self, *, client, store, cleanup_secret: str, now: Callable[[], int]) -> None:
        if type(cleanup_secret) is not str or len(cleanup_secret) < 43:
            raise ValueError("workspace SSH cleanup secret is unavailable")
        self._client = client
        self._store = store
        self._secret = cleanup_secret.encode("utf-8")
        self._now = now

    def _tag(self, user_id: int, expiry: int, nonce: str, fingerprint: str, kind: str = "ws") -> str:
        data = f"tenon-{kind}-v1\0{user_id}\0{expiry}\0{nonce}\0{fingerprint}".encode("ascii")
        return hmac.new(self._secret, data, hashlib.sha256).hexdigest()[:32]

    def _title(self, user_id: int, expiry: int, request: str, fingerprint: str, kind: str = "ws") -> str:
        nonce = UUID(request).hex
        return f"tenon-{kind}-v1-{expiry}-{nonce}-{self._tag(user_id, expiry, nonce, fingerprint, kind)}"

    def _verified_expiry(self, user_id: int, key: Mapping[str, object]) -> int | None:
        title = key.get("title")
        if type(title) is not str:
            return None
        match = _TITLE.fullmatch(title)
        if match is None:
            return None
        kind, raw_expiry, nonce, signature = match.groups()
        try:
            expiry = int(raw_expiry)
            fingerprint = _fingerprint(key.get("key"))
        except (TypeError, ValueError):
            return None
        if not hmac.compare_digest(signature, self._tag(user_id, expiry, nonce, fingerprint, kind)):
            return None
        return expiry

    def _username(self, user_id: int) -> str:
        if type(user_id) is not int or user_id <= 0:
            raise ValueError("workspace SSH user is invalid")
        username = stable_user_name(user_id)
        mapping = self._store.get_user_mapping(user_id)
        if not mapping or mapping.get("username") != username:
            raise PermissionError("workspace SSH user mapping is unavailable")
        return username

    def _keys(self, username: str) -> list[dict[str, object]]:
        """读取完整公钥目录，分页上限内只校验实际返回记录。"""
        rows: list[dict[str, object]] = []
        for page in range(1, 21):
            value = self._client.request("GET", f"/users/{username}/keys", params={"page": page, "limit": 100})
            if type(value) is not list or len(value) > 100 or any(type(item) is not dict for item in value):
                raise ValueError("Gitea SSH key directory is invalid")
            rows.extend(value)
            if len(value) < 100:
                return rows
        raise ValueError("Gitea SSH key directory exceeds the recovery limit")

    def authorize(self, *, caller: str, user_id: int, project_id: str, repository_id: str,
                  operation: str) -> str:
        """读取真实 Gitea 用户仓库权限，Git 连接时仍由 Gitea 原生 ACL 二次执行。"""
        return authorize_workspace_repository(self._client, self._store, caller=caller,
            user_id=user_id, project_id=project_id, repository_id=repository_id, operation=operation)

    def issue(self, *, caller: str, user_id: int, project_id: str, repository_id: str,
              request_id: str, public_key: str, expires_at: int, operation: str) -> dict[str, object]:
        """按已授权的仓库、用户和唯一请求签发一次性用户公钥。"""
        request_id = _id(request_id)
        if type(expires_at) is not int or not self._now() < expires_at <= self._now() + MAX_TTL:
            raise ValueError("workspace SSH key expiry is invalid")
        username = self.authorize(caller=caller, user_id=user_id, project_id=project_id,
                                  repository_id=repository_id, operation=operation)
        fingerprint = _fingerprint(public_key)
        title = self._title(user_id, expires_at, request_id, fingerprint, "editor" if caller == "training-core" else "ws")
        matching = [key for key in self._keys(username) if key.get("title") == title]
        if len(matching) > 1:
            raise PermissionError("workspace SSH key identity conflicts")
        if matching:
            created = matching[0]
        else:
            created = self._client.request("POST", f"/admin/users/{username}/keys",
                                           json={"key": public_key, "title": title, "read_only": operation == "read"})
        if (type(created) is not dict or created.get("title") != title
                or _fingerprint(created.get("key")) != fingerprint
                or type(created.get("id")) is not int or created["id"] <= 0):
            raise PermissionError("Gitea SSH key response differs")
        return {"key_id": created["id"], "title": title, "expires_at": expires_at}

    def _delete(self, username: str, key_id: int) -> None:
        if type(key_id) is not int or key_id <= 0:
            raise ValueError("workspace SSH key id is invalid")
        try:
            self._client.request("DELETE", f"/admin/users/{username}/keys/{key_id}")
        except GiteaApiError as error:
            if error.status_code != 404:
                raise

    def revoke(self, *, caller: str, user_id: int, key_id: int, title: str) -> None:
        """撤销精确签发记录，不允许调用方删除普通用户公钥。"""
        if caller not in {"training-workspace", "training-core"}:
            raise PermissionError("trusted workspace or editor caller is required")
        if type(key_id) is not int or key_id <= 0 or type(title) is not str or not _TITLE.fullmatch(title) or not title.startswith("tenon-editor-v1-" if caller == "training-core" else "tenon-ws-v1-"):
            raise PermissionError("workspace SSH key identity is invalid")
        username = self._username(user_id)
        matching = [key for key in self._keys(username) if key.get("id") == key_id]
        if not matching:
            return
        if (len(matching) != 1 or matching[0].get("title") != title
                or self._verified_expiry(user_id, matching[0]) is None):
            raise PermissionError("workspace SSH key is not a session key")
        self._delete(username, key_id)

    def cleanup_user(self, user_id: int) -> int:
        """清理异常遗留的已到期签名公钥，普通 SSH key 不受影响。"""
        username = self._username(user_id)
        completed = 0
        for key in self._keys(username):
            expiry = self._verified_expiry(user_id, key)
            if expiry is not None and expiry <= self._now():
                self._delete(username, key["id"])
                completed += 1
        return completed
