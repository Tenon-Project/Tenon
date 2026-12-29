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
    """校验输入为规范 UUID 字符串。

    Args:
        value: 待校验的输入值。

    Returns:
        合法的 UUID 字符串。

    Raises:
        ValueError: 输入不是字符串或非规范 UUID 时抛出。
    """
    if type(value) is not str or str(UUID(value)) != value:
        raise ValueError("workspace SSH session identity is invalid")
    return value


def _fingerprint(value: object) -> str:
    """校验并计算 SSH 公钥指纹。

    Args:
        value: 以 "ssh-ed25519 " 开头且不超过 256 字符的公钥文本。

    Returns:
        公钥指纹字符串。

    Raises:
        ValueError: 公钥格式不合法时抛出。
    """
    if type(value) is not str or not value.startswith("ssh-ed25519 ") or len(value) > 256:
        raise ValueError("workspace SSH public key is invalid")
    return DeployKeyService.fingerprint(value)


def authorize_workspace_repository(client, store, *, caller: str, user_id: int, project_id: str,
                                   repository_id: str, operation: str) -> str:
    """实时检查实际 Gitea collaborator 权限，不向客户端泄漏服务 Token。

    Args:
        client: Gitea API 客户端，用于查询协作者权限。
        store: 仓库与用户映射存储。
        caller: 受信任调用方，取值 training-workspace 或 training-core。
        user_id: 平台用户标识。
        project_id: 项目 UUID 字符串。
        repository_id: 仓库 UUID 字符串。
        operation: Git 操作类型，取值 read 或 write。

    Returns:
        已授权的原生 Gitea 用户名。

    Raises:
        PermissionError: 调用方、用户映射、仓库归属或权限不满足时抛出。
    """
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
    # Gitea 对单元级组织团队报告 "none"。需检查实际的团队成员
    # 资格与仓库分配，而不仅是期望的角色。
    if _has_native_code_team_access(client, store, project_id=project_id, organization=organization,
            repository=repository, username=username, gitea_user_id=mapping["gitea_user_id"], allowed=allowed):
        return username
    raise PermissionError("workspace Git repository permission is denied")


def _has_native_code_team_access(client, store, *, project_id: str, organization: str,
                                 repository: Mapping, username: str, gitea_user_id: int,
                                 allowed: set[str]) -> bool:
    """检查用户是否通过原生代码团队获得仓库访问权限。

    逐项核对团队映射、团队成员资格与具体仓库分配，确认用户确实
    被分配到该仓库且团队对 repo.code 单元具备所需权限。

    Args:
        client: Gitea API 客户端。
        store: 团队映射存储。
        project_id: 项目 UUID 字符串。
        organization: 组织名。
        repository: 仓库信息映射。
        username: 原生 Gitea 用户名。
        gitea_user_id: 原生 Gitea 用户 ID。
        allowed: 允许通过的权限集合。

    Returns:
        用户具备原生代码团队访问权限返回 True，否则返回 False。
    """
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
    # 组织级目录确立实际的归属组织。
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
            # 团队全局的 none 只有在具体的 repo.code 单元上才有意义。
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
            # 验证具体仓库确实已分配给该团队。
            # 仅凭 includes_all_repositories 不足以证明。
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
        """初始化工作区 SSH 会话服务。

        Args:
            client: Gitea API 客户端。
            store: 用户映射存储。
            cleanup_secret: 用于签名标题的清理密钥，至少 43 字符。
            now: 返回当前 Unix 时间秒的回调。

        Raises:
            ValueError: 清理密钥缺失或过短时抛出。
        """
        if type(cleanup_secret) is not str or len(cleanup_secret) < 43:
            raise ValueError("workspace SSH cleanup secret is unavailable")
        self._client = client
        self._store = store
        self._secret = cleanup_secret.encode("utf-8")
        self._now = now

    def _tag(self, user_id: int, expiry: int, nonce: str, fingerprint: str, kind: str = "ws") -> str:
        """计算签名标题用的 HMAC 标签片段。

        Args:
            user_id: 平台用户标识。
            expiry: 到期时间戳。
            nonce: 请求唯一 nonce 的十六进制串。
            fingerprint: 公钥指纹。
            kind: 标题类型，取值 ws 或 editor。

        Returns:
            32 字符的 HMAC-SHA256 十六进制标签。
        """
        data = f"tenon-{kind}-v1\0{user_id}\0{expiry}\0{nonce}\0{fingerprint}".encode("ascii")
        return hmac.new(self._secret, data, hashlib.sha256).hexdigest()[:32]

    def _title(self, user_id: int, expiry: int, request: str, fingerprint: str, kind: str = "ws") -> str:
        """构造确定性的签名公钥标题。

        Args:
            user_id: 平台用户标识。
            expiry: 到期时间戳。
            request: 请求 UUID 字符串，作为 nonce。
            fingerprint: 公钥指纹。
            kind: 标题类型，取值 ws 或 editor。

        Returns:
            形如 "tenon-<kind>-v1-<expiry>-<nonce>-<tag>" 的标题。
        """
        nonce = UUID(request).hex
        return f"tenon-{kind}-v1-{expiry}-{nonce}-{self._tag(user_id, expiry, nonce, fingerprint, kind)}"

    def _verified_expiry(self, user_id: int, key: Mapping[str, object]) -> int | None:
        """校验公钥标题签名并返回其到期时间。

        Args:
            user_id: 平台用户标识。
            key: 原生 SSH 公钥记录映射。

        Returns:
            标题合法且签名匹配时返回到期时间戳，否则返回 None。
        """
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
        """解析平台用户对应的原生 Gitea 用户名。

        Args:
            user_id: 平台用户标识。

        Returns:
            原生 Gitea 用户名。

        Raises:
            ValueError: 用户标识非法时抛出。
            PermissionError: 用户映射不可用时抛出。
        """
        if type(user_id) is not int or user_id <= 0:
            raise ValueError("workspace SSH user is invalid")
        username = stable_user_name(user_id)
        mapping = self._store.get_user_mapping(user_id)
        if not mapping or mapping.get("username") != username:
            raise PermissionError("workspace SSH user mapping is unavailable")
        return username

    def _keys(self, username: str) -> list[dict[str, object]]:
        """读取完整公钥目录，分页上限内只校验实际返回记录。

        Args:
            username: 原生 Gitea 用户名。

        Returns:
            原生 SSH 公钥记录字典的列表。

        Raises:
            ValueError: 目录结构非法或超出恢复分页上限时抛出。
        """
        rows: list[dict[str, object]] = []
        for page in range(1, 21):
            value = self._key_page(username, page)
            rows.extend(value)
            if len(value) < 100:
                return rows
        raise ValueError("Gitea SSH key directory exceeds the recovery limit")

    def _key_page(self, username: str, page: int) -> list[dict[str, object]]:
        """读取 Gitea 公钥目录的指定页并校验结构。

        Args:
            username: 原生 Gitea 用户名。
            page: 页码（从 1 开始）。

        Returns:
            该页的 SSH 公钥记录字典列表。

        Raises:
            ValueError: 响应不是列表、超过每页上限或元素不是字典时抛出。
        """
        value = self._client.request("GET", f"/users/{username}/keys", params={"page": page, "limit": 100})
        if type(value) is not list or len(value) > 100 or any(type(item) is not dict for item in value):
            raise ValueError("Gitea SSH key directory is invalid")
        return value

    def cleanup_user_step(self, user_id: int, *, page: int, request_budget: int) -> tuple[int, int | None, int]:
        """清理一页，返回删除数、下一页（None 完成）、已用网络请求数。

        删除会缩短 Gitea 的 offset 目录；若当前页有删除且还可能有未检查的
        记录，必须重新读取当前页，不能直接翻页。续跑只携带页码，不携带
        公钥或签名密钥；每次操作都重新核验用户映射和真实公钥签名。
        """
        if type(page) is not int or not 1 <= page <= 20:
            raise ValueError("workspace SSH key page is invalid")
        if type(request_budget) is not int or not 2 <= request_budget <= 10:
            raise ValueError("workspace SSH key request budget is invalid")
        username = self._username(user_id)
        keys = self._key_page(username, page)
        expired = []
        for key in keys:
            expiry = self._verified_expiry(user_id, key)
            if expiry is not None and expiry <= self._now():
                expired.append(key["id"])
        if any(type(key_id) is not int or key_id <= 0 for key_id in expired):
            raise ValueError("workspace SSH key id is invalid")
        selected = expired[:request_budget - 1]
        for key_id in selected:
            self._delete(username, key_id)
        if len(selected) < len(expired) or (selected and len(keys) == 100):
            next_page = page
        elif len(keys) < 100:
            next_page = None
        elif page < 20:
            next_page = page + 1
        else:
            raise ValueError("Gitea SSH key directory exceeds the recovery limit")
        return len(selected), next_page, 1 + len(selected)

    def authorize(self, *, caller: str, user_id: int, project_id: str, repository_id: str,
                  operation: str) -> str:
        """读取真实 Gitea 用户仓库权限，Git 连接时仍由 Gitea 原生 ACL 二次执行。

        Args:
            caller: 受信任调用方，取值 training-workspace 或 training-core。
            user_id: 平台用户标识。
            project_id: 项目 UUID 字符串。
            repository_id: 仓库 UUID 字符串。
            operation: Git 操作类型，取值 read 或 write。

        Returns:
            已授权的原生 Gitea 用户名。

        Raises:
            PermissionError: 调用方、用户映射、仓库归属或权限不满足时抛出。
        """
        return authorize_workspace_repository(self._client, self._store, caller=caller,
            user_id=user_id, project_id=project_id, repository_id=repository_id, operation=operation)

    def issue(self, *, caller: str, user_id: int, project_id: str, repository_id: str,
              request_id: str, public_key: str, expires_at: int, operation: str) -> dict[str, object]:
        """按已授权的仓库、用户和唯一请求签发一次性用户公钥。

        Args:
            caller: 受信任调用方，取值 training-workspace 或 training-core。
            user_id: 平台用户标识。
            project_id: 项目 UUID 字符串。
            repository_id: 仓库 UUID 字符串。
            request_id: 唯一请求 UUID 字符串，作为幂等 nonce。
            public_key: 待签发的 SSH 公钥文本。
            expires_at: 到期时间戳，须晚于当前且不超过 MAX_TTL。
            operation: Git 操作类型，取值 read 或 write。

        Returns:
            含 key_id、title 与 expires_at 的签发结果字典。

        Raises:
            ValueError: 请求或到期时间非法时抛出。
            PermissionError: 授权失败、密钥身份冲突或 Gitea 响应不符时抛出。
        """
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
        """删除指定的原生 SSH 公钥，忽略已不存在的 404。

        Args:
            username: 原生 Gitea 用户名。
            key_id: 原生 SSH 公钥 ID。

        Raises:
            ValueError: 密钥 ID 非法时抛出。
            GiteaApiError: 删除失败且非 404 时抛出。
        """
        if type(key_id) is not int or key_id <= 0:
            raise ValueError("workspace SSH key id is invalid")
        try:
            self._client.request("DELETE", f"/admin/users/{username}/keys/{key_id}")
        except GiteaApiError as error:
            if error.status_code != 404:
                raise

    def revoke(self, *, caller: str, user_id: int, key_id: int, title: str) -> None:
        """撤销精确签发记录，不允许调用方删除普通用户公钥。

        Args:
            caller: 受信任调用方，取值 training-workspace 或 training-core。
            user_id: 平台用户标识。
            key_id: 待撤销的原生 SSH 公钥 ID。
            title: 待撤销公钥的签名标题，须与调用方类型前缀匹配。

        Raises:
            PermissionError: 调用方不受信任、密钥身份非法或非会话密钥时抛出。
        """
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
        """清理异常遗留的已到期签名公钥，普通 SSH key 不受影响。

        Args:
            user_id: 平台用户标识。

        Returns:
            实际清理的到期签名公钥数量。

        Raises:
            ValueError: 用户标识非法时抛出。
            PermissionError: 用户映射不可用时抛出。
        """
        username = self._username(user_id)
        completed = 0
        for key in self._keys(username):
            expiry = self._verified_expiry(user_id, key)
            if expiry is not None and expiry <= self._now():
                self._delete(username, key["id"])
                completed += 1
        return completed
