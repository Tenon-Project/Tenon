"""身份映射服务。

负责 Panel 用户与 Gitea 用户、项目与 Gitea 组织之间的稳定映射，
并在映射缺失时于 Gitea 侧惰性创建对应账号或组织。
"""

from __future__ import annotations

import secrets
from collections.abc import Callable

from ..serializers import stable_project_organization, stable_user_email, stable_user_name


class IdentityService:
    """身份映射服务：维护 Panel 与 Gitea 双侧的用户/组织映射。"""

    def __init__(self, *, client, store, password_factory: Callable[[], str] | None = None):
        """初始化服务依赖。

        Args:
            client: Gitea API 客户端。
            store: 映射存储仓储，提供用户映射与对象映射的读写。
            password_factory: 引导密码生成函数，缺省使用 32 字节
                URL 安全随机串。
        """
        self._client = client
        self._store = store
        self._password_factory = password_factory or (lambda: secrets.token_urlsafe(32))

    def ensure_user(self, *, user_id: object, email: object, display_name: object) -> dict:
        """确保 Panel 用户在 Gitea 侧存在对应账号并返回映射记录。

        Args:
            user_id: Panel 用户主键。
            email: 用户邮箱，可为空（将使用占位地址）。
            display_name: 用户显示名。

        Returns:
            用户映射记录字典（已存在时直接返回既有映射）。

        Raises:
            ValueError: 引导密码长度不足、Gitea 返回的用户名与稳定
                用户名不一致或用户 ID 非法。
        """
        username = stable_user_name(user_id)
        existing = self._store.get_user_mapping(int(user_id))
        if existing:
            return dict(existing)

        normalized_email = stable_user_email(user_id, email)
        normalized_display_name = _display_name(display_name)
        remote = self._client.get_optional(f"/users/{username}")
        if remote is None:
            password = str(self._password_factory() or "")
            if len(password) < 16:
                raise ValueError("bootstrap password must contain at least 16 characters")
            remote = self._client.request(
                "POST",
                "/admin/users",
                json={
                    "username": username,
                    "full_name": normalized_display_name,
                    "email": normalized_email,
                    "password": password,
                    "must_change_password": False,
                    "send_notify": False,
                    "restricted": True,
                    "visibility": "private",
                },
            )
        remote_id = _positive_id(remote, "Gitea user")
        remote_username = str((remote or {}).get("login") or (remote or {}).get("username") or "")
        if remote_username != username:
            raise ValueError("Gitea user response does not match stable username")
        return self._store.save_user_mapping({
            "user_id": int(user_id),
            "gitea_user_id": remote_id,
            "username": username,
            "display_name": normalized_display_name,
            "email": _native_email(remote),
            "state": "active",
        })

    def git_author_identity(self, user_id: int) -> dict[str, str]:
        """从精确映射的原生账号读取 Git 提交者身份信息。

        Args:
            user_id: Panel 用户主键。

        Returns:
            含 ``name`` 与 ``email`` 的 Git 作者身份字典。

        Raises:
            PermissionError: 本地映射不可用、Gitea 侧身份与映射不一致、
                用户为管理员/非活跃状态，或原生邮箱不可用。
        """
        username = stable_user_name(user_id)
        mapping = self._store.get_user_mapping(user_id)
        if (not isinstance(mapping, dict) or mapping.get("user_id") != user_id
                or mapping.get("username") != username or mapping.get("state") != "active"
                or type(mapping.get("gitea_user_id")) is not int or mapping["gitea_user_id"] <= 0):
            raise PermissionError("Native Git user mapping is unavailable")
        remote = self._client.request("GET", f"/users/{username}")
        if (not isinstance(remote, dict) or remote.get("login") != username
                or type(remote.get("id")) is not int or remote["id"] != mapping["gitea_user_id"]
                or remote.get("is_admin") is True or remote.get("active") is not True):
            raise PermissionError("Native Git user identity differs")
        email = _native_email(remote)
        if not email:
            raise PermissionError("Native Git user email is unavailable")
        return {"name": username, "email": email}

    def ensure_organization(
        self,
        *,
        project_id: object,
        display_name: object,
        owner_plugin_id: str = "",
    ) -> dict:
        """确保项目在 Gitea 侧存在对应组织并返回映射记录。

        Args:
            project_id: 项目 UUID。
            display_name: 组织显示名。
            owner_plugin_id: 归属调用插件标识，用于归属校验。

        Returns:
            组织映射记录字典（已存在时校验归属后返回既有映射）。

        Raises:
            PermissionError: 既有映射归属其他调用插件。
            ValueError: Gitea 返回的组织名与稳定名称不一致或组织 ID 非法。
        """
        organization = stable_project_organization(project_id)
        existing = self._store.get_object_mapping("organization", str(project_id))
        if existing:
            if owner_plugin_id and str(existing.get("owner_plugin_id") or "") != owner_plugin_id:
                raise PermissionError("organization mapping belongs to another caller")
            return dict(existing)
        normalized_display_name = _display_name(display_name)
        remote = self._client.get_optional(f"/orgs/{organization}")
        if remote is None:
            remote = self._client.request(
                "POST",
                "/orgs",
                json={
                    "username": organization,
                    "full_name": normalized_display_name,
                    "visibility": "private",
                    "repo_admin_change_team_access": False,
                },
            )
        remote_id = _positive_id(remote, "Gitea organization")
        remote_name = str((remote or {}).get("name") or (remote or {}).get("username") or "")
        if remote_name != organization:
            raise ValueError("Gitea organization response does not match stable name")
        return self._store.save_object_mapping({
            "owner_plugin_id": str(owner_plugin_id),
            "object_type": "organization",
            "local_object_id": str(project_id),
            "gitea_object_id": remote_id,
            "gitea_owner": organization,
            "gitea_name": organization,
            "version": 1,
            "metadata_json": {"display_name": normalized_display_name},
        })


def _native_email(remote: object) -> str:
    """从 Gitea 用户响应中提取合法邮箱，非法时返回空串。

    Args:
        remote: Gitea 用户响应字典。

    Returns:
        合法邮箱字符串；不可用时返回 ``""``。
    """
    if not isinstance(remote, dict) or not isinstance(remote.get("email"), str):
        return ""
    email = remote["email"].strip()
    if not email or email.count("@") != 1 or len(email) > 254 or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in email):
        return ""
    local, domain = email.split("@")
    return email if local and domain else ""


def _positive_id(payload: object, label: str) -> int:
    """从 Gitea 响应中提取正整数对象 ID。

    Args:
        payload: Gitea API 响应字典，须含 ``id`` 字段。
        label: 用于错误提示的对象类型标签。

    Returns:
        正整数对象 ID。

    Raises:
        ValueError: 响应不是字典、id 为布尔值、无法转整数或非正数。
    """
    if not isinstance(payload, dict) or isinstance(payload.get("id"), bool):
        raise ValueError(f"{label} response id is invalid")
    try:
        value = int(payload["id"])
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError(f"{label} response id is invalid") from exc
    if value <= 0:
        raise ValueError(f"{label} response id is invalid")
    return value


def _display_name(value: object) -> str:
    """校验并规范化显示名。

    Args:
        value: 待校验的显示名原始值。

    Returns:
        去除首尾空白后的显示名。

    Raises:
        ValueError: 显示名为空或超过 100 字符。
    """
    text = str(value or "").strip()
    if not text or len(text) > 100:
        raise ValueError("display_name is invalid")
    return text


__all__ = ["IdentityService"]
