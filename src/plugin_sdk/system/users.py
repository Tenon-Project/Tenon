"""用户域的固定插件系统服务客户端。"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

from src.plugin_sdk.system._base import FixedSystemClient, SystemGateway


def _normalise_user_ids(user_ids: Iterable[int]) -> tuple[int, ...]:
    """把用户 ID 序列归一化为正整数元组。

    Args:
        user_ids: 待归一化的用户 ID 序列。

    Returns:
        全部为正整数的用户 ID 元组。

    Raises:
        ValueError: 存在非正整数 ID 时抛出。
    """
    normalised = tuple(int(item) for item in user_ids)
    if any(item <= 0 for item in normalised):
        raise ValueError("user_ids 必须为正整数")
    return normalised


@dataclass(frozen=True)
class UserSummariesRequest:
    """批量读取用户摘要的请求。"""

    user_ids: tuple[int, ...]
    presentation_only: bool = False


@dataclass(frozen=True)
class UserSummary:
    """用户摘要：基础标识、姓名、头像与邮箱。"""

    user_id: int
    username: str
    real_name: str
    avatar: str
    email: str = ""


@dataclass(frozen=True)
class UserSummariesResponse:
    """用户摘要响应：摘要列表。"""

    users: tuple[UserSummary, ...]


@dataclass(frozen=True)
class UserDisplayNamesRequest:
    """批量读取用户显示名的请求。"""

    user_ids: tuple[int, ...]


@dataclass(frozen=True)
class UserDisplayName:
    """单个用户的显示名。"""

    user_id: int
    display_name: str


@dataclass(frozen=True)
class UserDisplayNamesResponse:
    """用户显示名响应：显示名列表。"""

    users: tuple[UserDisplayName, ...]


@dataclass(frozen=True)
class UserAccountStatusRequest:
    """读取单个用户账户状态的请求。"""

    user_id: int


@dataclass(frozen=True)
class UserAccountStatusResponse:
    """用户账户状态：是否激活与邮箱。"""

    user_id: int
    is_active: bool
    email: str = ""


@dataclass(frozen=True)
class CurrentUserProfileRequest:
    """读取由宿主身份上下文确定的当前用户资料，不接受插件提供的用户 ID。"""

    identity_only: bool = False


@dataclass(frozen=True)
class CurrentUserProfile:
    """当前用户资料：身份、角色与超管标记。"""

    user_id: int
    username: str
    real_name: str
    email: str
    avatar: str
    role_id: int | None
    is_superuser: bool


@dataclass(frozen=True)
class VisibleUsersRequest:
    """分页读取可见用户的请求。"""

    page: int = 1
    page_size: int = 100


@dataclass(frozen=True)
class VisibleUsersResponse:
    """可见用户响应：用户摘要列表与总数。"""

    users: tuple[UserSummary, ...]
    total: int


@dataclass(frozen=True)
class UserPermissionCheckRequest:
    """检查用户权限的请求：用户 ID 与权限码列表。"""

    user_id: int
    permissions: tuple[str, ...]


@dataclass(frozen=True)
class UserPermissionCheckResponse:
    """权限检查结果：是否放行。"""

    allowed: bool
    self_is_superuser: bool = False


class UsersClient(FixedSystemClient):
    """仅暴露用户域声明过的操作。"""

    __slots__ = ()

    def __init__(self, gateway: SystemGateway):
        """保存宿主注入的系统服务网关。"""
        super().__init__(gateway)

    def get_summaries(self, *, user_ids: tuple[int, ...], presentation_only: bool = False) -> UserSummariesResponse:
        """批量读取用户摘要。

        Args:
            user_ids: 目标用户 ID 元组。

        Returns:
            用户摘要响应。

        Raises:
            ValueError: 存在非正整数 ID 时抛出。
            TypeError: 宿主返回的摘要不符合契约时抛出。
        """
        if type(presentation_only) is not bool:
            raise ValueError("presentation_only 必须为布尔值")
        request = UserSummariesRequest(_normalise_user_ids(user_ids), presentation_only=presentation_only)
        raw = self._dispatch("users", "summaries.read", request)
        if isinstance(raw, UserSummariesResponse):
            return raw
        if not isinstance(raw, dict) or not isinstance(raw.get("users"), (list, tuple)):
            raise TypeError("宿主返回的用户摘要不符合契约")
        return UserSummariesResponse(
            users=tuple(
                UserSummary(
                    user_id=int(item["user_id"]),
                    username=str(item["username"]),
                    real_name=str(item.get("real_name") or ""),
                    avatar=str(item.get("avatar") or ""),
                    email=str(item.get("email") or ""),
                )
                for item in raw["users"]
            )
        )

    def get_account_status(self, *, user_id: int) -> UserAccountStatusResponse:
        """读取单个用户的账户状态。

        Args:
            user_id: 目标用户 ID。

        Returns:
            用户账户状态响应。

        Raises:
            ValueError: 用户 ID 非正整数时抛出。
            TypeError: 宿主返回的状态不符合契约时抛出。
        """
        normalized_user_id = _normalise_user_ids((user_id,))[0]
        request = UserAccountStatusRequest(normalized_user_id)
        raw = self._dispatch("users", "account_status.read", request)
        if isinstance(raw, UserAccountStatusResponse):
            return raw
        if not isinstance(raw, dict):
            raise TypeError("宿主返回的用户账户状态不符合契约")
        return UserAccountStatusResponse(
            user_id=int(raw["user_id"]),
            is_active=bool(raw["is_active"]),
            email=str(raw.get("email") or ""),
        )

    def get_display_names(self, *, user_ids: tuple[int, ...]) -> UserDisplayNamesResponse:
        """批量读取用户显示名。

        Args:
            user_ids: 目标用户 ID 元组。

        Returns:
            用户显示名响应。

        Raises:
            ValueError: 存在非正整数 ID 时抛出。
            TypeError: 宿主返回的显示名不符合契约时抛出。
        """
        request = UserDisplayNamesRequest(_normalise_user_ids(user_ids))
        raw = self._dispatch("users", "display_names.read", request)
        if isinstance(raw, UserDisplayNamesResponse):
            return raw
        if not isinstance(raw, dict) or not isinstance(raw.get("users"), (list, tuple)):
            raise TypeError("宿主返回的用户显示名不符合契约")
        return UserDisplayNamesResponse(
            users=tuple(UserDisplayName(int(item["user_id"]), str(item["display_name"])) for item in raw["users"])
        )

    def get_current_profile(self, *, identity_only: bool = False) -> CurrentUserProfile:
        """读取当前最终用户自己的资料，身份由宿主 invocation 固定。"""
        if type(identity_only) is not bool:
            raise TypeError("身份读取范围无效")
        raw = self._dispatch("users", "profile.read", CurrentUserProfileRequest(identity_only))
        if isinstance(raw, CurrentUserProfile):
            return raw
        if not isinstance(raw, dict):
            raise TypeError("宿主返回的当前用户资料不符合契约")
        return CurrentUserProfile(
            user_id=int(raw["user_id"]),
            username=str(raw["username"]),
            real_name=str(raw.get("real_name") or ""),
            email=str(raw.get("email") or ""),
            avatar=str(raw.get("avatar") or ""),
            role_id=(None if raw.get("role_id") is None else int(raw["role_id"])),
            is_superuser=bool(raw.get("is_superuser")),
        )

    def list_visible(self, *, page: int = 1, page_size: int = 100) -> VisibleUsersResponse:
        """分页读取当前用户可见的用户列表。

        Args:
            page: 页码，从 1 开始。
            page_size: 每页条数。

        Returns:
            可见用户响应。

        Raises:
            TypeError: 宿主返回的可见用户不符合契约时抛出。
        """
        request = VisibleUsersRequest(page=int(page), page_size=int(page_size))
        raw = self._dispatch("users", "visible.list", request)
        if isinstance(raw, VisibleUsersResponse):
            return raw
        if not isinstance(raw, dict):
            raise TypeError("宿主返回的可见用户不符合契约")
        return VisibleUsersResponse(
            users=tuple(
                UserSummary(
                    user_id=int(item["user_id"]),
                    username=str(item["username"]),
                    real_name=str(item.get("real_name") or ""),
                    avatar=str(item.get("avatar") or ""),
                    email=str(item.get("email") or ""),
                )
                for item in raw.get("users", ())
            ),
            total=int(raw.get("total", 0)),
        )

    def check_permission(self, *, user_id: int, permissions: tuple[str, ...]) -> UserPermissionCheckResponse:
        """检查用户是否拥有一组权限。

        Args:
            user_id: 目标用户 ID。
            permissions: 待检查的权限码元组。

        Returns:
            权限检查结果。

        Raises:
            TypeError: 宿主返回的权限结果不符合契约时抛出。
        """
        if type(permissions) is not tuple or not permissions or any(
            type(item) is not str or not item.strip() for item in permissions
        ):
            raise ValueError("权限码列表无效")
        request = UserPermissionCheckRequest(user_id=_normalise_user_ids((user_id,))[0], permissions=permissions)
        raw = self._dispatch("users", "permissions.check", request)
        if isinstance(raw, UserPermissionCheckResponse):
            return raw
        if not isinstance(raw, dict):
            raise TypeError("宿主返回的权限结果不符合契约")
        if type(raw.get("allowed")) is not bool or type(raw.get("self_is_superuser", False)) is not bool:
            raise TypeError("宿主返回的权限结果不符合契约")
        return UserPermissionCheckResponse(
            allowed=raw["allowed"], self_is_superuser=raw.get("self_is_superuser", False),
        )


__all__ = [
    "CurrentUserProfile",
    "CurrentUserProfileRequest",
    "UserAccountStatusRequest",
    "UserAccountStatusResponse",
    "UserDisplayName",
    "UserDisplayNamesRequest",
    "UserDisplayNamesResponse",
    "UserPermissionCheckRequest",
    "UserPermissionCheckResponse",
    "UserSummariesRequest",
    "UserSummariesResponse",
    "UserSummary",
    "UsersClient",
    "VisibleUsersRequest",
    "VisibleUsersResponse",
]
