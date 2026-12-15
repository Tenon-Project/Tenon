"""用户域的固定插件系统服务客户端。"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

from src.plugin_sdk.system._base import FixedSystemClient, SystemGateway


def _normalise_user_ids(user_ids: Iterable[int]) -> tuple[int, ...]:
    normalised = tuple(int(item) for item in user_ids)
    if any(item <= 0 for item in normalised):
        raise ValueError("user_ids 必须为正整数")
    return normalised


@dataclass(frozen=True)
class UserSummariesRequest:
    user_ids: tuple[int, ...]


@dataclass(frozen=True)
class UserSummary:
    user_id: int
    username: str
    real_name: str
    avatar: str
    email: str = ""


@dataclass(frozen=True)
class UserSummariesResponse:
    users: tuple[UserSummary, ...]


@dataclass(frozen=True)
class UserDisplayNamesRequest:
    user_ids: tuple[int, ...]


@dataclass(frozen=True)
class UserDisplayName:
    user_id: int
    display_name: str


@dataclass(frozen=True)
class UserDisplayNamesResponse:
    users: tuple[UserDisplayName, ...]


@dataclass(frozen=True)
class UserAccountStatusRequest:
    user_id: int


@dataclass(frozen=True)
class UserAccountStatusResponse:
    user_id: int
    is_active: bool
    email: str = ""


@dataclass(frozen=True)
class CurrentUserProfileRequest:
    """读取由宿主身份上下文确定的当前用户资料，不接受插件提供的用户 ID。"""


@dataclass(frozen=True)
class CurrentUserProfile:
    user_id: int
    username: str
    real_name: str
    email: str
    avatar: str
    role_id: int | None
    is_superuser: bool


@dataclass(frozen=True)
class VisibleUsersRequest:
    page: int = 1
    page_size: int = 100


@dataclass(frozen=True)
class VisibleUsersResponse:
    users: tuple[UserSummary, ...]
    total: int


@dataclass(frozen=True)
class UserPermissionCheckRequest:
    user_id: int
    permissions: tuple[str, ...]


@dataclass(frozen=True)
class UserPermissionCheckResponse:
    allowed: bool


class UsersClient(FixedSystemClient):
    """仅暴露用户域声明过的操作。"""

    __slots__ = ()

    def __init__(self, gateway: SystemGateway):
        super().__init__(gateway)

    def get_summaries(self, *, user_ids: tuple[int, ...]) -> UserSummariesResponse:
        request = UserSummariesRequest(_normalise_user_ids(user_ids))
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
        request = UserDisplayNamesRequest(_normalise_user_ids(user_ids))
        raw = self._dispatch("users", "display_names.read", request)
        if isinstance(raw, UserDisplayNamesResponse):
            return raw
        if not isinstance(raw, dict) or not isinstance(raw.get("users"), (list, tuple)):
            raise TypeError("宿主返回的用户显示名不符合契约")
        return UserDisplayNamesResponse(
            users=tuple(UserDisplayName(int(item["user_id"]), str(item["display_name"])) for item in raw["users"])
        )

    def get_current_profile(self) -> CurrentUserProfile:
        """读取当前最终用户自己的资料，身份由宿主 invocation 固定。"""
        raw = self._dispatch("users", "profile.read", CurrentUserProfileRequest())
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
        request = UserPermissionCheckRequest(
            user_id=int(user_id),
            permissions=tuple(str(item) for item in permissions),
        )
        raw = self._dispatch("users", "permissions.check", request)
        if isinstance(raw, UserPermissionCheckResponse):
            return raw
        if not isinstance(raw, dict):
            raise TypeError("宿主返回的权限结果不符合契约")
        return UserPermissionCheckResponse(allowed=bool(raw.get("allowed")))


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
