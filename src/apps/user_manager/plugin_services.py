"""用户域对插件开放的、最小化且可见范围受控的系统服务。"""

from __future__ import annotations

from src.apps.core.plugin_services.contracts import (
    PluginInvocationIdentity,
    SystemOperationSpec,
    SystemServiceSpec,
)
from src.plugin_sdk.errors import PluginPermissionError
from src.plugin_sdk.system.users import (
    CurrentUserProfile,
    CurrentUserProfileRequest,
    UserAccountStatusRequest,
    UserAccountStatusResponse,
    UserDisplayName,
    UserDisplayNamesRequest,
    UserDisplayNamesResponse,
    UserPermissionCheckRequest,
    UserPermissionCheckResponse,
    UserSummariesRequest,
    UserSummariesResponse,
    UserSummary,
    VisibleUsersRequest,
    VisibleUsersResponse,
)


def _actor(identity: PluginInvocationIdentity):
    if identity.final_user_id is None:
        raise PluginPermissionError("系统服务调用缺少最终用户身份")
    from src.apps.user_manager.models import User

    try:
        return User.objects.get(id=identity.final_user_id, disable=False)
    except User.DoesNotExist as exc:
        raise PluginPermissionError("最终用户不可用") from exc


def _can_manage_users(user) -> bool:
    from src.apps.core.authz.service import default_authorization_service

    return bool(
        default_authorization_service.is_superuser(user)
        or default_authorization_service.check_user_permission(user, "user.manage")
    )


def _summary(user) -> UserSummary:
    return UserSummary(
        user_id=int(user.id),
        username=str(user.userName or ""),
        real_name=str(user.realName or ""),
        avatar=str(user.avatar or ""),
        email=str(user.email or ""),
    )


def read_current_user_profile(
    identity: PluginInvocationIdentity,
    request: CurrentUserProfileRequest,
) -> CurrentUserProfile:
    """仅返回最终用户自己的资料；插件不能指定或枚举目标用户。"""
    if not isinstance(request, CurrentUserProfileRequest):
        raise ValueError("当前用户资料请求无效")
    user = _actor(identity)
    from src.apps.auth.service import get_primary_role
    from src.apps.core.authz.service import default_authorization_service

    primary_role = get_primary_role(int(user.id))
    return CurrentUserProfile(
        user_id=int(user.id),
        username=str(user.userName or ""),
        real_name=str(user.realName or ""),
        email=str(user.email or ""),
        avatar=str(user.avatar or ""),
        role_id=(None if primary_role is None else int(primary_role.id)),
        is_superuser=bool(default_authorization_service.is_superuser(user)),
    )


def read_user_summaries(
    identity: PluginInvocationIdentity,
    request: UserSummariesRequest,
) -> UserSummariesResponse:
    """仅返回最终用户可见的最小身份摘要，不泄露跨用户资料。"""
    actor = _actor(identity)
    requested_ids = tuple(dict.fromkeys(int(user_id) for user_id in request.user_ids))
    if not requested_ids:
        return UserSummariesResponse(users=())
    from src.apps.user_manager.models import User

    queryset = User.objects.filter(id__in=requested_ids, disable=False)
    if not _can_manage_users(actor):
        queryset = queryset.filter(id=actor.id)
    by_id = {
        int(user.id): _summary(user)
        for user in queryset.only("id", "userName", "realName", "avatar", "email")
    }
    return UserSummariesResponse(users=tuple(by_id[user_id] for user_id in requested_ids if user_id in by_id))


def read_user_account_status(
    identity: PluginInvocationIdentity,
    request: UserAccountStatusRequest,
) -> UserAccountStatusResponse:
    """返回已授权插件校验会话所需的最小账户状态。"""
    if not isinstance(request, UserAccountStatusRequest):
        raise ValueError("用户账户状态请求无效")
    user_id = int(request.user_id)
    if user_id <= 0:
        raise ValueError("用户账户状态 user_id 无效")
    from src.apps.user_manager.models import User

    user = User.objects.filter(id=user_id).only("id", "disable", "email").first()
    if user is None:
        return UserAccountStatusResponse(user_id=user_id, is_active=False)
    return UserAccountStatusResponse(
        user_id=user_id,
        is_active=not bool(user.disable),
        email=str(user.email or "") if not user.disable else "",
    )


def read_user_display_names(
    identity: PluginInvocationIdentity,
    request: UserDisplayNamesRequest,
) -> UserDisplayNamesResponse:
    _actor(identity)
    if (
        not isinstance(request, UserDisplayNamesRequest)
        or type(request.user_ids) is not tuple
        or len(request.user_ids) > 500
        or any(type(user_id) is not int or user_id <= 0 for user_id in request.user_ids)
    ):
        raise ValueError("用户显示名查询参数无效")
    from src.apps.user_manager.models import User

    names = User.objects.filter(id__in=request.user_ids, disable=False).values_list("id", "realName", "userName")
    return UserDisplayNamesResponse(
        tuple(UserDisplayName(user_id, real_name or username) for user_id, real_name, username in names)
    )


def list_visible_users(
    identity: PluginInvocationIdentity,
    request: VisibleUsersRequest,
) -> VisibleUsersResponse:
    actor = _actor(identity)
    page, page_size = int(request.page), int(request.page_size)
    if page < 1 or not 1 <= page_size <= 500:
        raise ValueError("用户分页范围无效")
    from src.apps.user_manager.models import User

    queryset = User.objects.filter(disable=False).order_by("id")
    if not _can_manage_users(actor):
        queryset = queryset.filter(id=actor.id)
    total = queryset.count()
    offset = (page - 1) * page_size
    users = queryset.only("id", "userName", "realName", "avatar", "email")[offset: offset + page_size]
    return VisibleUsersResponse(users=tuple(_summary(user) for user in users), total=total)


def check_user_permission(
    identity: PluginInvocationIdentity,
    request: UserPermissionCheckRequest,
) -> UserPermissionCheckResponse:
    actor = _actor(identity)
    target_user_id = int(request.user_id)
    if target_user_id != actor.id and not _can_manage_users(actor):
        return UserPermissionCheckResponse(allowed=False)
    from src.apps.core.authz.service import default_authorization_service
    from src.apps.user_manager.models import User

    target = User.objects.filter(id=target_user_id, disable=False).first()
    if target is None:
        return UserPermissionCheckResponse(allowed=False)
    return UserPermissionCheckResponse(
        allowed=all(
            default_authorization_service.check_user_permission(target, permission)
            for permission in request.permissions
        )
    )


USERS_PLUGIN_SERVICE = SystemServiceSpec(
    name="users",
    operations=(
        SystemOperationSpec(
            name="profile.read",
            request_type=CurrentUserProfileRequest,
            response_type=CurrentUserProfile,
            handler=read_current_user_profile,
            effect="read",
            audit="sensitive_read",
        ),
        SystemOperationSpec(
            name="summaries.read",
            request_type=UserSummariesRequest,
            response_type=UserSummariesResponse,
            handler=read_user_summaries,
            effect="read",
            audit="sensitive_read",
        ),
        SystemOperationSpec(
            name="display_names.read",
            request_type=UserDisplayNamesRequest,
            response_type=UserDisplayNamesResponse,
            handler=read_user_display_names,
            effect="read",
            audit="sensitive_read",
        ),
        SystemOperationSpec(
            name="account_status.read",
            request_type=UserAccountStatusRequest,
            response_type=UserAccountStatusResponse,
            handler=read_user_account_status,
            effect="read",
            audit="sensitive_read",
        ),
        SystemOperationSpec(
            name="visible.list",
            request_type=VisibleUsersRequest,
            response_type=VisibleUsersResponse,
            handler=list_visible_users,
            effect="read",
            audit="sensitive_read",
        ),
        SystemOperationSpec(
            name="permissions.check",
            request_type=UserPermissionCheckRequest,
            response_type=UserPermissionCheckResponse,
            handler=check_user_permission,
            effect="read",
            audit="sensitive_read",
        ),
    ),
)
