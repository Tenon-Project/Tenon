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
    """解析插件调用对应的活跃最终用户。

    Args:
        identity: 插件调用身份上下文。

    Returns:
        与 ``identity.final_user_id`` 匹配的活跃 User 记录。

    Raises:
        PluginPermissionError: 缺少最终用户 ID、用户不存在或已禁用时抛出。
    """
    if identity.final_user_id is None:
        raise PluginPermissionError("系统服务调用缺少最终用户身份")
    from src.apps.user_manager.models import User

    try:
        return User.objects.get(id=identity.final_user_id, disable=False)
    except User.DoesNotExist as exc:
        raise PluginPermissionError("最终用户不可用") from exc


def _can_manage_users(user) -> bool:
    """检查用户是否具备管理其他用户账户的权限。

    Args:
        user: 待检查的用户模型实例。

    Returns:
        用户为超管或持有 ``user.manage`` 权限时返回 True。
    """
    from src.apps.core.authz.service import default_authorization_service

    return bool(
        default_authorization_service.is_superuser(user)
        or default_authorization_service.check_user_permission(user, "user.manage")
    )


def _summary(user) -> UserSummary:
    """将 User 模型实例转换为面向插件的最小身份摘要 DTO。

    Args:
        user: 待转换的用户模型实例。

    Returns:
        仅包含非敏感身份字段的 ``UserSummary`` 对象。
    """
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
    """仅返回最终用户自己的资料，禁止插件指定或枚举目标用户。

    Args:
        identity: 插件调用身份上下文。
        request: 类型化的当前用户资料请求载荷。

    Returns:
        描述当前已认证最终用户的 ``CurrentUserProfile``。

    Raises:
        ValueError: ``request`` 不是 ``CurrentUserProfileRequest`` 实例时抛出。
        PluginPermissionError: 最终用户身份缺失或不可用时抛出。
    """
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
    """返回最终用户可见的最小身份摘要。

    非管理员仅能查询自身摘要，避免泄露跨用户资料。

    Args:
        identity: 插件调用身份上下文。
        request: 包含目标用户 ID 列表的请求对象。

    Returns:
        按去重后请求 ID 顺序排列的 ``UserSummariesResponse``。

    Raises:
        PluginPermissionError: 最终用户身份缺失或不可用时抛出。
    """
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
    """返回已授权插件校验会话所需的最小账户状态。

    Args:
        identity: 插件调用身份上下文（允许匿名）。
        request: 指定 ``user_id`` 的类型化账户状态请求。

    Returns:
        报告账户活跃态及活跃状态下邮箱的 ``UserAccountStatusResponse``。

    Raises:
        ValueError: 请求类型无效或 ``user_id`` 非正整数时抛出。
    """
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
    """批量查询最多 500 个活跃用户的显示名。

    Args:
        identity: 插件调用身份上下文。
        request: 携带正整数用户 ID 元组的类型化请求。

    Returns:
        包含匹配活跃用户显示名的 ``UserDisplayNamesResponse``。

    Raises:
        ValueError: 请求格式错误、数量超过 500 或包含非法 ID 时抛出。
        PluginPermissionError: 最终用户身份缺失或不可用时抛出。
    """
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
    """分页列出调用最终用户可见的活跃用户。

    非管理员仅能看到自身记录。

    Args:
        identity: 插件调用身份上下文。
        request: 包含 ``page`` 与 ``page_size`` 的分页请求对象。

    Returns:
        包含当前页摘要与总数的 ``VisibleUsersResponse``。

    Raises:
        ValueError: ``page`` 小于 1 或 ``page_size`` 超出 ``[1, 500]`` 时抛出。
        PluginPermissionError: 最终用户身份缺失或不可用时抛出。
    """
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
    """检查目标用户是否同时拥有所请求的全部权限。

    非管理员仅能查询自身权限，查询他人时直接返回 ``allowed=False``。

    Args:
        identity: 插件调用身份上下文。
        request: 包含 ``user_id`` 与 ``permissions`` 的权限校验请求。

    Returns:
        表示是否全部授权通过的 ``UserPermissionCheckResponse``。

    Raises:
        PluginPermissionError: 最终用户身份缺失或不可用时抛出。
    """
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
