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


def _active_user(user_id: int, *, permission_versions=False, primary_role=False, include_profile=True, include_email=True):
    """单次主库读取活跃账户、最小资料与可选权威权限版本，不跨操作缓存账户。"""
    from django.db.models import OuterRef, Q, Subquery
    from django.utils import timezone
    from src.apps.user_manager.models import User

    fields = ("id", "disable", "userName")
    if include_profile:
        fields += ("realName", "avatar")
        if include_email:
            fields += ("email",)
    queryset = User.objects.filter(id=user_id, disable=False).only(*fields)
    if permission_versions:
        from src.apps.auth.service import CACHE_STATE_KEY
        from src.apps.permission_manager.models import PermissionCacheState, UserPermissionRevision

        state = PermissionCacheState.objects.filter(key=CACHE_STATE_KEY)
        queryset = queryset.annotate(
            _permission_generation=Subquery(state.values("version")[:1]),
            _permission_state_dirty=Subquery(state.values("dirty")[:1]),
            _permission_revision=Subquery(
                UserPermissionRevision.objects.filter(user_id=OuterRef("pk")).values("revision")[:1]
            ),
        )
    if primary_role:
        from src.apps.permission_manager.models import UserGroupMembership
        live_groups = UserGroupMembership.objects.filter(
            Q(expires_at__isnull=True) | Q(expires_at__gt=timezone.now()),
            user_id=OuterRef("pk"), group__disable=False,
        ).order_by("-group__weight", "group_id")
        queryset = queryset.annotate(_live_primary_role=Subquery(live_groups.values("group_id")[:1]))
    return queryset.first()


def _actor(identity: PluginInvocationIdentity, *, permission_versions=False, primary_role=False, include_email=True):
    """解析宿主提供的最终用户。即使是同一 HTTP/SSE 调用也重新查账户状态。"""
    if identity.final_user_id is None:
        raise PluginPermissionError("系统服务调用缺少最终用户身份")
    user = _active_user(identity.final_user_id, permission_versions=permission_versions, primary_role=primary_role, include_email=include_email)
    if user is None:
        raise PluginPermissionError("最终用户不可用")
    return user


def _principal_for_active_user(user):
    """复用本次操作已核验的账户和同步读取的权威权限版本，绝不跨操作缓存主体。"""
    from src.apps.auth.service import get_permission_snapshot
    from src.apps.core.contracts.auth import AuthPrincipal

    versions = None
    if not user._permission_state_dirty:
        generation = user._permission_generation
        revision = user._permission_revision
        versions = (
            f"db{int(generation)}" if generation is not None else "db1",
            f"u{int(revision)}" if revision is not None else "u1",
        )
    snapshot = get_permission_snapshot(user.id, versions=versions)
    return AuthPrincipal.from_user(
        user_id=user.id, username=str(user.userName or ""),
        is_superuser=snapshot.is_superuser, role_ids=snapshot.group_ids,
        max_weight=snapshot.max_weight, permission_snapshot=snapshot,
    )


def active_plugin_principal(user_id: int):
    """为指定用户构造权威权限快照下的认证主体；账户不可用时返回 None。"""
    user = _active_user(user_id, permission_versions=True, include_profile=False)
    return None if user is None else _principal_for_active_user(user)


def _can_manage_users(user) -> bool:
    """按本次账户及权限快照执行原有 user.manage/超管 ACL。"""
    from src.apps.core.authz.service import default_authorization_service

    principal = _principal_for_active_user(user)
    return principal.is_superuser or default_authorization_service.check_principal(principal, "user.manage").allowed


def _summary(user, *, include_email: bool = True) -> UserSummary:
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
        email=str(user.email or "") if include_email else "",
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
    if type(request) is not CurrentUserProfileRequest or type(request.identity_only) is not bool:
        raise ValueError("当前用户资料请求无效")
    if request.identity_only:
        if identity.final_user_id is None:
            raise PluginPermissionError("系统服务调用缺少最终用户身份")
        principal = active_plugin_principal(identity.final_user_id)
        if principal is None:
            raise PluginPermissionError("最终用户不可用")
        return CurrentUserProfile(
            user_id=principal.user_id, username=principal.username, is_superuser=principal.is_superuser,
            real_name="", email="", avatar="", role_id=None,
        )
    user = _actor(identity, permission_versions=True, primary_role=True)
    principal = _principal_for_active_user(user)
    snapshot = principal.permission_snapshot
    primary_id = snapshot.memberships[0].group_id if snapshot.memberships else None
    # 通常同一次主库查询已确认主角色；不一致时兼容旧服务再次核对候选组。
    if primary_id is not None and primary_id != user._live_primary_role:
        from src.apps.permission_manager.models import PermissionGroup
        if not PermissionGroup.objects.filter(id=primary_id, disable=False).exists():
            primary_id = None
    return CurrentUserProfile(
        user_id=int(user.id),
        username=str(user.userName or ""),
        real_name=str(user.realName or ""),
        email=str(user.email or ""),
        avatar=str(user.avatar or ""),
        role_id=primary_id,
        is_superuser=principal.is_superuser,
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
    if type(request) is not UserSummariesRequest or type(request.presentation_only) is not bool:
        raise ValueError("用户摘要请求无效")
    include_email = not request.presentation_only
    actor = _actor(identity, permission_versions=True, include_email=include_email)
    requested_ids = tuple(dict.fromkeys(int(user_id) for user_id in request.user_ids))
    if not requested_ids:
        return UserSummariesResponse(users=())
    by_id = {actor.id: _summary(actor, include_email=include_email)} if actor.id in requested_ids else {}
    other_ids = tuple(uid for uid in requested_ids if uid != actor.id)
    if other_ids and _can_manage_users(actor):
        from src.apps.user_manager.models import User

        queryset = User.objects.filter(id__in=other_ids, disable=False)
        fields = ("id", "userName", "realName", "avatar") + (("email",) if include_email else ())
        by_id.update({
            int(user.id): _summary(user, include_email=include_email)
            for user in queryset.only(*fields)
        })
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
    _actor(identity, include_email=False)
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
    actor = _actor(identity, permission_versions=True)
    page, page_size = int(request.page), int(request.page_size)
    if page < 1 or not 1 <= page_size <= 500:
        raise ValueError("用户分页范围无效")
    from src.apps.user_manager.models import User

    queryset = User.objects.filter(disable=False).order_by("id")
    if not _can_manage_users(actor):
        return VisibleUsersResponse(users=(_summary(actor),) if page == 1 else (), total=1)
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
    from src.apps.core.authz.service import default_authorization_service

    if identity.final_user_id is None:
        raise PluginPermissionError("系统服务调用缺少最终用户身份")
    actor = active_plugin_principal(identity.final_user_id)
    if actor is None:
        raise PluginPermissionError("最终用户不可用")
    if (type(request.user_id) is not int or request.user_id <= 0
            or type(request.permissions) is not tuple or not request.permissions
            or any(type(code) is not str or not code.strip() for code in request.permissions)):
        return UserPermissionCheckResponse(allowed=False)
    own = request.user_id == actor.user_id
    principal = actor
    if not own:
        if not default_authorization_service.check_principal(actor, "user.manage").allowed:
            return UserPermissionCheckResponse(allowed=False)
        principal = active_plugin_principal(request.user_id)
        if principal is None:
            return UserPermissionCheckResponse(allowed=False)
    allowed = all(
        default_authorization_service.check_principal(principal, permission).allowed
        for permission in request.permissions
    )
    return UserPermissionCheckResponse(
        allowed=allowed,
        self_is_superuser=allowed and own and principal.is_superuser,
    )


def _is_identity_check(identity, request, response):
    """判断调用是否为仅取身份的 profile.read：响应不含任何资料字段且归属最终用户本人。"""
    return (
        type(request) is CurrentUserProfileRequest and request.identity_only is True
        and type(response) is CurrentUserProfile and response.user_id == identity.final_user_id
        and response.real_name == response.email == response.avatar == "" and response.role_id is None
    )


def _is_self_permission_granted(identity, request, response):
    """判断调用是否为对最终用户本人的权限自检且结论为放行。"""
    return (
        type(request) is UserPermissionCheckRequest and request.user_id == identity.final_user_id
        and type(response) is UserPermissionCheckResponse and response.allowed is True
    )


def _is_presentation_summary(identity, request, response):
    """仅将不含联系方式的授权展示摘要视为例行读取。"""
    return (
        identity.final_user_id is not None
        and type(request) is UserSummariesRequest and request.presentation_only is True
        and type(response) is UserSummariesResponse
        and all(row.email == "" and row.user_id in request.user_ids for row in response.users)
    )


def _is_display_names(identity, request, response):
    """已授权的最小显示名查询不是业务操作事件。"""
    return (
        identity.final_user_id is not None and type(request) is UserDisplayNamesRequest
        and type(response) is UserDisplayNamesResponse
        and all(row.user_id in request.user_ids for row in response.users)
    )


USERS_PLUGIN_SERVICE = SystemServiceSpec(
    name="users",
    operations=(
        SystemOperationSpec(
            name="profile.read",
            request_type=CurrentUserProfileRequest,
            response_type=CurrentUserProfile,
            handler=read_current_user_profile,
            is_routine_read=_is_identity_check,
            effect="read",
            audit="sensitive_read",
        ),
        SystemOperationSpec(
            name="summaries.read",
            request_type=UserSummariesRequest,
            response_type=UserSummariesResponse,
            handler=read_user_summaries,
            is_routine_read=_is_presentation_summary,
            effect="read",
            audit="sensitive_read",
        ),
        SystemOperationSpec(
            name="display_names.read",
            request_type=UserDisplayNamesRequest,
            response_type=UserDisplayNamesResponse,
            handler=read_user_display_names,
            is_routine_read=_is_display_names,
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
            is_routine_read=_is_self_permission_granted,
            effect="read",
            audit="sensitive_read",
        ),
    ),
)
