"""LP 权限管理 API 视图处理器（薄控制器，全部业务逻辑委托至 services 层）。"""
from __future__ import annotations

from django.db.models import Count, Q

from src.apps.auth.utils.otpUtils import verify_otp_for_request
from src.apps.core.audit.publisher import default_audit_publisher
from src.apps.core.authz.service import default_authorization_service as authz
from src.apps.permission_manager.engine import list_registered_contexts
from src.apps.permission_manager.models import (
    GroupInheritance,
    PermissionCode,
    PermissionGroup,
)
from src.apps.permission_manager.services.group_service import (
    PermissionServiceError,
    create_group,
    delete_group,
    get_group_detail,
    get_inheritance_graph,
    replace_or_patch_group_nodes,
    save_group_bundle,
    serialize_group_summary,
    update_group_parents,
)
from src.apps.permission_manager.services.role_preset_registry import list_permission_presets
from src.apps.permission_manager.services.track_service import (
    create_track,
    delete_track,
    list_tracks,
    move_user_on_track,
    update_track,
)
from src.apps.permission_manager.services.user_permission_service import (
    get_user_permission_detail,
    inspect_user_permission,
    save_user_permissions_bundle,
    set_user_groups,
    update_user_nodes,
)
from src.apps.permission_manager.util.api_permission import api_permission
from src.apps.user_manager.util.userUtils import get_user_by_id
from src.util.Request import RequestLoadQuery, getClientIp
from src.util.messages import (
    MSG_OTP_VERIFY_FAILED,
    MSG_PARAMS_INCOMPLETE,
    MSG_PERM_GROUP_CREATED,
    MSG_PERM_GROUP_DELETED,
    MSG_PERM_GROUP_UPDATED,
    MSG_PERM_SUPER_GRANT_DENIED,
    MSG_PERM_TRACK_CREATED,
    MSG_PERM_TRACK_DELETED,
    MSG_PERM_TRACK_DEMOTED,
    MSG_PERM_TRACK_PROMOTED,
    MSG_PERM_TRACK_UPDATED,
    MSG_PERM_USER_GROUPS_UPDATED,
    MSG_PERM_USER_NODES_UPDATED,
    MSG_SUCCESS,
)
from src.util.pageUtils import DEFAULT_MAX_PAGE_SIZE, get_max_page, parse_positive_int
from src.util.permissions import (
    PERM_CLUSTER_GROUP_EDIT,
    PERM_PERMISSION_INSPECT,
    PERM_PERMISSION_MANAGE,
    PERM_PERMISSION_READ,
    PERM_USER_MANAGE,
    PERM_USER_READ,
)


def _can_view_member_email(req) -> bool:
    """判断当前操作者是否有权查看权限组成员邮箱。

    Args:
        req: HTTP 或 DRF 请求对象。

    Returns:
        拥有用户读取/管理或集群组编辑权限时返回 True。
    """
    operator_id = get_user_id_from_request(req)
    operator = get_user_by_id(operator_id) if operator_id else None
    if operator is None:
        return False
    return any(
        authz.check_user_permission(operator, perm)
        for perm in (PERM_USER_READ, PERM_USER_MANAGE, PERM_CLUSTER_GROUP_EDIT)
    )
from src.util.requestUtils import get_user_id_from_request
from src.util.response_serializers import api_fail, api_success, i18n_text


def _error_response(exc: PermissionServiceError):
    """将 ``PermissionServiceError`` 转换为标准 API 失败响应。

    Args:
        exc: 服务层抛出的权限业务异常。

    Returns:
        与异常状态码、错误码及消息键匹配的 DRF 失败响应。
    """
    return api_fail(
        message=i18n_text(exc.message_key, fallback=exc.fallback),
        code=exc.code,
        http_status=exc.http_status,
    )


def get_permission_catalog(req):
    """获取权限目录（含核心 i18n key 与插件多语言字典，按 generation 缓存）。

    Args:
        req: HTTP 或 DRF 请求对象。

    Returns:
        包含权限目录条目的 API 成功响应。
    """
    from src.apps.auth.service import get_permission_catalog_items

    return api_success(
        data={"items": get_permission_catalog_items()},
        message=i18n_text(MSG_SUCCESS, fallback="成功"),
    )


@api_permission([PERM_PERMISSION_READ, PERM_PERMISSION_MANAGE, PERM_PERMISSION_INSPECT])
def get_permission_contexts(req):
    """返回全部已注册的内置与插件权限上下文。

    Args:
        req: HTTP 或 DRF 请求对象。

    Returns:
        包含上下文定义列表的 API 成功响应。
    """
    return api_success(data={"items": list_registered_contexts()}, message=i18n_text(MSG_SUCCESS, fallback="成功"))


@api_permission([PERM_PERMISSION_READ, PERM_PERMISSION_MANAGE])
def get_permission_presets(req):
    """返回聚合后的核心与插件权限组预设。

    Args:
        req: HTTP 或 DRF 请求对象。

    Returns:
        包含预设载荷列表的 API 成功响应。
    """
    return api_success(data=list_permission_presets(), message=i18n_text(MSG_SUCCESS, fallback="成功"))


@api_permission([PERM_PERMISSION_READ, PERM_PERMISSION_MANAGE, PERM_USER_READ, PERM_USER_MANAGE])
def list_groups(req):
    """按搜索关键字、状态、内置标记分页列出权限组。

    Args:
        req: HTTP 或 DRF 请求对象。

    Returns:
        包含分页权限组摘要列表的 API 成功响应。
    """
    params = RequestLoadQuery(req)
    page = parse_positive_int(params.get("page"), 1)
    page_size = parse_positive_int(params.get("pageSize"), 20, maximum=DEFAULT_MAX_PAGE_SIZE)
    search = str(params.get("search", "") or "").strip()
    status_filter = str(params.get("status", "all") or "all").strip().lower()
    builtin_filter = str(params.get("builtin", "all") or "all").strip().lower()

    qs = (
        PermissionGroup.objects.select_related("creator")
        .annotate(
            member_count=Count("user_memberships", distinct=True),
            node_count=Count("permission_nodes", distinct=True),
        )
        .order_by("-weight", "id")
    )
    if search:
        qs = qs.filter(
            Q(name__icontains=search)
            | Q(key__icontains=search)
            | Q(description__icontains=search)
        )
    if status_filter == "enabled":
        qs = qs.filter(disable=False)
    elif status_filter == "disabled":
        qs = qs.filter(disable=True)
    if builtin_filter == "builtin":
        qs = qs.filter(builtin=True)
    elif builtin_filter == "custom":
        qs = qs.filter(builtin=False)

    total = qs.count()
    max_page = get_max_page(total, page_size)
    current_page = page if max_page == 0 or page <= max_page else max_page
    offset = max(0, (current_page - 1) * page_size)
    page_groups = list(qs[offset : offset + page_size])

    group_ids = [g.id for g in page_groups]
    parents_map: dict[int, list[str]] = {}
    if group_ids:
        for link in GroupInheritance.objects.filter(child_id__in=group_ids).select_related("parent").order_by("-parent__weight"):
            parents_map.setdefault(link.child_id, []).append(link.parent.key)

    items = [
        serialize_group_summary(
            g,
            member_count=g.member_count,
            node_count=g.node_count,
            parent_keys=parents_map.get(g.id, []),
        )
        for g in page_groups
    ]
    default_audit_publisher.write_access_log(
        get_user_id_from_request(req),
        req,
        "用户权限管理",
        f"获取权限组列表(search={search or '无'}, page={current_page}, pageSize={page_size})",
    )
    return api_success(data={"maxPage": max_page, "currentPage": current_page, "total": total, "list": items})


@api_permission(PERM_PERMISSION_MANAGE)
def create_group_api(req):
    """根据已校验请求载荷创建新权限组。

    Args:
        req: 带有 ``validated_data`` 的 HTTP 或 DRF 请求对象。

    Returns:
        包含新建权限组详情的成功响应或错误响应。
    """
    operator = get_user_by_id(get_user_id_from_request(req))
    data = req.validated_data
    try:
        group = create_group(
            operator,
            name=data.get("name", ""),
            key=data.get("key", ""),
            description=data.get("description", ""),
            weight=data.get("weight", 100),
            badge_color=data.get("badgeColor", ""),
            disable=data.get("disable", False),
            parent_ids=data.get("parentIds", ()),
            parents=data.get("parents"),
            nodes=data.get("nodes", ()),
        )
        return api_success(
            data=get_group_detail(group.id, include_member_email=_can_view_member_email(req)),
            message=i18n_text(MSG_PERM_GROUP_CREATED, fallback="创建成功"),
        )
    except PermissionServiceError as exc:
        return _error_response(exc)


@api_permission([PERM_PERMISSION_READ, PERM_PERMISSION_MANAGE])
def get_group_detail_api(req, group_id: int):
    """获取权限组详情、节点、父级继承关系与生效权限。

    Args:
        req: HTTP 或 DRF 请求对象。
        group_id: 目标权限组 ID。

    Returns:
        包含权限组详情的成功响应或错误响应。
    """
    try:
        detail = get_group_detail(group_id, include_member_email=_can_view_member_email(req))
        default_audit_publisher.write_access_log(
            get_user_id_from_request(req),
            getClientIp(req),
            "用户权限管理",
            f"查看权限组详情(id={group_id})",
        )
        return api_success(data=detail)
    except PermissionServiceError as exc:
        return _error_response(exc)


@api_permission(PERM_PERMISSION_MANAGE)
def update_group_api(req, group_id: int):
    """原子更新权限组：元数据、父级继承与权限节点可在一次请求内一并提交。

    Args:
        req: 带有 ``validated_data`` 的 HTTP 或 DRF 请求对象。
        group_id: 目标权限组 ID。

    Returns:
        包含更新后权限组详情的成功响应或错误响应。
    """
    operator = get_user_by_id(get_user_id_from_request(req))
    data = req.validated_data
    try:
        save_group_bundle(
            operator,
            group_id,
            name=data.get("name") if "name" in data else None,
            description=data.get("description") if "description" in data else None,
            weight=data.get("weight") if "weight" in data else None,
            badge_color=data.get("badgeColor") if "badgeColor" in data else None,
            disable=data.get("disable") if "disable" in data else None,
            parents=data.get("parents") if "parents" in data else None,
            nodes=data.get("nodes") if "nodes" in data else None,
            expected_updated_at=data.get("expectedUpdatedAt"),
            expected_revision=data.get("expectedRevision"),
        )
        return api_success(
            data=get_group_detail(group_id, include_member_email=_can_view_member_email(req)),
            message=i18n_text(MSG_PERM_GROUP_UPDATED, fallback="更新成功"),
        )
    except PermissionServiceError as exc:
        return _error_response(exc)


@api_permission(PERM_PERMISSION_MANAGE)
def delete_group_api(req, group_id: int):
    """校验操作者 OTP 后删除权限组。

    Args:
        req: 携带 OTP 令牌的 HTTP 或 DRF 请求对象。
        group_id: 目标权限组 ID。

    Returns:
        删除成功响应或错误响应。
    """
    data = req.validated_data or {}
    if "code" in data:
        code = data.get("code")
    else:
        code = req.query_params.get("code")
    if code is None:
        return api_fail(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="缺少二次验证令牌"))
    if not verify_otp_for_request(req, code):
        return api_fail(message=i18n_text(MSG_OTP_VERIFY_FAILED, fallback="操作验证失败，请检查您的令牌"))
    operator = get_user_by_id(get_user_id_from_request(req))
    try:
        delete_group(operator, group_id)
        return api_success(message=i18n_text(MSG_PERM_GROUP_DELETED, fallback="权限组已删除"))
    except PermissionServiceError as exc:
        return _error_response(exc)


@api_permission(PERM_PERMISSION_MANAGE)
def update_group_nodes_api(req, group_id: int):
    """替换或增量更新权限组的节点列表。

    Args:
        req: 带有 ``validated_data`` 的 HTTP 或 DRF 请求对象。
        group_id: 目标权限组 ID。

    Returns:
        包含更新后权限组详情的成功响应或错误响应。
    """
    operator = get_user_by_id(get_user_id_from_request(req))
    data = req.validated_data
    try:
        replace_or_patch_group_nodes(
            operator,
            group_id,
            upsert=data.get("upsert", ()),
            remove=data.get("remove", ()),
            replace_all=bool(data.get("replaceAll", False)),
            expected_revision=data.get("expectedRevision"),
        )
        return api_success(
            data=get_group_detail(group_id, include_member_email=_can_view_member_email(req)),
            message=i18n_text(MSG_PERM_GROUP_UPDATED, fallback="更新成功"),
        )
    except PermissionServiceError as exc:
        return _error_response(exc)


@api_permission(PERM_PERMISSION_MANAGE)
def update_group_parents_api(req, group_id: int):
    """替换权限组的父级继承关系。

    Args:
        req: 带有 ``validated_data`` 的 HTTP 或 DRF 请求对象。
        group_id: 目标权限组 ID。

    Returns:
        包含更新后权限组详情的成功响应或错误响应。
    """
    operator = get_user_by_id(get_user_id_from_request(req))
    data = req.validated_data
    try:
        update_group_parents(
            operator,
            group_id,
            data.get("parents", ()),
            expected_revision=data.get("expectedRevision"),
        )
        return api_success(
            data=get_group_detail(group_id, include_member_email=_can_view_member_email(req)),
            message=i18n_text(MSG_PERM_GROUP_UPDATED, fallback="更新成功"),
        )
    except PermissionServiceError as exc:
        return _error_response(exc)


@api_permission([PERM_PERMISSION_READ, PERM_PERMISSION_MANAGE])
def get_groups_graph_api(req):
    """返回权限组继承 DAG 的节点与边。

    Args:
        req: HTTP 或 DRF 请求对象。

    Returns:
        包含继承拓扑图载荷的 API 成功响应。
    """
    return api_success(data=get_inheritance_graph())


@api_permission([PERM_PERMISSION_READ, PERM_PERMISSION_MANAGE, PERM_USER_READ, PERM_USER_MANAGE])
def get_user_permissions_api(req, user_id: int):
    """获取用户的权限组成员、直授节点与生效权限。

    Args:
        req: HTTP 或 DRF 请求对象。
        user_id: 目标用户 ID。

    Returns:
        包含用户权限详情的成功响应或错误响应。
    """
    try:
        return api_success(data=get_user_permission_detail(user_id))
    except PermissionServiceError as exc:
        return _error_response(exc)


@api_permission([PERM_PERMISSION_MANAGE, PERM_USER_MANAGE])
def update_user_groups_api(req, user_id: int):
    """替换用户所属的权限组列表。

    Args:
        req: 带有 ``validated_data`` 的 HTTP 或 DRF 请求对象。
        user_id: 目标用户 ID。

    Returns:
        包含更新后用户权限详情的成功响应或错误响应。
    """
    operator = get_user_by_id(get_user_id_from_request(req))
    data = req.validated_data
    try:
        detail = set_user_groups(
            operator,
            user_id,
            data.get("groups", ()),
            expected_revision=data.get("expectedRevision"),
        )
        return api_success(
            data=detail,
            message=i18n_text(MSG_PERM_USER_GROUPS_UPDATED, fallback="用户权限组已更新"),
        )
    except PermissionServiceError as exc:
        return _error_response(exc)


@api_permission([PERM_PERMISSION_MANAGE, PERM_USER_MANAGE])
def update_user_bundle_api(req, user_id: int):
    """原子更新用户权限：权限组成员关系与个人节点可在一次请求内一并提交。

    修改个人节点必须具备 ``permission.manage`` 权限。

    Args:
        req: 带有 ``validated_data`` 的 HTTP 或 DRF 请求对象。
        user_id: 目标用户 ID。

    Returns:
        包含更新后用户权限详情的成功响应或错误响应。
    """
    operator = get_user_by_id(get_user_id_from_request(req))
    data = req.validated_data
    has_nodes = "nodes" in data and data.get("nodes") is not None
    if has_nodes and not authz.is_superuser(operator) and not authz.check_user_permission(operator, PERM_PERMISSION_MANAGE):
        return api_fail(
            message=i18n_text(MSG_PERM_SUPER_GRANT_DENIED, fallback="缺少修改用户直授节点的权限"),
            code="PERMISSION_DENIED",
            http_status=403,
        )
    try:
        detail = save_user_permissions_bundle(
            operator,
            user_id,
            groups=data.get("groups") if "groups" in data else None,
            nodes=data.get("nodes") if "nodes" in data else None,
            expected_revision=data.get("expectedRevision"),
        )
        return api_success(
            data=detail,
            message=i18n_text(MSG_PERM_USER_GROUPS_UPDATED, fallback="用户权限已更新"),
        )
    except PermissionServiceError as exc:
        return _error_response(exc)


@api_permission(PERM_PERMISSION_MANAGE)
def update_user_nodes_api(req, user_id: int):
    """替换或增量更新用户的直授权限节点。

    Args:
        req: 带有 ``validated_data`` 的 HTTP 或 DRF 请求对象。
        user_id: 目标用户 ID。

    Returns:
        包含更新后用户权限详情的成功响应或错误响应。
    """
    operator = get_user_by_id(get_user_id_from_request(req))
    data = req.validated_data
    try:
        detail = update_user_nodes(
            operator,
            user_id,
            upsert=data.get("upsert", ()),
            remove=data.get("remove", ()),
            replace_all=bool(data.get("replaceAll", False)),
            expected_revision=data.get("expectedRevision"),
        )
        return api_success(
            data=detail,
            message=i18n_text(MSG_PERM_USER_NODES_UPDATED, fallback="用户权限节点已更新"),
        )
    except PermissionServiceError as exc:
        return _error_response(exc)


@api_permission([PERM_PERMISSION_INSPECT, PERM_PERMISSION_MANAGE])
def check_permission_api(req):
    """评估目标用户的权限检查并返回裁决溯源信息。

    Args:
        req: 带有 ``validated_data`` 的 HTTP 或 DRF 请求对象。

    Returns:
        包含权限裁决与溯源链的成功响应或错误响应。
    """
    data = req.validated_data
    try:
        result = inspect_user_permission(
            user_id=data["userId"],
            permission_code=data["permission"],
            contexts=data.get("contexts"),
        )
        return api_success(data=result)
    except PermissionServiceError as exc:
        return _error_response(exc)


@api_permission([PERM_PERMISSION_READ, PERM_PERMISSION_MANAGE, PERM_USER_MANAGE])
def list_tracks_api(req):
    """列出全部权限晋升轨道及其有序步骤。

    Args:
        req: HTTP 或 DRF 请求对象。

    Returns:
        包含轨道定义列表的 API 成功响应。
    """
    return api_success(data={"items": list_tracks()})


@api_permission(PERM_PERMISSION_MANAGE)
def create_track_api(req):
    """创建新的权限晋升轨道。

    Args:
        req: 带有 ``validated_data`` 的 HTTP 或 DRF 请求对象。

    Returns:
        包含新建轨道详情的成功响应或错误响应。
    """
    operator = get_user_by_id(get_user_id_from_request(req))
    data = req.validated_data
    try:
        track = create_track(
            operator,
            name=data["name"],
            key=data.get("key", ""),
            description=data.get("description", ""),
            group_ids=data.get("groupIds", ()),
        )
        return api_success(data=track, message=i18n_text(MSG_PERM_TRACK_CREATED, fallback="晋升轨道已创建"))
    except PermissionServiceError as exc:
        return _error_response(exc)


@api_permission(PERM_PERMISSION_MANAGE)
def update_track_api(req, track_id: int):
    """更新晋升轨道的元数据或有序权限组步骤。

    Args:
        req: 带有 ``validated_data`` 的 HTTP 或 DRF 请求对象。
        track_id: 目标晋升轨道 ID。

    Returns:
        包含更新后轨道详情的成功响应或错误响应。
    """
    operator = get_user_by_id(get_user_id_from_request(req))
    data = req.validated_data
    try:
        track = update_track(
            operator,
            track_id,
            name=data.get("name") if "name" in data else None,
            description=data.get("description") if "description" in data else None,
            group_ids=data.get("groupIds") if "groupIds" in data else None,
        )
        return api_success(data=track, message=i18n_text(MSG_PERM_TRACK_UPDATED, fallback="晋升轨道已更新"))
    except PermissionServiceError as exc:
        return _error_response(exc)


@api_permission(PERM_PERMISSION_MANAGE)
def delete_track_api(req, track_id: int):
    """删除非内置晋升轨道。

    Args:
        req: HTTP 或 DRF 请求对象。
        track_id: 目标晋升轨道 ID。

    Returns:
        删除成功响应或错误响应。
    """
    operator = get_user_by_id(get_user_id_from_request(req))
    try:
        delete_track(operator, track_id)
        return api_success(message=i18n_text(MSG_PERM_TRACK_DELETED, fallback="晋升轨道已删除"))
    except PermissionServiceError as exc:
        return _error_response(exc)


@api_permission([PERM_PERMISSION_MANAGE, PERM_USER_MANAGE])
def promote_user_api(req, track_id: int):
    """将用户晋升至指定轨道的下一个可用权限组。

    Args:
        req: 带有 ``validated_data`` 的 HTTP 或 DRF 请求对象。
        track_id: 目标晋升轨道 ID。

    Returns:
        包含变更结果的成功响应或错误响应。
    """
    operator = get_user_by_id(get_user_id_from_request(req))
    data = req.validated_data
    try:
        result = move_user_on_track(
            operator,
            track_id,
            data["userId"],
            direction="promote",
            contexts=data.get("contexts"),
            expected_revision=data.get("expectedRevision"),
        )
        return api_success(data=result, message=i18n_text(MSG_PERM_TRACK_PROMOTED, fallback="用户已晋升"))
    except PermissionServiceError as exc:
        return _error_response(exc)


@api_permission([PERM_PERMISSION_MANAGE, PERM_USER_MANAGE])
def demote_user_api(req, track_id: int):
    """将用户降级至指定轨道的上一个可用权限组。

    Args:
        req: 带有 ``validated_data`` 的 HTTP 或 DRF 请求对象。
        track_id: 目标晋升轨道 ID。

    Returns:
        包含变更结果的成功响应或错误响应。
    """
    operator = get_user_by_id(get_user_id_from_request(req))
    data = req.validated_data
    try:
        result = move_user_on_track(
            operator,
            track_id,
            data["userId"],
            direction="demote",
            contexts=data.get("contexts"),
            expected_revision=data.get("expectedRevision"),
        )
        return api_success(data=result, message=i18n_text(MSG_PERM_TRACK_DEMOTED, fallback="用户已降级"))
    except PermissionServiceError as exc:
        return _error_response(exc)
