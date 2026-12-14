from django.apps import apps
from django.core.cache import cache
from django.db import transaction
from django.db.models import Q
from django.http import HttpRequest

from src.apps.permission_manager.util.api_permission import api_permission
from src.util.permissions import (
    PERM_CLUSTER_GROUP_EDIT,
    PERM_USER_MANAGE,
    PERM_USER_READ,
    PERM_USER_SECURITY_MANAGE,
)
from src.apps.screen.utils import screenUtil
from src.apps.user_manager.models import User
from src.apps.user_manager.util.userUtils import get_user_by_id, write_user_new_password_to_database, username_exists, \
    real_name_exists, email_exists, uid_exists, normalize_phone, phone_exists, mask_phone
from src.apps.permission_manager.engine import compile_user_snapshot
from src.apps.permission_manager.models import PermissionGroup, UserGroupMembership
from src.apps.core.audit.publisher import default_audit_publisher
from src.apps.auth.models import UserLoginDevice, UserSessionRevocationEvent
from src.apps.auth.services.login_devices import revoke_all_user_sessions
from src.apps.auth.services.session_revocation_events import record_user_sessions_revoked
from src.apps.auth.services.two_factor import unbind_two_factor, user_two_factor_methods, verify_two_factor_for_request
from src.apps.auth.utils.otpUtils import verify_otp_for_request
from src.util.cache_keys import CACHE_KEY_USER_DISABLED
from src.util.pageUtils import DEFAULT_MAX_PAGE_SIZE, get_max_page, get_page_content, parse_positive_int
from src.util.response_serializers import api_success, api_fail, api_error, i18n_text
from src.util.messages import MSG_JSON_PARSE_FAILED, MSG_OTP_VERIFY_FAILED, MSG_PARAMS_INCOMPLETE, MSG_PERM_GROUP_NOT_FOUND, MSG_TWO_FACTOR_VERIFY_FAILED, MSG_USER_CANNOT_DELETE_BUILTIN, MSG_USER_CANNOT_DELETE_CURRENT, MSG_USER_CANNOT_DELETE_SUPERUSER, MSG_USER_CANNOT_DISABLE_BUILTIN, MSG_USER_CANNOT_DISABLE_SELF, MSG_USER_CREATED, MSG_USER_CREATE_FAILED, MSG_USER_DELETED, MSG_USER_EMAIL_TAKEN, MSG_USER_NOT_FOUND, MSG_USER_PASSWORD_INVALID, MSG_USER_REAL_NAME_TAKEN, MSG_USER_SUPER_PERM_CREATE_DENIED, MSG_USER_SUPER_PERM_GRANT_DENIED, MSG_USER_SUPER_PERM_REVOKE_DENIED, MSG_USER_UPDATED, MSG_USER_USERNAME_TAKEN
from src.util.logger import Log
from src.util.passwordUtils import verifyPasswordRules, encrypt_password
from src.util.password_transport import PasswordTransportError, read_transport_password
from src.util.requestUtils import get_user_id_from_request
from src.apps.core.authz.service import default_authorization_service as authz
from src.apps.user_manager.api._current_user import resolve_current_user
from src.apps.user_manager.services.admin_guard import (
    role_exceeds_operator,
    snapshot_exceeds_operator,
    target_exceeds_operator,
)

config = apps.get_app_config('setting').get_config
DISABLED_USER_CACHE_PREFIX = CACHE_KEY_USER_DISABLED
NODE_TOKEN_CACHE_PREFIX = "node_token"
#: 未指定角色时新用户回退到的内置角色 key（见 permission_manager.default_roles）。
DEFAULT_USER_ROLE_KEY = "user"
_MISSING = object()


def _invalidate_disabled_user_cache(user_id):
    cache.delete(f"{DISABLED_USER_CACHE_PREFIX}:{user_id}")


def _publish_user_event(event_name: str, payload: dict) -> None:
    """向插件总线广播用户生命周期事件（非阻断）。

    user.updated / user.disabled 走此入口：事件名在冻结契约内校验，
    载荷不含凭据，发布失败仅记日志不影响用户管理主流程。
    """
    try:
        from src.apps.core.events.host_publish import host_publish_plugin_event

        host_publish_plugin_event(event_name, payload)
    except Exception as exc:
        Log.warning(f"{event_name} 插件事件发布失败: {exc}")


def _normalize_optional_text(value):
    if value is None:
        return None
    value = str(value).strip()
    return value or None


def _node_token_cache_key(node_uuid) -> str:
    return f"{NODE_TOKEN_CACHE_PREFIX}_{node_uuid}"


def _delete_node_token_cache(node_uuids) -> None:
    keys = [_node_token_cache_key(node_uuid) for node_uuid in node_uuids]
    if keys:
        cache.delete_many(keys)


def _get_user_role(user) -> PermissionGroup | None:
    """获取用户权重最高的生效权限组。"""
    ugm = (
        UserGroupMembership.objects.filter(user=user, group__disable=False)
        .select_related("group")
        .order_by("-group__weight", "group_id")
        .first()
    )
    return ugm.group if ugm else None


def _get_user_groups(user) -> list[dict]:
    memberships = (
        UserGroupMembership.objects.filter(user=user, group__disable=False)
        .select_related("group")
        .order_by("-group__weight", "group_id")
    )
    return [
        {
            "id": m.group_id,
            "key": m.group.key,
            "name": m.group.name,
            "nameKey": m.group.name_key,
            "weight": m.group.weight,
            "badgeColor": m.group.badge_color,
            "contexts": m.contexts or {},
            "expiresAt": m.expires_at,
        }
        for m in memberships
    ]


def _get_user_permission_group_id(user) -> int | None:
    """获取用户主权限组 ID。"""
    group = _get_user_role(user)
    return group.id if group else None


def _role_exceeds_operator(operator: User, role_id: int | None) -> bool:
    """非超管分配角色时，禁止授予超出自身权限集合的角色。"""
    return role_exceeds_operator(operator, role_id)


def _target_exceeds_operator(operator: User, target: User) -> bool:
    """判断目标账户权限是否高于或超出当前非超管操作者（含超管与内置账户）。"""
    return target_exceeds_operator(operator, target)


def _final_state_exceeds_operator(operator: User, user_id: int) -> bool:
    """事务内后置校验：写入后的用户最终权限（含个人节点与继承）是否超出操作者天花板。

    必须绕过共享缓存读取，才能看到同一事务内尚未提交的成员关系与节点变更。

    :param operator: 操作者用户
    :param user_id: 目标用户 ID
    :return: 是否超出操作者权限范围
    """
    if authz.is_superuser(operator):
        return False
    snapshot = compile_user_snapshot(int(user_id), use_cache=False)
    return snapshot.is_superuser or snapshot_exceeds_operator(
        operator,
        snapshot,
        compile_target_at=lambda dt: compile_user_snapshot(int(user_id), now=dt, use_cache=False),
        compile_operator_at=lambda dt: compile_user_snapshot(operator.id, now=dt, use_cache=False),
    )


def _check_and_reassign_drift_profiles(user_id: int, recipient_id: int | None) -> tuple[bool, str]:
    """禁用用户前处理其漂移检测配置归属。"""
    try:
        from src.apps.group.drift.models import DriftProfile
    except Exception:
        return True, ""

    profiles = DriftProfile.objects.filter(created_by_id=user_id)
    if not profiles.exists():
        return True, ""

    recipient = None
    if recipient_id:
        recipient = User.objects.filter(id=recipient_id).first()
        if recipient is None:
            return False, "漂移检测配置接收用户不存在"
        if recipient.disable:
            return False, "漂移检测配置接收用户已禁用"
    else:
        recipient = User.objects.filter(id=1).first()
        if recipient is None or recipient.disable:
            return False, "漂移检测配置需要指定可用接收用户"

    count = profiles.update(created_by=recipient)
    return True, f"已将 {count} 个漂移检测配置移交给 {recipient.userName}"


@api_permission([PERM_USER_READ, PERM_USER_MANAGE, PERM_CLUSTER_GROUP_EDIT])
def getUserList(req: HttpRequest):
    params = req.validated_query_params or req.query_params
    page = parse_positive_int(params.get("page"), 1)
    pageSize = parse_positive_int(params.get("pageSize"), 20, maximum=DEFAULT_MAX_PAGE_SIZE)
    search = (params.get("search") or "").strip()
    if search:
        result = User.objects.filter(
            Q(userName__icontains=search)
            | Q(realName__icontains=search)
            | Q(email__icontains=search)
            | Q(phone__icontains=search)
        )
    else:
        result = User.objects.all()
    pageQuery = get_page_content(result, page, pageSize)
    maxPage = get_max_page(result.count(), pageSize)
    items = []
    if pageQuery:
        user_ids = [item.get("id") for item in pageQuery]
        groups_by_user: dict[int, list[dict]] = {}
        for membership in (
            UserGroupMembership.objects.filter(user_id__in=user_ids, group__disable=False)
            .select_related("group")
            .order_by("-group__weight", "group_id")
        ):
            groups_by_user.setdefault(membership.user_id, []).append({
                "id": membership.group_id,
                "key": membership.group.key,
                "name": membership.group.name,
                "nameKey": membership.group.name_key,
                "weight": membership.group.weight,
                "badgeColor": membership.group.badge_color,
                "contexts": membership.contexts or {},
                "expiresAt": membership.expires_at,
            })
        for item in pageQuery:
            user_groups = groups_by_user.get(item.get("id"), [])
            primary = user_groups[0] if user_groups else None
            items.append({
                "id": item.get("id"),
                "userName": item.get("userName"),
                "realName": item.get("realName"),
                "email": item.get("email"),
                "phone": item.get("phone"),
                "createdAt": item.get("createdAt"),
                "lastLoginTime": item.get("lastLoginTime"),
                "lastLoginIP": item.get("lastLoginIP"),
                "groups": user_groups,
                "groupIds": [g["id"] for g in user_groups],
                "primaryGroupName": primary["name"] if primary else None,
                "disable": item.get("disable"),
                "maxLoginDevices": item.get("maxLoginDevices"),
            })
    default_audit_publisher.write_access_log(
        get_user_id_from_request(req),
        req,
        "用户管理",
        f"获取用户列表(搜索条件: {search if search else '无'} 页码: {page} 页大小: {pageSize})"
    )
    return api_success(data={
        "maxPage": maxPage,
        "currentPage": page if maxPage == 0 or page <= maxPage else maxPage,
        "list": items
    })


@api_permission(PERM_USER_MANAGE)
def addUser(req: HttpRequest):
    req_json = req.validated_data
    userName = req_json.get("userName", "")
    realName = _normalize_optional_text(req_json.get("realName"))
    email = _normalize_optional_text(req_json.get("email"))
    phone = normalize_phone(req_json.get("phone"))
    try:
        password = read_transport_password(
            req,
            req_json,
            plaintext_field="password",
            encrypted_field="encrypted_password",
        )
    except PasswordTransportError:
        return api_fail(message=i18n_text(MSG_USER_PASSWORD_INVALID, fallback="密码传输格式不正确"), code="PASSWORD_TRANSPORT_INVALID", http_status=400)
    disable = req_json.get("disable", False)
    raw_group_ids = req_json.get("groupIds")
    max_login_devices = req_json.get("maxLoginDevices", 3)
    if not (userName and password):
        return api_fail(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))
    if username_exists(userName):
        return api_fail(message=i18n_text(MSG_USER_USERNAME_TAKEN, fallback="用户已存在"))
    if realName and real_name_exists(realName):
        return api_fail(message=i18n_text(MSG_USER_REAL_NAME_TAKEN, fallback="该用户已有账户"))
    if email and email_exists(email):
        return api_fail(message=i18n_text(MSG_USER_EMAIL_TAKEN, fallback="邮箱已使用过"))
    if phone and phone_exists(phone):
        return api_fail(message="手机号已被使用")

    target_groups: list[PermissionGroup] = []
    if raw_group_ids:
        unique_ids = list(dict.fromkeys(int(gid) for gid in raw_group_ids))
        target_groups = list(PermissionGroup.objects.filter(id__in=unique_ids))
        if len(target_groups) != len(unique_ids):
            return api_fail(message=i18n_text(MSG_PERM_GROUP_NOT_FOUND, fallback="权限组不存在"))
    else:
        default_group = PermissionGroup.objects.filter(key=DEFAULT_USER_ROLE_KEY, disable=False).first()
        if default_group is not None:
            target_groups = [default_group]

    user, error = resolve_current_user(req)
    if error:
        return error
    for grp in target_groups:
        if authz.is_group_superuser(grp.id) and not authz.is_superuser(user):
            default_audit_publisher.write_system_log(2, "用户管理", f"用户{user.userName}({user.id})尝试创建带超管组的账户被拒绝")
            return api_fail(message=i18n_text(MSG_USER_SUPER_PERM_CREATE_DENIED, fallback="非法操作：非超管账户无法创建带超管权限的账户"), http_status=403)
        if _role_exceeds_operator(user, grp.id):
            default_audit_publisher.write_system_log(2, "用户管理", f"用户{user.userName}({user.id})尝试创建拥有超出自身权限组的账户被拒绝")
            return api_fail(
                message=i18n_text(MSG_USER_SUPER_PERM_CREATE_DENIED, fallback="非法操作：无法为新用户分配超出自身权限的组"),
                code="PERMISSION_ESCALATION_DENIED",
                http_status=403,
            )
    pv, pv_msg = verifyPasswordRules(password, config().security.password_level)
    if not pv:
        return api_fail(message=i18n_text(MSG_USER_PASSWORD_INVALID, fallback=f"密码不符合安全要求（{pv_msg}）", detail=pv_msg))
    hashed_password, salt = encrypt_password(password)
    from src.apps.permission_manager.services.group_service import _acquire_inheritance_graph_lock
    from src.apps.permission_manager.services.user_permission_service import _bump_user_revision

    with transaction.atomic():
        _acquire_inheritance_graph_lock()
        createUser = User.objects.create(
            userName=userName,
            realName=realName,
            email=email,
            phone=phone,
            password=hashed_password,
            passwordSalt=salt,
            disable=disable,
            maxLoginDevices=max_login_devices,
        )
        if not createUser:
            return api_fail(message=i18n_text(MSG_USER_CREATE_FAILED, fallback="用户创建失败"))
        for grp in target_groups:
            UserGroupMembership.objects.get_or_create(
                user=createUser,
                group=grp,
                context_hash="global",
                defaults={"contexts": {}, "created_by": user},
            )
        _bump_user_revision(createUser.id)
        if _final_state_exceeds_operator(user, createUser.id):
            default_audit_publisher.write_system_log(2, "用户管理", f"用户{user.userName}({user.id})尝试创建权限超出自身范围的账户被拒绝")
            transaction.set_rollback(True)
            return api_fail(
                message=i18n_text(MSG_USER_SUPER_PERM_CREATE_DENIED, fallback="非法操作：新账户的最终权限超出自身范围"),
                code="PERMISSION_ESCALATION_DENIED",
                http_status=403,
            )
        default_audit_publisher.write_audit(
            user,
            "创建用户",
            "用户管理",
            f"用户名:{userName} 真实姓名: {realName} 邮箱: {email} 禁用: {disable}"
        )
        _created_uid = createUser.id
        _created_uname = createUser.userName
        transaction.on_commit(lambda uid=_created_uid: _invalidate_disabled_user_cache(uid))
        transaction.on_commit(screenUtil.new_user)
        transaction.on_commit(
            lambda uid=_created_uid, uname=_created_uname: _publish_user_event(
                "user.created", {"user_id": uid, "userName": uname}
            )
        )
    return api_success(message=i18n_text(MSG_USER_CREATED, fallback="用户创建成功"))


@api_permission(PERM_USER_MANAGE)
def delUser(req: HttpRequest, user_id=None):
    userId = user_id
    code = req.query_params.get("code")
    if not userId or code is None:
        req_json = req.validated_data
        if not userId:
            userId = req_json.get("id")
        if code is None:
            code = req_json.get("code")
    if not userId:
        return api_fail(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))
    try:
        userId = int(userId)
    except (TypeError, ValueError):
        return api_fail(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))
    # 二次验证按系统统一非严格 step-up 口径：未绑定操作者免验、已绑定必须
    # 有效码（空码/缺码在 verify_two_factor 内判失败）。此处不得强制 code
    # 非空，否则未绑定 2FA 的操作者（含首装 admin）无法删除任何用户。
    if not verify_otp_for_request(req, code):
        return api_fail(message=i18n_text(MSG_OTP_VERIFY_FAILED, fallback="操作验证失败，请检查您的手机令牌"))
    operator_id = get_user_id_from_request(req)
    if userId == operator_id:
        return api_fail(message=i18n_text(MSG_USER_CANNOT_DELETE_CURRENT, fallback="不能删除当前登录用户"))
    if userId == 1:
        return api_error(message=i18n_text(MSG_USER_CANNOT_DELETE_BUILTIN, fallback="不能删除id为1的用户"))
    Node = apps.get_model("node_manager", "Node")
    with transaction.atomic():
        query = User.objects.select_for_update().filter(id=userId).first()
        if not query:
            return api_fail(message=i18n_text(MSG_USER_NOT_FOUND, fallback="用户不存在"))
        target_role = _get_user_role(query)
        if target_role is not None and authz.is_group_superuser(target_role.id):
            return api_fail(message=i18n_text(MSG_USER_CANNOT_DELETE_SUPERUSER, fallback="不能删除拥有All权限的用户"))
        operator = get_user_by_id(operator_id)
        if operator is not None and target_exceeds_operator(operator, query):
            default_audit_publisher.write_system_log(2, "用户管理", f"用户{operator.userName}({operator.id})尝试删除高权限用户{query.userName}({query.id})被拒绝")
            return api_fail(
                message=i18n_text(MSG_USER_CANNOT_DELETE_SUPERUSER, fallback="不能删除权限高于自身的账户"),
                code="PERMISSION_ESCALATION_DENIED",
                http_status=403,
            )
        created_node_uuids = list(Node.objects.filter(creator_id=userId).values_list("uuid", flat=True))
        revoke_all_user_sessions(query.id, reason=UserLoginDevice.REVOKED_BY_USER)
        default_audit_publisher.write_audit(
            operator_id,
            "删除用户",
            "用户管理",
            f"{query.userName}(uid:{query.id})"
        )
        # 身份事件：删除用户必须广播会话吊销（P1-13），订阅插件据此清理
        # 该用户的派生状态；与 revoke_all_user_sessions 同事务记录，
        # 提交后投递（record_user_sessions_revoked 自带 on_commit）。
        record_user_sessions_revoked(
            user_id=query.id,
            reason=UserSessionRevocationEvent.REASON_DELETED,
        )
        query.delete()
        transaction.on_commit(lambda user_id=userId: _invalidate_disabled_user_cache(user_id))
        transaction.on_commit(lambda node_uuids=created_node_uuids: _delete_node_token_cache(node_uuids))
        transaction.on_commit(screenUtil.remove_user)
    return api_success(message=i18n_text(MSG_USER_DELETED, fallback="用户已删除"))


@api_permission([PERM_USER_READ, PERM_USER_MANAGE])
def getUserPermission(req: HttpRequest, user_id=None):
    userId = user_id
    if not userId:
        try:
            req_json = req.validated_data
        except Exception as e:
            Log.warning(f"getUserPermission JSON 解析失败: {e}")
            return api_error(message=i18n_text(MSG_JSON_PARSE_FAILED, fallback=f"JSON解析失败:{e}", detail=str(e)))
        userId = req_json.get("id")
    if not userId:
        return api_fail(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))
    query = get_user_by_id(userId)
    if not uid_exists(userId):
        return api_fail(message=i18n_text(MSG_USER_NOT_FOUND, fallback="用户不存在"), http_status=404)
    groups = _get_user_groups(query)
    default_audit_publisher.write_access_log(get_user_id_from_request(req), req, "用户管理", f"获取用户权限：{query.userName}(uid:{userId})")
    return api_success(data={
        "groups": groups,
        "groupIds": [g["id"] for g in groups],
    })


@api_permission([PERM_USER_READ, PERM_USER_MANAGE])
def getUserInfo(req: HttpRequest, user_id=None):
    userId = user_id
    if not userId:
        req_json = req.validated_data
        userId = req_json.get("id")
    if not userId:
        return api_fail(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))
    query = get_user_by_id(userId)
    if not query:
        return api_fail(message=i18n_text(MSG_USER_NOT_FOUND, fallback="用户不存在"))
    groups = _get_user_groups(query)
    default_audit_publisher.write_access_log(get_user_id_from_request(req), req, "用户管理", f"获取用户信息：{query.userName}(uid:{userId})")
    return api_success(data={
        "id": query.id,
        "userName": query.userName,
        "realName": query.realName,
        "email": query.email,
        "phone": query.phone,
        "groups": groups,
        "groupIds": [g["id"] for g in groups],
        "disable": query.disable,
        "maxLoginDevices": query.maxLoginDevices,
    })


@api_permission(PERM_USER_MANAGE)
def setUserInfo(req: HttpRequest, user_id=None):
    req_json = req.validated_data
    userId = user_id or req_json.get("id")
    data = req_json.get("data")
    if not (userId and data):
        return api_fail(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))
    try:
        userId = int(userId)
    except (TypeError, ValueError):
        return api_fail(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))
    user, error = resolve_current_user(req)
    if error:
        return error
    operator_id = get_user_id_from_request(req)

    from src.apps.permission_manager.services.group_service import _acquire_inheritance_graph_lock
    from src.apps.permission_manager.services.user_permission_service import _bump_user_revision

    with transaction.atomic():
        _acquire_inheritance_graph_lock()
        target_user = User.objects.select_for_update().filter(id=userId).first()
        if not target_user:
            return api_fail(message=i18n_text(MSG_USER_NOT_FOUND, fallback="用户不存在"))

        # 角色 ID 在后续分支里会反复用到，先取一次缓存下来
        current_role = _get_user_role(target_user)
        current_role_id = current_role.id if current_role else None
        audit_entries = []
        password_to_write = None
        role_changed = False
        new_role = None
        disable_changed = False

        userName = str(data.get("userName") or "").strip()
        if userName and userName != target_user.userName:
            if username_exists(userName):
                return api_fail(message=i18n_text(MSG_USER_USERNAME_TAKEN, fallback="用户已存在"))
            audit_entries.append((
                "修改用户名",
                f"被操作用户：{target_user.userName}(id: {target_user.id}) 数据：{target_user.userName}-->{userName}",
            ))
            target_user.userName = userName

        if "realName" in data:
            realName = _normalize_optional_text(data.get("realName"))
            if realName != target_user.realName:
                if realName and real_name_exists(realName):
                    return api_fail(message=i18n_text(MSG_USER_REAL_NAME_TAKEN, fallback="用户已存在"))
                audit_entries.append((
                    "修改真实姓名",
                    f"被操作用户：{target_user.userName}(id: {target_user.id}) 数据：{target_user.realName}-->{realName}",
                ))
                target_user.realName = realName

        # 目标账户权限高于当前操作者（含超管、内置账户或持有操作者不具备权限的账户）时，
        # 不做一刀切全字段拒绝，仅严格拦截可导致接管或锁定的凭据/状态变更（改密、改邮箱、禁用、改角色）。
        target_is_higher_priv = target_user.id != user.id and _target_exceeds_operator(user, target_user)

        if "email" in data:
            email = _normalize_optional_text(data.get("email"))
            if email != target_user.email:
                if target_is_higher_priv:
                    default_audit_publisher.write_system_log(2, "用户管理", f"用户{user.userName}({user.id})尝试修改高权限用户{target_user.userName}({target_user.id})邮箱被拒绝")
                    return api_fail(
                        message=i18n_text(MSG_USER_SUPER_PERM_GRANT_DENIED, fallback="非法操作：普通管理员不可修改超管或更高权限账户的邮箱"),
                        code="PERMISSION_ESCALATION_DENIED",
                        http_status=403,
                    )
                if email and email_exists(email):
                    return api_fail(message=i18n_text(MSG_USER_EMAIL_TAKEN, fallback="邮箱已在使用中"))
                audit_entries.append((
                    "更新邮箱",
                    f"被操作用户：{target_user.userName}(id: {target_user.id}) 数据：{target_user.email}-->{email}",
                ))
                target_user.email = email

        if "phone" in data:
            phone = normalize_phone(data.get("phone"))
            if phone != target_user.phone:
                if target_is_higher_priv:
                    default_audit_publisher.write_system_log(2, "用户管理", f"用户{user.userName}({user.id})尝试修改高权限用户{target_user.userName}({target_user.id})手机号被拒绝")
                    return api_fail(
                        message=i18n_text(MSG_USER_SUPER_PERM_GRANT_DENIED, fallback="非法操作：普通管理员不可修改超管或更高权限账户的手机号"),
                        code="PERMISSION_ESCALATION_DENIED",
                        http_status=403,
                    )
                if phone and phone_exists(phone, exclude_user_id=target_user.id):
                    return api_fail(message="手机号已在使用中")
                audit_entries.append((
                    "更新手机号",
                    f"被操作用户：{target_user.userName}(id: {target_user.id}) 数据：{mask_phone(target_user.phone)}-->{mask_phone(phone)}",
                ))
                target_user.phone = phone

        try:
            password = read_transport_password(
                req,
                data,
                plaintext_field="password",
                encrypted_field="encrypted_password",
            )
        except PasswordTransportError:
            return api_fail(message=i18n_text(MSG_USER_PASSWORD_INVALID, fallback="密码传输格式不正确"), code="PASSWORD_TRANSPORT_INVALID", http_status=400)
        if password:
            if target_is_higher_priv:
                default_audit_publisher.write_system_log(2, "用户管理", f"用户{user.userName}({user.id})尝试修改高权限用户{target_user.userName}({target_user.id})密码被拒绝")
                return api_fail(
                    message=i18n_text(MSG_USER_SUPER_PERM_GRANT_DENIED, fallback="非法操作：普通管理员不可修改超管或更高权限账户的密码"),
                    code="PERMISSION_ESCALATION_DENIED",
                    http_status=403,
                )
            pv, pv_msg = verifyPasswordRules(password, config().security.password_level)
            if not pv:
                return api_fail(message=i18n_text(MSG_USER_PASSWORD_INVALID, fallback=f"密码不符合安全要求（{pv_msg}）", detail=pv_msg))
            password_to_write = password
            audit_entries.append((
                "更新密码",
                f"被操作用户：{target_user.userName}(id: {target_user.id})",
            ))

        new_group_ids = data.get("groupIds")
        new_groups_list: list[PermissionGroup] = []
        if new_group_ids is not None:
            unique_gids = list(dict.fromkeys(int(gid) for gid in new_group_ids))
            current_gids = list(
                UserGroupMembership.objects.filter(user=target_user, context_hash="global").values_list("group_id", flat=True)
            )
            if set(unique_gids) != set(current_gids):
                if target_user.id == user.id and not authz.is_superuser(user):
                    default_audit_publisher.write_system_log(2, "用户管理", f"用户{user.userName}({user.id})尝试修改自身权限组被拒绝")
                    return api_fail(
                        message=i18n_text(MSG_USER_SUPER_PERM_GRANT_DENIED, fallback="非法操作：非超管账户无法修改自身权限组"),
                        code="PERMISSION_ESCALATION_DENIED",
                        http_status=403,
                    )
                new_groups_list = list(PermissionGroup.objects.filter(id__in=unique_gids))
                if len(new_groups_list) != len(unique_gids):
                    return api_fail(message=i18n_text(MSG_PERM_GROUP_NOT_FOUND, fallback="所选择的权限组不存在"))
                for grp in new_groups_list:
                    if authz.is_group_superuser(grp.id) and not authz.is_superuser(user):
                        return api_fail(message=i18n_text(MSG_USER_SUPER_PERM_GRANT_DENIED, fallback="非法操作：非超管账户无法给予其他账户超管权限"), http_status=403)
                    if target_is_higher_priv or _role_exceeds_operator(user, grp.id):
                        return api_fail(
                            message=i18n_text(MSG_USER_SUPER_PERM_GRANT_DENIED, fallback="非法操作：无法分配超出自身权限的组或变更更高权限账户的组"),
                            code="PERMISSION_ESCALATION_DENIED",
                            http_status=403,
                        )
                if target_user.id == 1 and not any(g.key == "super_admin" for g in new_groups_list):
                    return api_fail(message=i18n_text(MSG_USER_SUPER_PERM_REVOKE_DENIED, fallback="不能移除内置超管账户的 super_admin 组"), http_status=403)
                audit_entries.append(("修改权限组", f"{current_gids}-->{unique_gids}"))
                role_changed = True

        disable = data.get("disable", _MISSING)
        if disable is not _MISSING and disable != target_user.disable:
            if target_user.id == 1:
                return api_fail(message=i18n_text(MSG_USER_CANNOT_DISABLE_BUILTIN, fallback="无法禁用id为1的账户"))
            if target_user.id == user.id:
                return api_fail(message=i18n_text(MSG_USER_CANNOT_DISABLE_SELF, fallback="你无法禁用你自己"))
            if target_is_higher_priv:
                default_audit_publisher.write_system_log(2, "用户管理", f"用户{user.userName}({user.id})尝试禁用/启用高权限用户{target_user.userName}({target_user.id})被拒绝")
                return api_fail(
                    message=i18n_text(MSG_USER_SUPER_PERM_REVOKE_DENIED, fallback="非法操作：普通管理员不可禁用超管或更高权限账户"),
                    code="PERMISSION_ESCALATION_DENIED",
                    http_status=403,
                )
            if disable:
                drift_profile_recipient_id = data.get("driftProfileRecipientId") or data.get("reassignToUserId")
                ok, note = _check_and_reassign_drift_profiles(target_user.id, drift_profile_recipient_id)
                if not ok:
                    return api_fail(message=note)
            audit_entries.append((
                "编辑用户: 禁用用户" if disable else "编辑用户: 启用用户",
                f"被操作用户：{target_user.userName}(id: {target_user.id})",
            ))
            target_user.disable = disable
            disable_changed = True

        max_login_devices = data.get("maxLoginDevices")
        if max_login_devices is not None and int(max_login_devices) != target_user.maxLoginDevices:
            # 缩小设备上限会把高权限账户的现有会话挤出，属于可干扰账户状态。
            if target_is_higher_priv and int(max_login_devices) < target_user.maxLoginDevices:
                default_audit_publisher.write_system_log(2, "用户管理", f"用户{user.userName}({user.id})尝试收紧高权限用户{target_user.userName}({target_user.id})设备上限被拒绝")
                return api_fail(
                    message=i18n_text(MSG_USER_SUPER_PERM_REVOKE_DENIED, fallback="非法操作：普通管理员不可收紧超管或更高权限账户的设备上限"),
                    code="PERMISSION_ESCALATION_DENIED",
                    http_status=403,
                )
            audit_entries.append((
                "修改同时登录设备上限",
                f"被操作用户：{target_user.userName}(id: {target_user.id}) 数据：{target_user.maxLoginDevices}-->{max_login_devices}",
            ))
            target_user.maxLoginDevices = int(max_login_devices)

        for action, content in audit_entries:
            default_audit_publisher.write_audit(operator_id, action, "用户管理", content)
        if password_to_write:
            write_user_new_password_to_database(target_user, password_to_write)
            # 管理员已经为该账号设定了密码，用户再登录时不应被强制进入
            # 首次初始化向导（那里要求重新设置密码）。否则用户刚用这个密码
            # 登录成功，落地页却要求「再设一次密码」，只能理解成系统出错。
            # 这里只改内存，函数末尾的 target_user.save() 会一并落库。
            if target_user.isNewUser:
                target_user.isNewUser = False
            # 密码被管理员重置：撤销该用户全部会话（当前与既有），并广播
            # 身份事件（P1-13），订阅插件据此清理派生授权状态。
            revoke_all_user_sessions(
                target_user.id,
                reason=UserLoginDevice.REVOKED_BY_PASSWORD_RESET,
            )
            record_user_sessions_revoked(
                user_id=target_user.id,
                reason=UserSessionRevocationEvent.REASON_PASSWORD_RESET,
            )
        if role_changed:
            UserGroupMembership.objects.filter(user=target_user, context_hash="global").delete()
            for grp in new_groups_list:
                UserGroupMembership.objects.get_or_create(
                    user=target_user,
                    group=grp,
                    context_hash="global",
                    defaults={"contexts": {}, "created_by": user},
                )
            _bump_user_revision(target_user.id)
            current_role_id = new_groups_list[0].id if new_groups_list else None
        if disable_changed and target_user.disable:
            revoke_all_user_sessions(target_user.id, reason=UserLoginDevice.REVOKED_BY_DISABLE)
        target_user.save()
        if _final_state_exceeds_operator(user, target_user.id):
            default_audit_publisher.write_system_log(2, "用户管理", f"用户{user.userName}({user.id})尝试将{target_user.userName}({target_user.id})权限提升至超出自身范围被拒绝")
            transaction.set_rollback(True)
            return api_fail(
                message=i18n_text(MSG_USER_SUPER_PERM_GRANT_DENIED, fallback="非法操作：变更后的用户权限超出自身范围"),
                code="PERMISSION_ESCALATION_DENIED",
                http_status=403,
            )
        if disable_changed and target_user.disable:
            record_user_sessions_revoked(
                user_id=target_user.id,
                reason=UserSessionRevocationEvent.REASON_DISABLE,
            )
        if disable_changed:
            transaction.on_commit(lambda user_id=userId: _invalidate_disabled_user_cache(user_id))
            # 用户禁用事件：仅真正的禁用变更才广播，启用变更归入 user.updated。
            if target_user.disable:
                _uid, _uname = userId, target_user.userName
                transaction.on_commit(
                    lambda: _publish_user_event("user.disabled", {"user_id": _uid, "userName": _uname})
                )
        # 用户更新事件：事务提交后广播（载荷仅 id/用户名/角色/禁用态，无凭据）。
        _evt_uid, _evt_uname, _evt_role, _evt_disable = (
            userId, target_user.userName, current_role_id, target_user.disable,
        )
        transaction.on_commit(
            lambda: _publish_user_event("user.updated", {
                "user_id": _evt_uid,
                "userName": _evt_uname,
                "roleId": _evt_role,
                "disable": _evt_disable,
            })
        )

    updated_groups = _get_user_groups(target_user)
    return api_success(data={
        "id": target_user.id,
        "userName": target_user.userName,
        "realName": target_user.realName,
        "email": target_user.email,
        "groups": updated_groups,
        "groupIds": [g["id"] for g in updated_groups],
        "disable": target_user.disable,
        "maxLoginDevices": target_user.maxLoginDevices,
    }, message=i18n_text(MSG_USER_UPDATED, fallback="成功"))


@api_permission(PERM_USER_SECURITY_MANAGE)
def resetUserTwoFactor(req: HttpRequest, user_id=None):
    req_json = req.validated_data or req.data or {}
    code = req_json.get("code") or req_json.get("twoFactorCode") or req.query_params.get("code")
    method = req_json.get("method") or req_json.get("twoFactorMethod") or req.query_params.get("method", "totp")
    if not verify_two_factor_for_request(req, code, purpose="operation", method=method):
        return api_fail(message=i18n_text(MSG_TWO_FACTOR_VERIFY_FAILED, fallback="操作验证失败，请检查您的二次验证凭证"))

    operator, error = resolve_current_user(req)
    if error:
        return error

    target_user = get_user_by_id(user_id)
    if not target_user:
        return api_fail(message=i18n_text(MSG_USER_NOT_FOUND, fallback="用户不存在"), http_status=404)
    if target_user.id != operator.id and _target_exceeds_operator(operator, target_user):
        default_audit_publisher.write_system_log(2, "用户管理", f"用户{operator.userName}({operator.id})尝试重置高权限用户{target_user.userName}({target_user.id})二次验证被拒绝")
        return api_fail(
            message=i18n_text(MSG_USER_SUPER_PERM_REVOKE_DENIED, fallback="非法操作：普通管理员不可重置超管或更高权限账户的二次验证"),
            code="PERMISSION_ESCALATION_DENIED",
            http_status=403,
        )
    methods = user_two_factor_methods(target_user)
    for method_info in methods:
        method_id = method_info.get("id") if isinstance(method_info, dict) else ""
        unbind_two_factor(target_user, request=req, method=method_id or "totp", purpose="admin_reset")
    default_audit_publisher.write_audit(
        get_user_id_from_request(req),
        "重置用户二次验证",
        "用户管理",
        f"被操作用户：{target_user.userName}(id: {target_user.id})"
    )
    return api_success(message="二次验证已重置")
