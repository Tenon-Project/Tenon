import base64
import hashlib
import os
import re

from django.apps import apps
from django.db import transaction
from django.http import FileResponse

from src.apps.user_manager.models import User as Users
from src.apps.user_manager.util.userUtils import write_user_new_password_to_database, \
    verify_username_and_password, username_exists, normalize_phone, phone_exists, mask_phone
from src.apps.auth.models import UserLoginDevice, UserSessionRevocationEvent
from src.apps.auth.services.two_factor import get_two_factor_state, verify_two_factor
from src.apps.auth.services.login_devices import list_user_login_devices, revoke_all_user_sessions, revoke_user_login_device
from src.apps.auth.services.session_revocation_events import record_user_sessions_revoked
from src.apps.user_manager.api._current_user import resolve_current_user
from src.util.asgi_file import get_file_response
from src.util.base64Util import get_file_size
from src.util.passwordUtils import verifyPasswordRules
from src.util.password_transport import PasswordTransportError, read_transport_password
from src.util.response_serializers import api_success, api_fail, api_error, i18n_text
from src.util.messages import MSG_OTP_VERIFY_FAILED, MSG_PARAMS_INCOMPLETE, MSG_USER_AVATAR_INVALID, MSG_USER_AVATAR_TOO_LARGE, MSG_USER_AVATAR_UPLOADED, MSG_USER_EMAIL_TAKEN, MSG_USER_LOGIN_DEVICE_CURRENT_DENIED, MSG_USER_LOGIN_DEVICE_NOT_FOUND, MSG_USER_LOGIN_DEVICE_REVOKED, MSG_USER_PASSWORD_CHANGED, MSG_USER_PASSWORD_INVALID, MSG_USER_PASSWORD_ORIGINAL_WRONG, MSG_USER_UPDATED, MSG_USER_USERNAME_TAKEN
from src.util.logger import Log
from src.apps.core.audit.publisher import default_audit_publisher
from src.apps.core.authz.service import default_authorization_service as authz
from src.apps.permission_manager.util.api_permission import api_permission
from src.util.permissions import PERM_USER_MANAGE, PERM_USER_READ

config = apps.get_app_config('setting').get_config
avatar_save_path = os.path.join(os.getcwd(), "data", "avatar")
AVATAR_HASH_RE = re.compile(r"^[a-f0-9]{64}$")
LEGACY_AVATAR_HASH_RE = re.compile(r"^[a-f0-9]{32}$")


def _valid_avatar_hash(value: str) -> bool:
    """校验上传的头像哈希是否为小写 SHA-256 十六进制摘要。

    Args:
        value: 待校验的头像哈希字符串。

    Returns:
        ``value`` 为 64 位小写十六进制字符串时返回 True。
    """
    return bool(isinstance(value, str) and AVATAR_HASH_RE.match(value))


def _valid_stored_avatar_hash(value: str) -> bool:
    """校验已存储的头像哈希是否为 SHA-256 或旧版 MD5 十六进制摘要。

    Args:
        value: 用户模型中存储的头像哈希字符串。

    Returns:
        匹配 SHA-256 或旧版 32 位十六进制格式时返回 True。
    """
    return bool(isinstance(value, str) and (AVATAR_HASH_RE.match(value) or LEGACY_AVATAR_HASH_RE.match(value)))


def setPassword(req):
    """修改当前已认证用户密码并吊销全部活跃会话。

    Args:
        req: 包含已校验新旧密码及可选二次验证码的请求对象。

    Returns:
        表示密码修改结果的 HTTP 响应对象。
    """
    req_json = req.validated_data
    user, error = resolve_current_user(req)
    if error:
        return error
    userId = user.id
    data = req_json.get("data", {})
    try:
        oldPassword = read_transport_password(
            req,
            data,
            plaintext_field="oldPassword",
            encrypted_field="oldEncryptedPassword",
        )
        newPassword = read_transport_password(
            req,
            data,
            plaintext_field="newPassword",
            encrypted_field="newEncryptedPassword",
        )
    except PasswordTransportError:
        return api_fail(message=i18n_text(MSG_USER_PASSWORD_INVALID, fallback="密码传输格式不正确"), code="PASSWORD_TRANSPORT_INVALID", http_status=400)
    code = data.get("code", "")
    if not (oldPassword and newPassword):
        return api_error(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))
    if not verify_two_factor(user, code, request=req, purpose="change_password"):
        return api_fail(message=i18n_text(MSG_OTP_VERIFY_FAILED, fallback="操作验证失败，请检查您的二次验证凭证"))
    pv, pv_msg = verifyPasswordRules(newPassword, config().security.password_level)
    if not pv:
        return api_fail(message=i18n_text(MSG_USER_PASSWORD_INVALID, fallback=f"新密码格式不合规（{pv_msg}）", detail=pv_msg))
    if not verify_username_and_password(user, oldPassword):
        return api_fail(message=i18n_text(MSG_USER_PASSWORD_ORIGINAL_WRONG, fallback="原密码不正确"))
    # 密码变更、会话吊销与身份事件记录涉及多表多步写入，必须在同一事务边界内
    # （Tier4 审查 P1-3），确保中途失败整体回滚，不留“密码已改但会话未吊销”的窗口。
    # 事件投递仍通过 on_commit 在提交后执行。
    with transaction.atomic():
        write_user_new_password_to_database(user, newPassword)
        # 撤销该用户全部登录会话（含当前会话，需重新登录），并广播身份事件（P1-13）
        # 供订阅插件清理派生授权状态。
        revoke_all_user_sessions(
            userId,
            reason=UserLoginDevice.REVOKED_BY_PASSWORD_RESET,
        )
        record_user_sessions_revoked(
            user_id=userId,
            reason=UserSessionRevocationEvent.REASON_PASSWORD_RESET,
        )
    default_audit_publisher.write_audit(
        userId,
        "设置密码",
        "用户信息编辑",
        ""
    )
    return api_success(message=i18n_text(MSG_USER_PASSWORD_CHANGED, fallback="密码修改成功"))


def getUserInfo(req):
    """返回当前已认证用户的资料、角色、二次验证状态与权限信息。

    Args:
        req: 当前已认证用户的 HTTP 请求对象。

    Returns:
        包含用户资料与权限快照数据的 HTTP 响应对象。
    """
    user, error = resolve_current_user(req)
    if error:
        return error
    uid = user.id
    from src.apps.auth.service import get_permission_bundle
    from src.apps.core.contracts.auth import AuthPrincipal
    principal = req.principal
    if isinstance(principal, AuthPrincipal) and principal.user_id == uid and principal.permission_snapshot is not None:
        perms = principal.permission_codes
        snapshot = principal.permission_snapshot
    else:
        snapshot, perms = get_permission_bundle(uid) if uid else (None, ())
    two_factor = get_two_factor_state(user)
    bound = bool(two_factor.get("bound"))
    groups = [
        {
            "id": m.group_id,
            "key": m.group_key,
            "name": m.group_name,
            "weight": m.weight,
            "badgeColor": m.badge_color,
            "builtin": m.builtin,
            "contexts": dict(m.contexts),
            "expiresAtTs": m.expires_at_ts,
        }
        for m in (snapshot.memberships if snapshot else ())
    ]
    return api_success(data={
        "id": user.id,
        "userName": user.userName,
        "realName": user.realName,
        'enableOTP': bound,
        'enable2FA': bound,
        'twoFactorMethods': two_factor.get("methods", []),
        "email": user.email,
        "phone": user.phone,
        "avatar": user.avatar,
        "group": groups[0]["name"] if groups else None,
        "groups": groups,
        "groupIds": [g["id"] for g in groups],
        "isSuperuser": bool(snapshot.is_superuser) if snapshot else False,
        "maxWeight": snapshot.max_weight if snapshot else 0,
        "permissions": list(perms) if perms else [],
        "permissionSnapshot": snapshot.to_dict() if snapshot else None,
        "maxLoginDevices": user.maxLoginDevices,
    })


def getLoginDevices(req):
    """列出当前已认证用户的活跃登录设备会话。

    Args:
        req: 携带已解码 JWT 载荷的 HTTP 请求对象。

    Returns:
        包含活跃登录设备列表的 HTTP 响应对象。
    """
    user, error = resolve_current_user(req)
    if error:
        return error
    payload = req.jwt_payload
    current_session_id = payload.session_id
    default_audit_publisher.write_access_log(user, req, "用户信息", "获取登录设备列表")
    return api_success(data={
        "devices": list_user_login_devices(user_id=user.id, current_session_id=current_session_id),
    })


def revokeLoginDevice(req, session_id):
    """吊销属于当前用户的指定非当前登录设备会话。

    Args:
        req: 携带已解码 JWT 载荷的 HTTP 请求对象。
        session_id: 目标登录设备会话标识。

    Returns:
        表示吊销成功或失败原因的 HTTP 响应对象。
    """
    user, error = resolve_current_user(req)
    if error:
        return error
    payload = req.jwt_payload
    current_session_id = payload.session_id
    result = revoke_user_login_device(
        user_id=user.id,
        session_id=str(session_id),
        current_session_id=current_session_id,
    )
    if result == "current":
        return api_fail(
            message=i18n_text(MSG_USER_LOGIN_DEVICE_CURRENT_DENIED, fallback="不能在设备管理中踢出当前设备，请使用退出登录"),
            code="CURRENT_DEVICE_CANNOT_REVOKE",
            http_status=400,
        )
    if result == "not_found":
        return api_fail(
            message=i18n_text(MSG_USER_LOGIN_DEVICE_NOT_FOUND, fallback="登录设备不存在或已失效"),
            code="LOGIN_DEVICE_NOT_FOUND",
            http_status=404,
        )
    default_audit_publisher.write_audit(user, "踢出登录设备", "用户信息编辑", f"session_id:{session_id}")
    return api_success(message=i18n_text(MSG_USER_LOGIN_DEVICE_REVOKED, fallback="登录设备已踢出"))


def setUserInfo(req):
    """更新当前已认证用户自己的用户名、邮箱或手机号。

    Args:
        req: 包含已校验资料更新字段的 HTTP 请求对象。

    Returns:
        包含更新后资料值的 HTTP 响应对象。
    """
    req_json = req.validated_data
    user, error = resolve_current_user(req)
    if error:
        return error
    userId = user.id
    data = req_json.get("data", {})
    if not data:
        return api_error(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))
    userName = data.get("userName", "")
    email = data.get("email", "")
    if userName and userName != user.userName:
        if username_exists(userName):
            return api_fail(message=i18n_text(MSG_USER_USERNAME_TAKEN, fallback="用户名已被他人使用"))
        default_audit_publisher.write_audit(
            user,
            "更新用户名",
            "用户信息编辑",
            f"{user.userName}-->{userName}")
        user.userName = userName
    if email and email != user.email:
        users = Users.objects.filter(email=email)
        if users.count() >= 1:
            return api_fail(message=i18n_text(MSG_USER_EMAIL_TAKEN, fallback="邮箱已被使用过啦"))
        default_audit_publisher.write_audit(
            user,
            "更新电子邮箱",
            "用户信息编辑",
            f"{user.email}-->{email}")
        user.email = email
    if "phone" in data:
        phone = normalize_phone(data.get("phone"))
        if phone != user.phone:
            if phone and phone_exists(phone, exclude_user_id=user.id):
                return api_fail(message="手机号已被他人使用")
            default_audit_publisher.write_audit(
                user,
                "更新手机号",
                "用户信息编辑",
                f"{mask_phone(user.phone)}-->{mask_phone(phone)}")
            user.phone = phone
    user.save()
    return api_success(data={
        "userName": user.userName,
        "realName": user.realName,
        "email": user.email,
        "phone": user.phone,
    }, message=i18n_text(MSG_USER_UPDATED, fallback="成功"))


def uploadAvatar(req):
    """校验并保存当前用户上传的 Base64 头像图片。

    Args:
        req: 包含 Base64 图片数据与 SHA-256 哈希的 HTTP 请求对象。

    Returns:
        表示上传成功或校验失败的 HTTP 响应对象。
    """
    req_json = req.validated_data
    user, error = resolve_current_user(req)
    if error:
        return error
    userId = user.id
    data = req_json.get("data", {})
    if not data:
        return api_error(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))
    avatarImgBase64 = data.get("avatarImg", "")
    avatarImgHash = data.get("avatarHash", "")
    if not avatarImgBase64 or not avatarImgHash:
        return api_error(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))
    if not _valid_avatar_hash(avatarImgHash):
        return api_error(message=i18n_text(MSG_USER_AVATAR_INVALID, fallback="无效的头像哈希"))
    if get_file_size(avatarImgBase64) > 1024 * 1024 * 0.25:
        return api_error(message=i18n_text(MSG_USER_AVATAR_TOO_LARGE, fallback="大小超出范围"))
    if not os.path.exists(avatar_save_path):
        os.makedirs(avatar_save_path)
    avatar_path = os.path.join(avatar_save_path, avatarImgHash)
    if os.path.exists(avatar_path):
        if avatarImgHash != user.avatar:
            with transaction.atomic():
                user.avatar = avatarImgHash
                user.save()
            transaction.on_commit(lambda: default_audit_publisher.write_audit(
                userId,
                "上传头像",
                "用户信息编辑",
                f"头像sha256: {avatarImgHash}(文件已存在，跳过写入文件)"
            ))
        return api_success(message=i18n_text(MSG_USER_AVATAR_UPLOADED, fallback="上传成功"))
    try:
        dataBytes = base64.b64decode(avatarImgBase64.split(",", 1)[1], validate=True)
    except Exception:
        return api_fail(message=i18n_text(MSG_USER_AVATAR_INVALID, fallback="头像文件校验失败"), http_status=400)
    saveFileSha256 = hashlib.sha256(dataBytes).hexdigest()
    if saveFileSha256 != avatarImgHash:
        Log.warning(f"SHA-256验证失败(发送时：{avatarImgHash} 接收时：{saveFileSha256})")
        default_audit_publisher.write_system_log(
            2,
            "用户信息编辑->头像上传",
            f"头像SHA-256验证失败(发送时：{avatarImgHash} 接收时：{saveFileSha256})"
        )
        return api_fail(message=i18n_text(MSG_USER_AVATAR_INVALID, fallback="头像文件校验失败"), http_status=400)
    with open(avatar_path, "wb+") as f:
        Log.debug("头像上传SHA-256验证成功")
        f.write(dataBytes)
    with transaction.atomic():
        user.avatar = avatarImgHash
        user.save()
    def _post_upload():
        """在头像更新事务提交后写入审计日志与文件变更日志。"""
        default_audit_publisher.write_audit(
            userId,
            "上传头像",
            "用户信息编辑",
            f"头像sha256: {saveFileSha256}"
        )
        default_audit_publisher.write_file_change_log(
            userId,
            "保存文件(头像)",
            os.path.join("avatar", f"{avatarImgHash}")
        )
    transaction.on_commit(_post_upload)
    return api_success(message=i18n_text(MSG_USER_AVATAR_UPLOADED, fallback="上传成功"))


def getAvatar(req):
    """返回当前用户的头像文件，缺失或无效时回退到默认头像。

    Args:
        req: 当前已认证用户的 HTTP 请求对象。

    Returns:
        包含用户头像或默认头像的文件响应对象。
    """
    user, error = resolve_current_user(req)
    if error:
        return error
    if not user.avatar:
        return get_file_response('public/avatar.png')
    if _valid_stored_avatar_hash(user.avatar) and os.path.exists(os.path.join(avatar_save_path, user.avatar)):
        return get_file_response(os.path.join(avatar_save_path, user.avatar))
    return get_file_response('public/avatar.png')


def presignAvatarUpload(req):
    """生成用于直传 S3 存储的头像预签名上传 URL。

    Args:
        req: 包含可选 ``content_type`` 字段的 HTTP 请求对象。

    Returns:
        包含预签名 URL、对象键与过期时间的 HTTP 响应对象。
    """
    import uuid
    from src.util.s3Utils import get_presigned_put_url
    user, error = resolve_current_user(req)
    if error:
        return error
    data = req.validated_data or {}
    content_type = data.get('content_type', 'image/png')
    ext = 'png'
    if 'jpeg' in content_type or 'jpg' in content_type:
        ext = 'jpg'
    elif 'webp' in content_type:
        ext = 'webp'
    object_key = f"avatar/{user.id}_{uuid.uuid4().hex[:16]}.{ext}"
    presigned_url = get_presigned_put_url(object_key, expires=300)
    if not presigned_url:
        return api_fail(message=i18n_text(MSG_USER_AVATAR_INVALID, fallback="生成上传链接失败"), http_status=500)
    return api_success(data={
        # 本地存储模式下为 Panel 票据代理的同源站内相对路径。
        'presigned_url': presigned_url,
        'object_key': object_key,
        'expires_in': 300,
        'exists': False,
    })


def confirmAvatarUpload(req):
    """确认头像预签名上传完成并更新用户头像字段。

    Args:
        req: 包含已上传 ``object_key`` 的 HTTP 请求对象。

    Returns:
        表示头像确认是否成功的 HTTP 响应对象。
    """
    user, error = resolve_current_user(req)
    if error:
        return error
    data = req.validated_data or {}
    object_key = data.get('object_key', '')
    if not object_key:
        return api_error(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="缺少 object_key"))
    if not object_key.startswith(f"avatar/{user.id}_"):
        return api_fail(message=i18n_text(MSG_USER_AVATAR_INVALID, fallback="无效的对象路径"), http_status=403)
    with transaction.atomic():
        user.avatar = object_key
        user.save()
    transaction.on_commit(lambda: default_audit_publisher.write_audit(
        user.id, "上传头像(presign)", "用户信息编辑", f"object_key: {object_key}"
    ))
    return api_success(message=i18n_text(MSG_USER_AVATAR_UPLOADED, fallback="上传确认成功"))


@api_permission([PERM_USER_READ, PERM_USER_MANAGE])
def getUserCascadePreview(req, user_id):
    """返回禁用或删除用户时受影响的各类记录数量。

    Args:
        req: 已授权操作者发起的 HTTP 请求对象。
        user_id: 目标用户主键 ID。

    Returns:
        汇总活跃会话、名下资源及关联记录数的 HTTP 响应对象。
    """
    try:
        target_user = Users.objects.get(id=user_id)
    except Users.DoesNotExist:
        return api_fail(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="用户不存在"), http_status=404)
    cascade: dict[str, int] = {}
    try:
        from src.apps.audit.models import Audit
        cascade['audit_logs'] = Audit.objects.filter(user=target_user).count()
    except Exception:
        cascade['audit_logs'] = -1
    try:
        from src.apps.message.models import UserMessage
        cascade['messages'] = UserMessage.objects.filter(user=target_user).count()
    except Exception:
        cascade['messages'] = -1
    active_sessions = 0
    try:
        from src.apps.auth.models import UserLoginDevice
        cascade['login_devices'] = UserLoginDevice.objects.filter(user_id=user_id).count()
        active_sessions = UserLoginDevice.objects.filter(user_id=user_id, revoked_at__isnull=True).count()
    except Exception:
        cascade['login_devices'] = -1
    try:
        from src.apps.auth.models import TwoFactorRecoveryCode
        cascade['recovery_codes'] = TwoFactorRecoveryCode.objects.filter(user=target_user).count()
    except Exception:
        cascade['recovery_codes'] = -1
    drift_profiles = 0
    try:
        from src.apps.group.drift.models import DriftProfile
        drift_profiles = DriftProfile.objects.filter(created_by_id=user_id).count()
    except Exception:
        drift_profiles = 0
    scheduled_tasks = 0
    try:
        from src.apps.group.group_task.models import GroupTask
        scheduled_tasks = GroupTask.objects.filter(owner_id=user_id).count()
    except Exception:
        scheduled_tasks = 0
    return api_success(data={
        'user_id': target_user.id,
        'user_name': target_user.userName,
        'sessions': active_sessions,
        'ws_connections': 0,
        'drift_profiles': drift_profiles,
        'scheduled_tasks': scheduled_tasks,
        'cascade': cascade,
    })
