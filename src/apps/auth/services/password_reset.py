from __future__ import annotations

import time
import secrets
from datetime import timedelta

from django.apps import apps
from django.core.cache import cache
from django.db import transaction
from django.utils import timezone

from src.apps.auth.models import PasswordResetRequest
from src.apps.message.models import MessageBody
from src.apps.message.api.message import send_email
from src.apps.setting.entity.Config import ConfigItem
from src.apps.user_manager.models import User
from src.apps.user_manager.util.userUtils import write_user_new_password_to_database
from src.util.cache_keys import CACHE_KEY_PASSWORD_RESET_ATTEMPTS, CACHE_KEY_PASSWORD_RESET_EMAIL, CACHE_KEY_PASSWORD_RESET_RATE
from src.util.cache_keys import CACHE_KEY_PASSWORD_RESET_IP_RATE
from src.util.logger import Log
from src.util.passwordUtils import verifyPasswordRules

PASSWORD_RESET_REQUEST_EXPIRY_HOURS = 24
PASSWORD_RESET_RATE_LIMIT = 3
PASSWORD_RESET_RATE_WINDOW = 3600  # 1 小时
PASSWORD_RESET_IP_RATE_LIMIT = 5
PASSWORD_RESET_IP_RATE_WINDOW = 3600  # 1 小时
PASSWORD_RESET_CODE_MAX_ATTEMPTS = 5
PASSWORD_RESET_CODE_ATTEMPTS_WINDOW = 600  # 10 分钟


def _config():
    """惰性获取当前生效的系统配置对象。

    Returns:
        已加载的系统配置对象。
    """
    return apps.get_app_config("setting").get_config()


def _config_value(value):
    """若值为 ``ConfigItem`` 则解包获取原始值，否则原样返回。

    Args:
        value: ``ConfigItem`` 包装对象或普通值。

    Returns:
        解包后的配置值。
    """
    return value.unwrap() if isinstance(value, ConfigItem) else value


def submit_password_reset_request(real_name: str, email: str, request_ip: str = "") -> None:
    """提交密码重置请求，不泄露账户是否存在。

    无论用户是否存在或邮箱是否匹配，均不抛异常、不泄露信息。仅当真实姓名与邮箱均匹配启用用户时创建
    ``PasswordResetRequest`` 记录，每用户每小时最多 3 次请求。

    Args:
        real_name: 提交的账户真实姓名。
        email: 提交的账户关联邮箱。
        request_ip: 用于审计记录的申请端 IP 地址。
    """
    try:
        user = User.objects.filter(realName=real_name, email=email, disable=False).first()
    except Exception:
        return

    if user is None:
        return

    rate_key = f"{CACHE_KEY_PASSWORD_RESET_RATE}:{user.id}"
    current_count = int(cache.get(rate_key) or 0)
    if current_count >= PASSWORD_RESET_RATE_LIMIT:
        return

    has_pending = PasswordResetRequest.objects.filter(
        user=user, status=PasswordResetRequest.STATUS_PENDING
    ).exists()
    if has_pending:
        return

    now = timezone.now()
    PasswordResetRequest.objects.create(
        user=user,
        status=PasswordResetRequest.STATUS_PENDING,
        request_ip=(request_ip or None),
        expires_at=now + timedelta(hours=PASSWORD_RESET_REQUEST_EXPIRY_HOURS),
    )

    cache.set(rate_key, current_count + 1, PASSWORD_RESET_RATE_WINDOW)


def consume_password_reset_ip_quota(request_ip: str) -> bool:
    """记录匿名密码重置申请频率，超过阈值时触发 IP 熔断。

    Args:
        request_ip: 发起匿名申请的客户端 IP 地址。

    Returns:
        未超配额返回 ``True``；触发限流或缓存故障返回 ``False``。
    """
    normalized_ip = str(request_ip or "unknown").strip() or "unknown"
    rate_key = f"{CACHE_KEY_PASSWORD_RESET_IP_RATE}:{normalized_ip}"
    try:
        if cache.add(rate_key, 1, PASSWORD_RESET_IP_RATE_WINDOW):
            return True
        current_count = int(cache.incr(rate_key))
    except ValueError:
        cache.set(rate_key, 1, PASSWORD_RESET_IP_RATE_WINDOW)
        return True
    except Exception as exc:
        Log.warning(f"密码重置 IP 熔断计数失败，已拒绝本次匿名申请: {exc}")
        return False
    if current_count > PASSWORD_RESET_IP_RATE_LIMIT:
        return False
    return True


def list_pending_reset_requests(*, page: int = 1, page_size: int = 20) -> dict:
    """管理员分页查询所有待审批的密码重置请求。

    Args:
        page: 从 1 开始的请求页码。
        page_size: 每页最多返回的记录数。

    Returns:
        包含分页元数据与序列化待审批请求列表的字典。
    """
    requests = PasswordResetRequest.objects.filter(
        status=PasswordResetRequest.STATUS_PENDING
    ).select_related("user").order_by("-created_at")

    from src.util.pageUtils import get_max_page

    total = requests.count()
    max_page = get_max_page(total, page_size)
    bounded_page = page if max_page == 0 or page <= max_page else max_page
    start = page_size * (bounded_page - 1)
    end = start + page_size

    return {
        "total": total,
        "maxPage": max_page,
        "currentPage": bounded_page,
        "list": [
            {
                "id": str(req.id),
                "userId": req.user.id,
                "userName": req.user.userName,
                "realName": req.user.realName,
                "email": req.user.email,
                "requestIp": req.request_ip,
                "status": req.status,
                "createdAt": req.created_at,
                "expiresAt": req.expires_at,
            }
            for req in requests[start:end]
        ],
    }


def approve_password_reset_request(request_id: str, admin_user_id: int) -> dict:
    """管理员审批密码重置请求并发送邮箱验证码。

    更新状态为 ``approved`` 后立即发送邮箱验证码；若发送失败则回滚状态为 ``pending``。

    权限边界：普通管理员（非超管）不得审批超管、内置管理员或权限高于自身账户的重置请求——审批通过即等同于为该账户重置密码。

    Args:
        request_id: ``PasswordResetRequest`` 的 UUID 字符串。
        admin_user_id: 执行审批的管理员用户 ID。

    Returns:
        包含 ``success``、可选 ``code`` 与 ``msg`` 的结果字典。
    """
    from src.apps.user_manager.services.admin_guard import target_exceeds_operator

    operator = User.objects.filter(id=admin_user_id).first()
    if operator is None:
        return {"success": False, "code": "PERMISSION_ESCALATION_DENIED", "msg": "操作者身份无效"}

    with transaction.atomic():
        reset_req = (
            PasswordResetRequest.objects.select_for_update()
            .select_related("user")
            .filter(id=request_id)
            .first()
        )
        if reset_req is None:
            return {"success": False, "code": "NOT_FOUND", "msg": "重置请求不存在"}

        if reset_req.status != PasswordResetRequest.STATUS_PENDING:
            return {"success": False, "code": "INVALID_STATUS", "msg": "该请求不在待审批状态"}

        if reset_req.is_expired():
            reset_req.status = PasswordResetRequest.STATUS_EXPIRED
            reset_req.save(update_fields=["status", "updated_at"])
            return {"success": False, "code": "EXPIRED", "msg": "该请求已过期"}

        if reset_req.user_id != admin_user_id and target_exceeds_operator(operator, reset_req.user):
            return {
                "success": False,
                "code": "PERMISSION_ESCALATION_DENIED",
                "msg": "普通管理员不可审批超管或更高权限账户的密码重置",
            }

        reset_req.status = PasswordResetRequest.STATUS_APPROVED
        reset_req.approved_by_id = admin_user_id
        reset_req.email_code_sent_at = timezone.now()
        reset_req.save(update_fields=["status", "approved_by", "email_code_sent_at", "updated_at"])
        reset_user = reset_req.user

    sent = _send_password_reset_email(reset_user)
    if not sent:
        PasswordResetRequest.objects.filter(
            id=request_id,
            status=PasswordResetRequest.STATUS_APPROVED,
            approved_by_id=admin_user_id,
        ).update(
            status=PasswordResetRequest.STATUS_PENDING,
            approved_by_id=None,
            email_code_sent_at=None,
            updated_at=timezone.now(),
        )
        return {"success": False, "code": "EMAIL_FAILED", "msg": "邮箱验证码发送失败"}

    return {"success": True, "msg": "审批成功，邮箱验证码已发送"}


def reject_password_reset_request(request_id: str, admin_user_id: int) -> dict:
    """管理员拒绝待审批的密码重置请求。

    Args:
        request_id: ``PasswordResetRequest`` 的 UUID 字符串。
        admin_user_id: 执行拒绝的管理员用户 ID。

    Returns:
        包含 ``success``、可选 ``code`` 与 ``msg`` 的结果字典。
    """
    with transaction.atomic():
        reset_req = PasswordResetRequest.objects.select_for_update().filter(id=request_id).first()
        if reset_req is None:
            return {"success": False, "code": "NOT_FOUND", "msg": "重置请求不存在"}

        if reset_req.status != PasswordResetRequest.STATUS_PENDING:
            return {"success": False, "code": "INVALID_STATUS", "msg": "该请求不在待审批状态"}

        reset_req.status = PasswordResetRequest.STATUS_REJECTED
        reset_req.approved_by_id = admin_user_id
        reset_req.save(update_fields=["status", "approved_by", "updated_at"])

    return {"success": True, "msg": "已拒绝该重置请求"}


def reset_password_with_code(
    username: str, code: str, new_password: str
) -> dict:
    """用户凭已审批的邮箱验证码重置密码。

    校验流程：
        1. 验证码正确。
        2. 存在已审批且未过期、未使用的重置请求。
        3. 新密码符合当前密码策略。
        4. 更新密码、撤销全部会话并将请求标记为已使用。

    Args:
        username: 账户用户名。
        code: 提交的邮箱验证码。
        new_password: 拟设置的新密码。

    Returns:
        包含 ``success``、可选 ``code`` 与 ``msg`` 的结果字典。
    """
    user = User.objects.filter(userName=username).first()
    if user is None:
        return {"success": False, "code": "INVALID_CODE", "msg": "验证码错误或已过期"}

    if not _verify_password_reset_email_code(user, code):
        return {"success": False, "code": "INVALID_CODE", "msg": "验证码错误或已过期"}

    used_req = PasswordResetRequest.objects.filter(
        user=user,
        status=PasswordResetRequest.STATUS_USED,
    ).order_by("-used_at").first()
    if used_req is not None:
        return {"success": False, "code": "ALREADY_USED", "msg": "验证码错误或已过期"}

    reset_req = (
        PasswordResetRequest.objects.filter(
            user=user,
            status=PasswordResetRequest.STATUS_APPROVED,
        )
        .order_by("-email_code_sent_at")
        .first()
    )

    if reset_req is None:
        return {"success": False, "code": "NO_APPROVED_REQUEST", "msg": "验证码错误或已过期"}

    if reset_req.is_expired():
        reset_req.status = PasswordResetRequest.STATUS_EXPIRED
        reset_req.save(update_fields=["status", "updated_at"])
        return {"success": False, "code": "EXPIRED", "msg": "验证码错误或已过期"}

    config = _config()
    level = _config_value(config.security.password_level) if config.security.password_level else 0
    valid, msg = verifyPasswordRules(new_password, level)
    if not valid:
        return {"success": False, "code": "WEAK_PASSWORD", "msg": f"密码不符合安全要求（{msg}）"}

    with transaction.atomic():
        write_user_new_password_to_database(user, new_password)
        reset_req.status = PasswordResetRequest.STATUS_USED
        reset_req.used_at = timezone.now()
        reset_req.save(update_fields=["status", "used_at", "updated_at"])

    _delete_password_reset_email_code(user)
    return {"success": True, "msg": "密码重置成功"}


def _send_password_reset_email(user: User) -> bool:
    """生成、发送并缓存密码重置邮箱验证码。

    Args:
        user: 接收验证邮件的目标用户实例。

    Returns:
        邮件发送并成功写入缓存返回 ``True``，否则返回 ``False``。
    """
    config = _config()
    code_length = _config_value(config.security.auth_code_length) or 6
    code = _generate_verification_code(code_length)
    timeout_minutes = _config_value(config.security.auth_code_timeout) or 10

    title = "密码重置验证"
    content = (
        f"【密码重置】验证码：{code}（{timeout_minutes}分钟内有效）。"
        f"您正在重置账户密码，请勿将验证码告诉他人。\n（系统消息请勿回复）"
    )
    send_res = send_email(
        MessageBody(title=title, content=content, recipient=user, email_sms_only=True)
    )

    if send_res:
        cache.set(
            f"{CACHE_KEY_PASSWORD_RESET_EMAIL}:{user.id}",
            {"code": code, "created_at": time.time()},
            timeout_minutes * 60,
        )
        return True
    return False


def _verify_password_reset_email_code(user: User, code: str) -> bool:
    """校验密码重置邮箱验证码（含失败次数限制）。

    安全策略：
        - 使用 ``hmac.compare_digest`` 进行时间安全比较。
        - 达到最大失败次数后删除验证码与计数，防止继续爆破。
        - 验证成功后清除失败计数。

    Args:
        user: 目标用户实例。
        code: 提交的邮箱验证码。

    Returns:
        在允许次数内匹配成功返回 ``True``，否则返回 ``False``。
    """
    import hmac as _hmac

    cache_key = f"{CACHE_KEY_PASSWORD_RESET_EMAIL}:{user.id}"
    attempts_key = f"{CACHE_KEY_PASSWORD_RESET_ATTEMPTS}:{user.id}"

    cached = cache.get(cache_key)
    if cached is None:
        return False

    attempts = int(cache.get(attempts_key) or 0)
    if attempts >= PASSWORD_RESET_CODE_MAX_ATTEMPTS:
        cache.delete(cache_key)
        cache.delete(attempts_key)
        return False

    if not _hmac.compare_digest(str(cached.get("code", "")), str(code)):
        if cache.has_key(attempts_key):
            cache.incr(attempts_key)
        else:
            cache.set(attempts_key, 1, timeout=PASSWORD_RESET_CODE_ATTEMPTS_WINDOW)
        return False

    cache.delete(attempts_key)
    return True


def _delete_password_reset_email_code(user: User) -> None:
    """删除已使用的验证码缓存及失败计数。

    Args:
        user: 目标用户实例。
    """
    cache.delete(f"{CACHE_KEY_PASSWORD_RESET_EMAIL}:{user.id}")
    cache.delete(f"{CACHE_KEY_PASSWORD_RESET_ATTEMPTS}:{user.id}")


def _generate_verification_code(length: int = 6) -> str:
    """生成密码学安全的纯数字随机验证码。

    Args:
        length: 期望生成的十进制数字位数。

    Returns:
        指定长度的数字验证码字符串。
    """
    digits = "0123456789"
    return "".join(secrets.choice(digits) for _ in range(length))
