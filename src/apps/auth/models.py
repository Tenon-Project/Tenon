import uuid

from django.db import models, transaction
from django.utils import timezone

from src.apps.user_manager.models import User


class UserLoginDevice(models.Model):
    """用户活跃或已撤销登录设备会话的持久记录。"""

    REVOKED_BY_LIMIT = "limit"
    REVOKED_BY_USER = "user"
    REVOKED_BY_LOGOUT = "logout"
    REVOKED_BY_DISABLE = "disable"
    REVOKED_BY_PASSWORD_RESET = "password_reset"
    REVOKED_BY_EXPIRED = "expired"

    REVOKED_REASON_CHOICES = (
        (REVOKED_BY_LIMIT, "超过设备上限"),
        (REVOKED_BY_USER, "用户主动踢出"),
        (REVOKED_BY_LOGOUT, "退出登录"),
        (REVOKED_BY_DISABLE, "用户被禁用"),
        (REVOKED_BY_PASSWORD_RESET, "密码重置"),
        (REVOKED_BY_EXPIRED, "会话过期"),
    )

    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name="login_devices", verbose_name="用户")
    session_id = models.UUIDField("登录会话ID", default=uuid.uuid4, editable=False, unique=True)
    device_name = models.CharField("设备名", max_length=128)
    user_agent = models.CharField("User-Agent", max_length=512, blank=True, default="")
    login_ip = models.GenericIPAddressField("登录IP", null=True, blank=True)
    login_at = models.DateTimeField("登录时间", default=timezone.now)
    last_seen_at = models.DateTimeField("最后在线时间", default=timezone.now)
    access_jti = models.CharField("访问令牌JTI", max_length=64)
    refresh_jti = models.CharField("刷新令牌JTI", max_length=64)
    revoked_at = models.DateTimeField("踢出时间", null=True, blank=True)
    revoked_reason = models.CharField("踢出原因", max_length=16, choices=REVOKED_REASON_CHOICES, blank=True, default="")

    class Meta:
        """``UserLoginDevice`` 的 Django 元数据。"""

        db_table = "user_login_devices"
        db_table_comment = "用户登录设备"
        indexes = [
            models.Index(fields=["user", "revoked_at", "login_at"], name="uld_user_active_login_idx"),
            models.Index(fields=["session_id", "revoked_at"], name="uld_session_active_idx"),
        ]


class UserSessionRevocationEvent(models.Model):
    """用户会话撤销的持久事实，供宿主能力消费者可靠追赶。"""

    REASON_LOGOUT = "logout"
    REASON_DISABLE = "disable"
    REASON_DELETED = "deleted"
    REASON_PASSWORD_RESET = "password_reset"
    REASON_CHOICES = (
        (REASON_LOGOUT, "用户退出登录"),
        (REASON_DISABLE, "用户被禁用"),
        (REASON_DELETED, "用户被删除"),
        (REASON_PASSWORD_RESET, "密码被重置"),
    )

    STATUS_PENDING = "pending"
    STATUS_DELIVERING = "delivering"
    STATUS_DELIVERED = "delivered"
    # 长期无人订阅（例如唯一消费插件已停用）时人工收敛的终态，调度器不再追赶。
    STATUS_DISCARDED = "discarded"
    STATUS_CHOICES = (
        (STATUS_PENDING, "等待投递"),
        (STATUS_DELIVERING, "正在投递"),
        (STATUS_DELIVERED, "投递完成"),
        (STATUS_DISCARDED, "已放弃投递"),
    )

    event_id = models.UUIDField("事件ID", primary_key=True, default=uuid.uuid4, editable=False)
    user_id = models.PositiveBigIntegerField("用户ID", db_index=True)
    reason = models.CharField("撤销原因", max_length=16, choices=REASON_CHOICES)
    idempotency_key = models.CharField("幂等键", max_length=160, unique=True)
    occurred_at = models.DateTimeField("发生时间", default=timezone.now)
    status = models.CharField(
        "投递状态",
        max_length=16,
        choices=STATUS_CHOICES,
        default=STATUS_PENDING,
        db_index=True,
    )
    attempt_count = models.PositiveIntegerField("投递次数", default=0)
    next_attempt_at = models.DateTimeField("下次投递时间", default=timezone.now, db_index=True)
    lease_expires_at = models.DateTimeField("投递租约到期时间", null=True, blank=True)
    delivered_at = models.DateTimeField("投递完成时间", null=True, blank=True)
    last_error_code = models.CharField("最后错误码", max_length=64, blank=True, default="")
    created_at = models.DateTimeField("创建时间", auto_now_add=True)
    updated_at = models.DateTimeField("更新时间", auto_now=True)

    class Meta:
        """``UserSessionRevocationEvent`` 的 Django 元数据。"""

        db_table = "auth_user_session_revocation_event"
        db_table_comment = "用户会话撤销持久事件"
        indexes = [
            models.Index(
                fields=["status", "next_attempt_at"],
                name="usr_revoke_due_idx",
            ),
        ]


class PasswordResetRequest(models.Model):
    """密码重置请求：用户忘记密码后提交申请，管理员审批后发送邮箱验证码完成重置。"""

    STATUS_PENDING = "pending"
    STATUS_APPROVED = "approved"
    STATUS_REJECTED = "rejected"
    STATUS_USED = "used"
    STATUS_EXPIRED = "expired"

    STATUS_CHOICES = (
        (STATUS_PENDING, "待审批"),
        (STATUS_APPROVED, "已审批"),
        (STATUS_REJECTED, "已拒绝"),
        (STATUS_USED, "已使用"),
        (STATUS_EXPIRED, "已过期"),
    )

    id = models.UUIDField("请求ID", primary_key=True, default=uuid.uuid4, editable=False)
    user = models.ForeignKey(
        User,
        on_delete=models.CASCADE,
        related_name="password_reset_requests",
        verbose_name="用户",
    )
    status = models.CharField(
        "状态",
        max_length=16,
        choices=STATUS_CHOICES,
        default=STATUS_PENDING,
    )
    approved_by = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="approved_password_reset_requests",
        verbose_name="审批人",
    )
    request_ip = models.GenericIPAddressField("申请IP", null=True, blank=True)
    email_code_sent_at = models.DateTimeField("邮箱验证码发送时间", null=True, blank=True)
    used_at = models.DateTimeField("使用时间", null=True, blank=True)
    expires_at = models.DateTimeField("过期时间")
    created_at = models.DateTimeField("创建时间", auto_now_add=True)
    updated_at = models.DateTimeField("更新时间", auto_now=True)

    class Meta:
        """``PasswordResetRequest`` 的 Django 元数据。"""

        db_table = "auth_password_reset_request"
        db_table_comment = "密码重置请求"
        ordering = ["-created_at"]
        indexes = [
            models.Index(fields=["user", "status"], name="prr_user_status_idx"),
            models.Index(fields=["status", "created_at"], name="prr_status_created_idx"),
        ]

    def is_expired(self) -> bool:
        """判断该密码重置请求是否已过期。

        Returns:
            当前时间达到或超过 ``expires_at`` 时返回 ``True``。
        """
        return timezone.now() >= self.expires_at


class TwoFactorRecoveryCode(models.Model):
    """二次验证恢复码：主验证方式不可用时用于一次性恢复访问。"""

    CODE_COUNT = 10
    CODE_LENGTH = 24

    user = models.ForeignKey(
        User,
        on_delete=models.CASCADE,
        related_name="two_factor_recovery_codes",
        verbose_name="用户",
    )
    code_hash = models.CharField("恢复码哈希", max_length=64, db_index=True)
    consumed_at = models.DateTimeField("消耗时间", null=True, blank=True)
    created_at = models.DateTimeField("创建时间", default=timezone.now)

    class Meta:
        """``TwoFactorRecoveryCode`` 的 Django 元数据。"""

        db_table = "two_factor_recovery_codes"
        db_table_comment = "二次验证恢复码"
        indexes = [
            models.Index(fields=["user", "consumed_at"], name="tfrc_user_consumed_idx"),
        ]

    @staticmethod
    def generate_codes_for_user(user: User) -> list[str]:
        """为用户生成新的恢复码集合，并仅此一次返回明文码。

        Args:
            user: 目标用户实例。

        Returns:
            新生成的明文恢复码列表（仅此一次可见）。
        """
        import hashlib
        import secrets
        import string

        chars = string.ascii_letters + string.digits + "!@#$%"
        raw_codes = []
        records = []
        with transaction.atomic():
            TwoFactorRecoveryCode.objects.filter(user=user, consumed_at__isnull=True).delete()
            for _ in range(TwoFactorRecoveryCode.CODE_COUNT):
                code = "".join(secrets.choice(chars) for _ in range(TwoFactorRecoveryCode.CODE_LENGTH))
                code_hash = hashlib.sha256(code.encode()).hexdigest()
                records.append(TwoFactorRecoveryCode(user=user, code_hash=code_hash))
                raw_codes.append(code)
            TwoFactorRecoveryCode.objects.bulk_create(records)
        return raw_codes

    @staticmethod
    def verify_and_consume(user: User, code: str) -> bool:
        """验证并消耗恢复码（一次性使用）。

        Args:
            user: 目标用户实例。
            code: 待校验的明文恢复码。

        Returns:
            找到匹配且未消耗的恢复码并成功标记时返回 ``True``，否则返回 ``False``。
        """
        import hashlib

        code_hash = hashlib.sha256(code.encode()).hexdigest()
        entry = TwoFactorRecoveryCode.objects.filter(
            user=user,
            code_hash=code_hash,
            consumed_at__isnull=True,
        ).first()
        if entry is None:
            return False
        entry.consumed_at = timezone.now()
        entry.save(update_fields=["consumed_at"])
        return True

    @staticmethod
    def delete_all_for_user(user: User) -> int:
        """删除用户所有恢复码（管理员重置 2FA 时调用）。

        Args:
            user: 目标用户实例。

        Returns:
            删除的恢复码记录数量。
        """
        return TwoFactorRecoveryCode.objects.filter(user=user).delete()[0]

    @staticmethod
    def remaining_count(user: User) -> int:
        """返回用户剩余可用恢复码数量。

        Args:
            user: 目标用户实例。

        Returns:
            未消耗的恢复码数量。
        """
        return TwoFactorRecoveryCode.objects.filter(user=user, consumed_at__isnull=True).count()
