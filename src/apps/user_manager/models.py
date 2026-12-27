from django.db import models
from django.db.models import Q


class User(models.Model):
    """存储用户凭据、个人资料与账户状态的持久化模型。"""
    id = models.AutoField(primary_key=True, unique=True)
    userName = models.CharField("用户名", max_length=32, unique=True)
    realName = models.CharField("姓名", max_length=32, null=True, blank=True)
    email = models.EmailField("电子邮箱", max_length=100, null=True, blank=True)
    phone = models.CharField("手机号", max_length=32, null=True, blank=True)
    createdAt = models.DateTimeField("创建时间", null=True, auto_now_add=True)
    lastLoginTime = models.DateTimeField("上次登录时间", null=True, auto_now=True)
    lastLoginIP = models.GenericIPAddressField("上次登录IP", null=True)
    password = models.CharField("密码哈希", max_length=255)
    passwordSalt = models.CharField("密码盐", max_length=128, null=False, unique=True)
    avatar = models.CharField("头像hash", max_length=64, null=True)
    disable = models.BooleanField("是否禁用", default=False, null=True)
    isNewUser = models.BooleanField("是新用户", null=False, default=True)
    maxLoginDevices = models.PositiveSmallIntegerField("同时登录设备上限", default=3)

    class Meta:
        """User 模型的数据表元信息与条件唯一约束。"""
        db_table = "users"
        db_table_comment = "用户"
        constraints = [
            models.UniqueConstraint(
                fields=["realName"],
                condition=Q(realName__isnull=False) & ~Q(realName=""),
                name="uniq_user_real_name_when_present",
            ),
            models.UniqueConstraint(
                fields=["email"],
                condition=Q(email__isnull=False) & ~Q(email=""),
                name="uniq_user_email_when_present",
            ),
            models.UniqueConstraint(
                fields=["phone"],
                condition=Q(phone__isnull=False) & ~Q(phone=""),
                name="uniq_user_phone_when_present",
            ),
        ]
