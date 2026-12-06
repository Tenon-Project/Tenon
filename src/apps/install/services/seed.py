"""首装种子服务 — 初始管理员的统一落库逻辑。

``seed_admin_user`` 供 CLI 安装管线（经 ``execute_installation``）与插件
e2e 种子复用；Web 向导演装同名单列于
``apps/install/api/initializer.py``。首装设置（站点、安全策略）由安装管线
内联写入，此处不再保留第二份实现，避免与安装管线语义分叉。
"""

from __future__ import annotations

from dataclasses import dataclass

from src.apps.permission_manager.services import PermissionSeedService
from src.apps.user_manager.models import User
from src.util.passwordUtils import encrypt_password


@dataclass(frozen=True)
class AdminSeedResult:
    """初始管理员创建结果。"""

    user: User
    created: bool


def seed_admin_user(
    *,
    username: str,
    raw_password: str,
    real_name: str,
    email: str,
    is_new_user: bool,
    sync_permissions: bool,
) -> AdminSeedResult:
    """创建（或复用）初始管理员并授予 super_admin 角色。

    :param sync_permissions: 是否先执行一次权限全量播种（首装入口为 True）。
    :return: 用户与是否为本次新建；已存在用户的密码不会被修改。
    """
    hashed_password, salt = encrypt_password(raw_password)
    user, created = User.objects.get_or_create(
        userName=username,
        defaults={
            'realName': real_name,
            'email': email,
            'password': hashed_password,
            'passwordSalt': salt,
            'isNewUser': is_new_user,
        },
    )

    seed_service = PermissionSeedService()
    if sync_permissions:
        seed_service.sync_tables(apply_default_groups=True)
    seed_service.assign_user_group(user, 'super_admin')
    return AdminSeedResult(user=user, created=created)
