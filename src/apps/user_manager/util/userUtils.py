import re
from django.db import transaction
from django.db.models import QuerySet

from src.apps.user_manager.models import User
from src.util.passwordUtils import encrypt_password, needs_password_rehash, verify_password
from src.util.logger import Log

_PHONE_RE = re.compile(r"^\+?[1-9]\d{6,19}$")


def normalize_phone(value: object) -> str | None:
    """规范化手机号，去除空格、短横线与括号。

    Args:
        value: 原始手机号输入值。

    Returns:
        清理后的手机号字符串；输入为空或缺失时返回 None。
    """
    if value is None:
        return None
    cleaned = re.sub(r"[\s\-()]+", "", str(value).strip())
    return cleaned or None


def is_valid_phone(value: str | None) -> bool:
    """校验规范化后的手机号是否符合允许的格式。

    Args:
        value: 规范化后的手机号字符串；为空或 None 时视为有效。

    Returns:
        为空或匹配手机号正则时返回 True，否则返回 False。
    """
    if not value:
        return True
    return bool(_PHONE_RE.fullmatch(value))


def mask_phone(value: str | None) -> str:
    """对手机号进行审计与日志脱敏处理。

    规范化长度超过 7 位时仅保留前 3 位与后 4 位。

    Args:
        value: 待脱敏的手机号字符串。

    Returns:
        脱敏后的手机号字符串；输入缺失时返回空字符串。
    """
    clean = normalize_phone(value)
    if not clean:
        return ""
    if len(clean) <= 7:
        return "*" * len(clean)
    return f"{clean[:3]}****{clean[-4:]}"


def phone_exists(phone: str | None, *, exclude_user_id: int | None = None) -> bool:
    """检查指定手机号是否已被其他用户占用。

    Args:
        phone: 待检查的规范化手机号。
        exclude_user_id: 可选的排除用户 ID。

    Returns:
        存在其他匹配用户记录时返回 True，否则返回 False。
    """
    if not phone:
        return False
    qs = User.objects.filter(phone=phone)
    if exclude_user_id is not None:
        qs = qs.exclude(id=exclude_user_id)
    return qs.exists()


def get_user_by_id(uid) -> User | None:
    """按主键查询用户实例。

    Args:
        uid: 用户主键 ID。

    Returns:
        匹配的 User 实例；不存在时返回 None。
    """
    if not uid_exists(uid):
        Log.debug(f'User ID {uid} does not exist')
        return None
    return User.objects.get(id=uid)

async def aget_user_by_id(uid) -> User:
    """按主键异步查询用户实例。

    Args:
        uid: 用户主键 ID。

    Returns:
        匹配的 User 实例。
    """
    return await User.objects.aget(id=uid)


def get_user_by_username(username) -> User | None:
    """按用户名查询首个匹配的用户实例。

    Args:
        username: 待查询的用户名。

    Returns:
        匹配的 User 实例；未找到时返回 None。
    """
    return User.objects.filter(userName=username).first()

def username_exists(username) -> bool:
    """检查用户名是否已存在。

    Args:
        username: 待检查的用户名。

    Returns:
        存在同名用户时返回 True，否则返回 False。
    """
    return User.objects.filter(userName=username).exists()

async def username_aexists(username) -> bool:
    """异步检查用户名是否已存在。

    Args:
        username: 待检查的用户名。

    Returns:
        存在同名用户时返回 True，否则返回 False。
    """
    return await User.objects.filter(userName=username).aexists()

def real_name_exists(real_name) -> bool:
    """检查真实姓名是否已被占用。

    Args:
        real_name: 待检查的真实姓名。

    Returns:
        非空真实姓名已存在时返回 True，否则返回 False。
    """
    if not real_name:
        return False
    return User.objects.filter(realName=real_name).exists()


def email_exists(email) -> bool:
    """检查电子邮箱是否已被占用。

    Args:
        email: 待检查的电子邮箱地址。

    Returns:
        非空邮箱已存在时返回 True，否则返回 False。
    """
    if not email:
        return False
    return User.objects.filter(email=email).exists()


def uid_exists(uid) -> bool:
    """检查指定主键的用户是否存在。

    Args:
        uid: 用户主键 ID。

    Returns:
        用户存在时返回 True，否则返回 False。
    """
    return User.objects.filter(id=uid).exists()


async def uid_aexists(uid) -> bool:
    """异步检查指定主键的用户是否存在。

    Args:
        uid: 用户主键 ID。

    Returns:
        用户存在时返回 True，否则返回 False。
    """
    return await User.objects.filter(id=uid).aexists()


def verify_username_and_password(user: User, password: str) -> bool:
    """校验用户密码，并在旧格式哈希通过时透明升级为 Argon2id。

    Args:
        user: 待校验的用户模型实例。
        password: 待核验的明文密码。

    Returns:
        密码匹配时返回 True，否则返回 False。
    """
    if not isinstance(user, User):
        return False
    if not verify_password(user.password, password, user.passwordSalt):
        return False
    if needs_password_rehash(user.password):
        try:
            hashed_password, salt = encrypt_password(password)
            user.password = hashed_password
            user.passwordSalt = salt
            user.save(update_fields=["password", "passwordSalt"])
        except Exception as exc:
            Log.warning(f"用户 {user.id} 口令透明升级 Argon2id 失败: {exc}")
    return True


def write_user_new_password_to_database(user: User, password: str):
    """加密并写入用户新密码，同时注册事务提交后吊销会话的回调。

    Args:
        user: 待更新密码的用户模型实例。
        password: 需要加密保存的新明文密码。

    Returns:
        更新后的 User 实例；``user`` 不是 User 实例时返回 False。
    """
    if not isinstance(user, User):
        return False
    hashed_password, salt = encrypt_password(password)
    user.password = hashed_password
    user.passwordSalt = salt
    user.save(update_fields=["password", "passwordSalt"])

    def _revoke_sessions():
        """在密码更新事务提交后吊销该用户全部活跃登录会话。"""
        from src.apps.auth.models import UserLoginDevice
        from src.apps.auth.services.login_devices import revoke_all_user_sessions

        revoke_all_user_sessions(user.id, reason=UserLoginDevice.REVOKED_BY_PASSWORD_RESET)

    transaction.on_commit(_revoke_sessions)
    return user


def get_all_user() -> QuerySet[User]:
    """返回全部用户账户的查询集。

    Returns:
        包含所有 User 记录的 QuerySet。
    """
    return User.objects.all()
