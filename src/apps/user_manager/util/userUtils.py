import re
from django.db import transaction
from django.db.models import QuerySet

from src.apps.user_manager.models import User
from src.util.passwordUtils import encrypt_password, needs_password_rehash, verify_password
from src.util.logger import Log

_PHONE_RE = re.compile(r"^\+?[1-9]\d{6,19}$")


def normalize_phone(value: object) -> str | None:
    """规范化手机号：去除空格、短横线与括号；空字符串返回 None。"""
    if value is None:
        return None
    cleaned = re.sub(r"[\s\-()]+", "", str(value).strip())
    return cleaned or None


def is_valid_phone(value: str | None) -> bool:
    if not value:
        return True
    return bool(_PHONE_RE.fullmatch(value))


def mask_phone(value: str | None) -> str:
    """对手机号做审计/日志脱敏，仅保留前 3 位与后 4 位。"""
    clean = normalize_phone(value)
    if not clean:
        return ""
    if len(clean) <= 7:
        return "*" * len(clean)
    return f"{clean[:3]}****{clean[-4:]}"


def phone_exists(phone: str | None, *, exclude_user_id: int | None = None) -> bool:
    if not phone:
        return False
    qs = User.objects.filter(phone=phone)
    if exclude_user_id is not None:
        qs = qs.exclude(id=exclude_user_id)
    return qs.exists()


def get_user_by_id(uid) -> User | None:
    """
    根据用户id获取用户实例
    :param uid:
    :return: User
    """
    if not uid_exists(uid):
        Log.debug(f'User ID {uid} does not exist')
        return None
    return User.objects.get(id=uid)

async def aget_user_by_id(uid) -> User:
    """
    根据用户id获取用户实例
    :param uid:
    :return: User
    """
    return await User.objects.aget(id=uid)


def get_user_by_username(username) -> User | None:
    return User.objects.filter(userName=username).first()

def username_exists(username) -> bool:
    return User.objects.filter(userName=username).exists()

async def username_aexists(username) -> bool:
    return await User.objects.filter(userName=username).aexists()

def real_name_exists(real_name) -> bool:
    if not real_name:
        return False
    return User.objects.filter(realName=real_name).exists()


def email_exists(email) -> bool:
    if not email:
        return False
    return User.objects.filter(email=email).exists()


def uid_exists(uid) -> bool:
    return User.objects.filter(id=uid).exists()


async def uid_aexists(uid) -> bool:
    return await User.objects.filter(id=uid).aexists()


def verify_username_and_password(user: User, password: str) -> bool:
    """验证用户密码；若存量为旧格式哈希则在验证通过后透明升级为 Argon2id。"""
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
    """
    写入用户新密码到数据库
    :param user: 用户实例
    :param password: 密码
    """
    if not isinstance(user, User):
        return False
    hashed_password, salt = encrypt_password(password)
    user.password = hashed_password
    user.passwordSalt = salt
    user.save(update_fields=["password", "passwordSalt"])

    def _revoke_sessions():
        from src.apps.auth.models import UserLoginDevice
        from src.apps.auth.services.login_devices import revoke_all_user_sessions

        revoke_all_user_sessions(user.id, reason=UserLoginDevice.REVOKED_BY_PASSWORD_RESET)

    transaction.on_commit(_revoke_sessions)
    return user


def get_all_user() -> QuerySet[User]:
    """
    获取所有用户实例
    :return: QuerySet[User]
    """
    return User.objects.all()
