import hashlib
import hmac
import re
import secrets
import string
from re import Match


def GeneratePassword(length=12):
    """随机生成密码（使用密码学安全的随机数生成器）"""
    characters = string.ascii_letters + string.digits + string.punctuation
    password = ''.join(secrets.choice(characters) for _ in range(length))
    return password


def generate_transcription_safe_password(length: int = 16) -> str:
    """生成便于人工转述的随机密码。

    与 :func:`GeneratePassword` 的区别是排除转义敏感符号（``\\``/``"``/``'``/`` ` ``）
    与易混淆字符（``l``/``I``/``1``/``O``/``0``）。默认密码常被复制到终端、
    shell、聊天工具或配置文件里，含反斜杠与引号时极易在转述中丢失或被吞掉，
    导致「密码明明正确却登录失败」。

    Args:
        length: 密码长度，至少 8 位。

    Returns:
        仅由字母、数字与少量安全符号组成的密码。
    """
    safe_symbols = '!#$%&*+-=?@^~'
    alphabet = string.ascii_letters + string.digits + safe_symbols
    alphabet = ''.join(
        ch for ch in alphabet if ch not in 'lI1O0'
    )
    size = max(8, int(length))
    return ''.join(secrets.choice(alphabet) for _ in range(size))


def verifyPasswordRules(password, level=0) -> tuple[Match[str] | None, str] | tuple[bool, str]:
    """
    验证密码是否符合规则
    :param password: str 密码
    :param level: int
    :return: tuple[Match[str] | None, str] | tuple[bool, str]
    1.无限制(仅限制长度 6-16位)
    2.弱密码(限制数字+英文 6-16位)
    3.中密码(限制数字+英文大小写 8-20位)
    4.强密码(限制数字+英文大小写+特殊符号 8-20位)
    """
    match level:
        case 1:
            return re.match(r'^.{6,16}$', password), "仅限制长度 6-16位"
        case 2:
            return re.match(r'^(?=.*\d)(?=.*[a-zA-Z]).{6,16}$', password), "数字+英文 6-16位"
        case 3:
            return re.match(r'^(?=.*\d)(?=.*[a-z])(?=.*[A-Z]).{8,20}$', password), "数字+英文大小写 8-20位"
        case 4:
            return re.match(r'^(?=.*?[A-Z])(?=.*?[a-z])(?=.*?[0-9])(?=.*?[^\w\s]).{8,20}$', password), "数字+英文大小写+特殊符号 8-20位"
    return False, "未知的密码等级"


def encrypt_password(password):
    salt = secrets.token_hex(32)
    hashed_password = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt.encode('utf-8'), 100000)
    return hashed_password.hex(), salt


def verify_password(hashed_password, password, salt):
    """
    验证密码
    支持新格式（hex 字符串）和旧格式（str(bytes) 字符串）。
    """
    expected = hashlib.pbkdf2_hmac(
        'sha256',
        password.encode('utf-8'),
        salt.encode('utf-8'),
        100000
    )
    if hmac.compare_digest(hashed_password, expected.hex()):
        return True
    # 兼容旧格式：旧密码存储为 str(bytes) 表示
    try:
        return hmac.compare_digest(hashed_password, str(expected))
    except Exception:
        return False


# snake_case 别名（PEP 8 风格）
generate_password = GeneratePassword
verify_password_rules = verifyPasswordRules
