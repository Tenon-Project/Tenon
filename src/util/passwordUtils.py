import base64
import hashlib
import hmac
import re
import secrets
import string
from re import Match

from cryptography.exceptions import InvalidKey
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

ARGON2ID_PREFIX = "argon2id$"
ARGON2ID_VERSION = 19
ARGON2ID_MEMORY_COST = 65536
ARGON2ID_ITERATIONS = 3
ARGON2ID_LANES = 4
ARGON2ID_LENGTH = 32
_ARGON2ID_RE = re.compile(
    r"^argon2id\$v=(?P<version>\d+)\$m=(?P<memory>\d+),t=(?P<iterations>\d+),p=(?P<lanes>\d+)"
    r"\$(?P<salt>[A-Za-z0-9+/=_-]+)\$(?P<digest>[A-Za-z0-9+/=_-]+)$"
)


def _argon2id_params() -> tuple[int, int, int]:
    """读取 Argon2id 参数；测试配置可覆盖以平衡用例执行吞吐。

    Returns:
        三元组 ``(memory_cost, iterations, lanes)``。
    """
    try:
        from django.conf import settings

        if getattr(settings, "configured", False):
            mem = int(getattr(settings, "PASSWORD_HASH_ARGON2_MEMORY_COST", ARGON2ID_MEMORY_COST))
            iters = int(getattr(settings, "PASSWORD_HASH_ARGON2_ITERATIONS", ARGON2ID_ITERATIONS))
            lanes = int(getattr(settings, "PASSWORD_HASH_ARGON2_LANES", ARGON2ID_LANES))
            return max(8192, mem), max(1, iters), max(1, lanes)
    except Exception:
        pass
    return ARGON2ID_MEMORY_COST, ARGON2ID_ITERATIONS, ARGON2ID_LANES


def GeneratePassword(length=12):
    """使用密码学安全随机数生成器生成随机密码。

    Args:
        length: 生成密码的字符长度。

    Returns:
        随机生成的密码字符串。
    """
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
    """验证密码是否符合指定强度等级规则。

    等级定义：
    1. 无限制（仅限制长度 6-16 位）；
    2. 弱密码（数字+英文 6-16 位）；
    3. 中密码（数字+英文大小写 8-20 位）；
    4. 强密码（数字+英文大小写+特殊符号 8-20 位）。

    Args:
        password: 待校验的明文密码字符串。
        level: 密码强度等级（1–4）。

    Returns:
        二元组 ``(match_or_bool, rule_description)``。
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


def encrypt_password(password: str) -> tuple[str, str]:
    """使用 Argon2id 生成口令哈希，并返回独立的随机盐列占位值。

    Args:
        password: 明文口令字符串。

    Returns:
        二元组 ``(encoded_argon2id_hash, random_salt_hex)``。
    """
    memory_cost, iterations, lanes = _argon2id_params()
    salt_bytes = secrets.token_bytes(16)
    digest = Argon2id(
        salt=salt_bytes,
        length=ARGON2ID_LENGTH,
        iterations=iterations,
        lanes=lanes,
        memory_cost=memory_cost,
    ).derive(str(password).encode("utf-8"))
    salt_b64 = base64.urlsafe_b64encode(salt_bytes).rstrip(b"=").decode("ascii")
    digest_b64 = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    encoded = (
        f"argon2id$v={ARGON2ID_VERSION}$m={memory_cost},t={iterations},p={lanes}"
        f"${salt_b64}${digest_b64}"
    )
    return encoded, secrets.token_hex(32)


def _b64url_decode_padded(text: str) -> bytes:
    """补齐缺失的填充符并解码 URL-safe Base64 字符串。

    Args:
        text: 未必带 ``=`` 填充符的 URL-safe Base64 字符串。

    Returns:
        解码后的原始字节串。
    """
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode((text + padding).encode("ascii"))


def verify_password(hashed_password, password, salt) -> bool:
    """验证口令是否与存储的哈希匹配。

    支持新版 Argon2id 编码串，并保留旧版 PBKDF2-HMAC-SHA256 兼容校验以支持登录时透明升级。

    Args:
        hashed_password: 数据库存储的口令哈希字符串。
        password: 用户提交的明文口令。
        salt: 旧版 PBKDF2 格式使用的随机盐值。

    Returns:
        校验通过返回 ``True``，否则返回 ``False``。
    """
    stored = str(hashed_password or "")
    raw_password = str(password or "").encode("utf-8")
    if stored.startswith(ARGON2ID_PREFIX):
        matched = _ARGON2ID_RE.fullmatch(stored)
        if not matched or int(matched.group("version")) != ARGON2ID_VERSION:
            return False
        try:
            salt_bytes = _b64url_decode_padded(matched.group("salt"))
            expected_digest = _b64url_decode_padded(matched.group("digest"))
            memory_cost = int(matched.group("memory"))
            iterations = int(matched.group("iterations"))
            lanes = int(matched.group("lanes"))
            if memory_cost < 1024 or iterations < 1 or lanes < 1 or not expected_digest:
                return False
            Argon2id(
                salt=salt_bytes,
                length=len(expected_digest),
                iterations=iterations,
                lanes=lanes,
                memory_cost=memory_cost,
            ).verify(raw_password, expected_digest)
            return True
        except (InvalidKey, ValueError, TypeError):
            return False

    expected = hashlib.pbkdf2_hmac(
        'sha256',
        raw_password,
        str(salt or "").encode('utf-8'),
        100000,
    )
    if hmac.compare_digest(stored, expected.hex()):
        return True
    # 兼容旧格式：旧密码存储为 str(bytes) 表示
    try:
        return hmac.compare_digest(stored, str(expected))
    except Exception:
        return False


def needs_password_rehash(hashed_password: str | None) -> bool:
    """判断现有口令哈希是否需要升级到当前 Argon2id 基线参数。

    Args:
        hashed_password: 数据库存储的口令哈希字符串。

    Returns:
        需要重新哈希升级时返回 ``True``，否则返回 ``False``。
    """
    stored = str(hashed_password or "")
    matched = _ARGON2ID_RE.fullmatch(stored)
    if not matched:
        return True
    target_mem, target_iters, target_lanes = _argon2id_params()
    return (
        int(matched.group("version")) != ARGON2ID_VERSION
        or int(matched.group("memory")) < target_mem
        or int(matched.group("iterations")) < target_iters
        or int(matched.group("lanes")) < target_lanes
    )


# snake_case 别名（PEP 8 风格）
generate_password = GeneratePassword
verify_password_rules = verifyPasswordRules
