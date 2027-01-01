import time
import hashlib
import hmac
import jwt
import uuid
from dataclasses import dataclass, field
from django.core.cache import cache
from django.db import DatabaseError
from django.conf import settings
from src.util.logger import Log
from src.util.cache_keys import CACHE_PREFIX_JWT_BLACKLIST

JWT_SECRET = settings.JWT_SECRET_KEY
JWT_ALGORITHM = 'HS512'
JWT_ACCESS_EXPIRE = 60 * 60 * 2
JWT_REFRESH_EXPIRE = 60 * 60 * 24 * 7


class TokenExpired(Exception):
    """JWT 令牌已过期时抛出的异常。"""
    pass


class TokenInvalid(Exception):
    """JWT 令牌格式、签名或生命周期校验无效时抛出的异常。"""
    pass


class TokenBlacklisted(Exception):
    """JWT 令牌已进入撤销黑名单时抛出的异常。"""
    pass


class TokenTypeMismatch(Exception):
    """JWT 令牌类型（access/refresh）与预期不符时抛出的异常。"""
    pass


class TokenUserDisabled(Exception):
    """令牌所属用户已被禁用或不存在时抛出的异常。"""
    pass


class TokenBackendUnavailable(Exception):
    """JWT 撤销或生命周期校验依赖的后端不可用时抛出的异常。"""
    pass


@dataclass
class TokenPayload:
    """解析后的 JWT 载荷数据对象。"""
    jti: str
    user_id: int
    username: str
    token_type: str
    is_node: bool
    node_uuid: str | None
    iat: float
    exp: float
    session_id: str | None = None
    node_token_version: str | None = None
    # Set only by verify_token after a successful authoritative session query.
    session_user_disabled: bool | None = field(default=None, init=False, repr=False, compare=False)

    @classmethod
    def from_dict(cls, d: dict) -> 'TokenPayload':
        """从 JWT 解码字典构造 ``TokenPayload`` 实例。

        Args:
            d: ``jwt.decode`` 返回的原始载荷字典。

        Returns:
            构造后的 ``TokenPayload`` 对象。
        """
        return cls(
            jti=d.get('sub', ''),
            user_id=d.get('user_id', 0),
            username=d.get('username', ''),
            token_type=d.get('type', ''),
            is_node=d.get('is_node', False),
            node_uuid=d.get('node_uuid'),
            iat=d.get('iat', 0),
            exp=d.get('exp', 0),
            session_id=d.get('session_id'),
            node_token_version=d.get('node_token_version'),
        )


class SimpleUser:
    """基于 JWT 载荷构造的轻量级认证用户对象。"""

    def __init__(self, user_id: int, username: str, is_node: bool = False, node_uuid: str | None = None):
        """初始化轻量用户对象属性。

        Args:
            user_id: 用户或节点主键 ID。
            username: 用户名或节点标识名。
            is_node: 是否为节点身份令牌。
            node_uuid: 节点身份对应的 UUID。
        """
        self.id = user_id
        self.username = username
        self.is_node = is_node
        self.node_uuid = node_uuid
        self.is_authenticated = True
        self.is_active = True
        self.is_staff = False
        self.is_superuser = False

    def __str__(self):
        """返回用户名，缺失时回退为 ``user_<id>``。

        Returns:
            用户可读显示字符串。
        """
        return self.username or f"user_{self.id}"

    def __repr__(self):
        """返回便于调试的对象表示字符串。

        Returns:
            包含 ID 与用户名的表示字符串。
        """
        return f'<SimpleUser id={self.id} username={self.username}>'

    @classmethod
    def from_payload(cls, payload: TokenPayload) -> 'SimpleUser':
        """从 ``TokenPayload`` 实例构造 ``SimpleUser`` 对象。

        Args:
            payload: 已通过校验的令牌载荷。

        Returns:
            对应的 ``SimpleUser`` 实例。
        """
        return cls(
            user_id=payload.user_id,
            username=payload.username,
            is_node=payload.is_node,
            node_uuid=payload.node_uuid,
        )


def _generate_token(
    *,
    user_id: int,
    username: str,
    token_type: str,
    expire_seconds: int,
    is_node: bool = False,
    node_uuid: str = None,
    session_id: str | None = None,
    jti: str | None = None,
    node_token_version: str | None = None,
) -> str:
    """签发指定类型与有效期的 HS512 JWT 令牌。

    Args:
        user_id: 用户或节点主键 ID。
        username: 用户名或节点名。
        token_type: 令牌类型（``access`` 或 ``refresh``）。
        expire_seconds: 令牌有效期（秒）。
        is_node: 是否为节点令牌。
        node_uuid: 节点 UUID。
        session_id: 登录设备会话 ID。
        jti: 可选的令牌唯一 ID；缺省随机生成 UUID。
        node_token_version: 节点凭据版本摘要。

    Returns:
        已签名的 JWT 字符串。
    """
    now = time.time()
    payload = {
        'sub': jti or str(uuid.uuid4()),
        'user_id': user_id,
        'username': username,
        'type': token_type,
        'is_node': is_node,
        'iat': now,
        'exp': now + expire_seconds,
    }
    if node_uuid:
        payload['node_uuid'] = node_uuid
    if session_id:
        payload['session_id'] = str(session_id)
    if node_token_version:
        payload['node_token_version'] = str(node_token_version)
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def generate_access_token(
    user_id: int,
    username: str,
    is_node: bool = False,
    node_uuid: str = None,
    session_id: str | None = None,
    jti: str | None = None,
    node_token_version: str | None = None,
) -> str:
    """签发 JWT access token。

    Args:
        user_id: 用户或节点主键 ID。
        username: 用户名或节点名。
        is_node: 是否为节点令牌。
        node_uuid: 节点 UUID。
        session_id: 登录设备会话 ID。
        jti: 可选的令牌唯一 ID。
        node_token_version: 节点凭据版本摘要。

    Returns:
        已签名的 access JWT 字符串。
    """
    return _generate_token(
        user_id=user_id,
        username=username,
        token_type='access',
        expire_seconds=JWT_ACCESS_EXPIRE,
        is_node=is_node,
        node_uuid=node_uuid,
        session_id=session_id,
        jti=jti,
        node_token_version=node_token_version,
    )


def generate_refresh_token(
    user_id: int,
    username: str,
    is_node: bool = False,
    node_uuid: str = None,
    session_id: str | None = None,
    jti: str | None = None,
    node_token_version: str | None = None,
) -> str:
    """签发 JWT refresh token。

    Args:
        user_id: 用户或节点主键 ID。
        username: 用户名或节点名。
        is_node: 是否为节点令牌。
        node_uuid: 节点 UUID。
        session_id: 登录设备会话 ID。
        jti: 可选的令牌唯一 ID。
        node_token_version: 节点凭据版本摘要。

    Returns:
        已签名的 refresh JWT 字符串。
    """
    return _generate_token(
        user_id=user_id,
        username=username,
        token_type='refresh',
        expire_seconds=JWT_REFRESH_EXPIRE,
        is_node=is_node,
        node_uuid=node_uuid,
        session_id=session_id,
        jti=jti,
        node_token_version=node_token_version,
    )


def node_token_version(node_uuid: str, token_hash: str) -> str:
    """生成与节点当前凭据绑定且不泄露凭据本身的 JWT 版本标识。

    Args:
        node_uuid: 节点 UUID 字符串。
        token_hash: 节点当前凭据哈希。

    Returns:
        SHA-256 十六进制摘要；任一参数为空时返回 ``""``。
    """
    normalized_uuid = str(node_uuid or "").strip()
    normalized_hash = str(token_hash or "").strip()
    if not normalized_uuid or not normalized_hash:
        return ""
    return hashlib.sha256(
        f"{normalized_uuid}:{normalized_hash}".encode("utf-8")
    ).hexdigest()


def _validate_node_token_lifecycle(payload: TokenPayload) -> None:
    """确保节点 JWT 仍对应一个存在且未轮换凭据的节点。

    Args:
        payload: 待校验的节点令牌载荷。

    Raises:
        TokenInvalid: 节点不存在、缺少版本标识或凭据已轮换时抛出。
        TokenBackendUnavailable: 数据库查询异常时抛出。
    """
    if not payload.node_uuid or not payload.node_token_version:
        raise TokenInvalid("node token version missing")
    try:
        from src.apps.node_manager.models import Node

        node = Node.objects.only("uuid", "token_hash").filter(
            uuid=payload.node_uuid,
        ).first()
    except Exception as error:
        Log.error(f"节点 JWT 生命周期校验失败: {type(error).__name__}")
        raise TokenBackendUnavailable() from error
    if node is None:
        raise TokenInvalid("node no longer exists")
    expected = node_token_version(str(node.uuid), node.token_hash)
    if not hmac.compare_digest(expected, str(payload.node_token_version)):
        raise TokenInvalid("node token has been rotated")


def verify_token(token: str, token_type: str = 'access') -> TokenPayload:
    """校验 JWT 令牌并返回解析后的 ``TokenPayload``。

    Args:
        token: 原始 JWT 字符串。
        token_type: 期望的令牌类型（``access`` 或 ``refresh``）。

    Returns:
        校验通过的 ``TokenPayload`` 对象。

    Raises:
        TokenExpired: 令牌已过期时抛出。
        TokenTypeMismatch: 令牌类型与 ``token_type`` 不符时抛出。
        TokenBlacklisted: 令牌已被加入黑名单或会话已吊销时抛出。
        TokenBackendUnavailable: 撤销状态缓存或数据库后端不可用时抛出。
        TokenInvalid: 签名/格式无效或生命周期校验失败时抛出。
    """
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except jwt.ExpiredSignatureError:
        Log.info("[Auth] JWT 已过期")
        raise TokenExpired()
    except jwt.InvalidTokenError as e:
        Log.warning(f"JWT验证失败: {e}")
        raise TokenInvalid(str(e))

    if payload.get('type') != token_type:
        raise TokenTypeMismatch()

    jti = payload.get('sub')
    try:
        blacklisted = cache.get(f'{CACHE_PREFIX_JWT_BLACKLIST}{jti}')
    except Exception as error:
        Log.error(f"JWT撤销状态后端不可用: {type(error).__name__}")
        raise TokenBackendUnavailable() from error
    if blacklisted:
        raise TokenBlacklisted()

    token_payload = TokenPayload.from_dict(payload)
    if token_payload.is_node:
        _validate_node_token_lifecycle(token_payload)
    if token_payload.session_id and not token_payload.is_node:
        try:
            from src.apps.auth.services.login_devices import validate_token_session
            token_payload.session_user_disabled = validate_token_session(token_payload)
        except TokenBlacklisted:
            raise
        except TokenBackendUnavailable:
            raise
        except DatabaseError as exc:
            Log.error(f"登录设备会话存储不可用: {type(exc).__name__}")
            raise TokenBackendUnavailable() from exc
        except Exception as e:
            Log.warning(f"登录设备会话校验失败: {type(e).__name__}")
            raise TokenInvalid() from e

    return token_payload


def blacklist_token(jti: str, expire_seconds: int = JWT_ACCESS_EXPIRE):
    """将指定 JWT ``jti`` 写入 Redis 撤销黑名单。

    Args:
        jti: 令牌唯一标识。
        expire_seconds: 黑名单键过期时间（秒）。

    Raises:
        TokenBackendUnavailable: 缓存写入失败时抛出。
    """
    try:
        cache.set(f'{CACHE_PREFIX_JWT_BLACKLIST}{jti}', True, timeout=expire_seconds)
    except Exception as error:
        Log.error(f"JWT撤销状态写入失败: {type(error).__name__}")
        raise TokenBackendUnavailable() from error


def refresh_tokens(refresh_token: str) -> tuple[str, str]:
    """使用刷新令牌轮换并签发新的访问令牌与刷新令牌对。

    Args:
        refresh_token: 待核销的 refresh JWT 字符串。

    Returns:
        新签发的二元组 ``(access_token, refresh_token)``。

    Raises:
        TokenExpired: ``refresh_token`` 已过期时抛出。
        TokenInvalid: ``refresh_token`` 无效时抛出。
        TokenBlacklisted: ``refresh_token`` 已被撤销时抛出。
        TokenUserDisabled: 对应普通用户不存在或已被禁用时抛出。
        TokenBackendUnavailable: 后端存储不可用时抛出。
    """
    payload = verify_token(refresh_token, token_type='refresh')
    if payload.session_id and not payload.is_node:
        new_access_jti = str(uuid.uuid4())
        new_refresh_jti = str(uuid.uuid4())
        access = generate_access_token(
            payload.user_id,
            payload.username,
            payload.is_node,
            payload.node_uuid,
            session_id=payload.session_id,
            jti=new_access_jti,
            node_token_version=payload.node_token_version,
        )
        refresh = generate_refresh_token(
            payload.user_id,
            payload.username,
            payload.is_node,
            payload.node_uuid,
            session_id=payload.session_id,
            jti=new_refresh_jti,
            node_token_version=payload.node_token_version,
        )
        from src.apps.auth.services.login_devices import rotate_login_device_tokens
        rotate_login_device_tokens(
            session_id=payload.session_id,
            user_id=payload.user_id,
            access_jti=new_access_jti,
            refresh_jti=new_refresh_jti,
            expected_refresh_jti=payload.jti,
        )
        blacklist_token(payload.jti, JWT_REFRESH_EXPIRE)
        return access, refresh

    if not payload.is_node:
        from src.apps.user_manager.models import User

        user = User.objects.only('disable').filter(id=payload.user_id).first()
        if user is None or user.disable:
            raise TokenUserDisabled()

    blacklist_token(payload.jti, JWT_REFRESH_EXPIRE)
    access = generate_access_token(
        payload.user_id,
        payload.username,
        payload.is_node,
        payload.node_uuid,
        node_token_version=payload.node_token_version,
    )
    refresh = generate_refresh_token(
        payload.user_id,
        payload.username,
        payload.is_node,
        payload.node_uuid,
        node_token_version=payload.node_token_version,
    )
    return access, refresh
