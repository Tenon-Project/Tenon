import time
import hashlib
import hmac
import jwt
import uuid
from dataclasses import dataclass
from django.core.cache import cache
from django.conf import settings
from src.util.logger import Log
from src.util.cache_keys import CACHE_PREFIX_JWT_BLACKLIST

JWT_SECRET = settings.JWT_SECRET_KEY
JWT_ALGORITHM = 'HS256'
JWT_ACCESS_EXPIRE = 60 * 60 * 2
JWT_REFRESH_EXPIRE = 60 * 60 * 24 * 7


class TokenExpired(Exception):
    pass


class TokenInvalid(Exception):
    pass


class TokenBlacklisted(Exception):
    pass


class TokenTypeMismatch(Exception):
    pass


class TokenUserDisabled(Exception):
    pass


class TokenBackendUnavailable(Exception):
    pass


@dataclass
class TokenPayload:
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

    @classmethod
    def from_dict(cls, d: dict) -> 'TokenPayload':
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
    def __init__(self, user_id: int, username: str, is_node: bool = False, node_uuid: str | None = None):
        self.id = user_id
        self.username = username
        self.is_node = is_node
        self.node_uuid = node_uuid
        self.is_authenticated = True
        self.is_active = True
        self.is_staff = False
        self.is_superuser = False

    def __str__(self):
        return self.username or f"user_{self.id}"

    def __repr__(self):
        return f'<SimpleUser id={self.id} username={self.username}>'

    @classmethod
    def from_payload(cls, payload: TokenPayload) -> 'SimpleUser':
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
    """生成与节点当前凭据绑定、但不泄露凭据本身的 JWT 版本标识。"""
    normalized_uuid = str(node_uuid or "").strip()
    normalized_hash = str(token_hash or "").strip()
    if not normalized_uuid or not normalized_hash:
        return ""
    return hashlib.sha256(
        f"{normalized_uuid}:{normalized_hash}".encode("utf-8")
    ).hexdigest()


def _validate_node_token_lifecycle(payload: TokenPayload) -> None:
    """确保节点 JWT 仍对应一个存在且未轮换凭据的节点。"""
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
    """
    验证令牌，返回 TokenPayload。
    过期抛 TokenExpired，类型不匹配抛 TokenTypeMismatch，
    黑名单抛 TokenBlacklisted，其他无效抛 TokenInvalid。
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
            validate_token_session(token_payload)
        except TokenBlacklisted:
            raise
        except TokenBackendUnavailable:
            raise
        except Exception as e:
            Log.warning(f"登录设备会话校验失败: {e}")
            raise TokenInvalid(str(e))

    return token_payload


def blacklist_token(jti: str, expire_seconds: int = JWT_ACCESS_EXPIRE):
    try:
        cache.set(f'{CACHE_PREFIX_JWT_BLACKLIST}{jti}', True, timeout=expire_seconds)
    except Exception as error:
        Log.error(f"JWT撤销状态写入失败: {type(error).__name__}")
        raise TokenBackendUnavailable() from error


def refresh_tokens(refresh_token: str) -> tuple[str, str]:
    """
    使用刷新令牌获取新的访问/刷新令牌对。
    refresh_token 过期抛 TokenExpired，无效抛 TokenInvalid。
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
