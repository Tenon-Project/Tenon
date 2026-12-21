from __future__ import annotations

import ipaddress
import re
from datetime import timedelta
from typing import TYPE_CHECKING

from django.core.cache import cache
from django.db import transaction
from django.utils import timezone

from src.apps.auth.models import UserLoginDevice
from src.apps.user_manager.models import User
from src.util.cache_keys import CACHE_KEY_LOGIN_DEVICE_TOUCH
from src.util.Request import getClientIp
from src.util.jwtUtils import (
    JWT_ACCESS_EXPIRE,
    TokenBackendUnavailable,
    TokenBlacklisted,
    TokenUserDisabled,
)

if TYPE_CHECKING:
    from django.http import HttpRequest
    from src.util.jwtUtils import TokenPayload


DEVICE_NAME_MAX_LEN = 128
USER_AGENT_MAX_LEN = 512
TOUCH_THROTTLE_SECONDS = 60
# 僵尸会话判定窗口：客户端 last_seen_at 早于该窗口即视为早已离线，
# 在设备上限判定前先按过期清理，不占用活跃设备名额。
STALE_SESSION_GRACE = JWT_ACCESS_EXPIRE


def _clean_text(value: str | None, max_len: int) -> str:
    if not value:
        return ""
    cleaned = re.sub(r"\s+", " ", str(value).strip())
    cleaned = "".join(ch for ch in cleaned if ch.isprintable())
    return cleaned[:max_len]


def _normalize_ip(value: str | None) -> str | None:
    if not value:
        return None
    candidate = str(value).strip()
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return None


def _browser_from_user_agent(user_agent: str) -> str:
    if "Edg/" in user_agent:
        return "Microsoft Edge"
    if "Firefox/" in user_agent:
        return "Firefox"
    if "Chrome/" in user_agent and "Chromium" not in user_agent:
        return "Chrome"
    if "Safari/" in user_agent and "Chrome/" not in user_agent:
        return "Safari"
    return "浏览器"


def _platform_from_user_agent(user_agent: str) -> str:
    if "Windows NT" in user_agent:
        return "Windows"
    if "Mac OS X" in user_agent and "Mobile" not in user_agent:
        return "macOS"
    if "iPhone" in user_agent:
        return "iPhone"
    if "iPad" in user_agent:
        return "iPad"
    if "Android" in user_agent:
        return "Android"
    if "Linux" in user_agent:
        return "Linux"
    return "未知设备"


def resolve_device_name(request: HttpRequest, explicit_name: str | None = None) -> str:
    device_name = _clean_text(explicit_name, DEVICE_NAME_MAX_LEN)
    if device_name:
        return device_name
    user_agent = _clean_text(request.META.get("HTTP_USER_AGENT", ""), USER_AGENT_MAX_LEN)
    if not user_agent:
        return "未知设备"
    return _clean_text(f"{_browser_from_user_agent(user_agent)} / {_platform_from_user_agent(user_agent)}", DEVICE_NAME_MAX_LEN)


def _blacklist_token_pair(access_jti: str | None, refresh_jti: str | None) -> None:
    from src.util.jwtUtils import JWT_ACCESS_EXPIRE, JWT_REFRESH_EXPIRE, blacklist_token
    if access_jti:
        blacklist_token(access_jti, JWT_ACCESS_EXPIRE)
    if refresh_jti:
        blacklist_token(refresh_jti, JWT_REFRESH_EXPIRE)


def create_login_device(
    *,
    user: User,
    request: HttpRequest,
    session_id: str,
    access_jti: str,
    refresh_jti: str,
    device_name: str | None = None,
) -> UserLoginDevice:
    login_ip = _normalize_ip(getClientIp(request))
    user_agent = _clean_text(request.META.get("HTTP_USER_AGENT", ""), USER_AGENT_MAX_LEN)
    resolved_name = resolve_device_name(request, device_name)
    revoked_tokens: list[tuple[str | None, str | None]] = []

    with transaction.atomic():
        locked_user = User.objects.select_for_update().get(id=user.id)
        if locked_user.disable:
            raise TokenUserDisabled()
        limit = max(int(locked_user.maxLoginDevices or 1), 1)
        now = timezone.now()
        stale_before = now - timedelta(seconds=STALE_SESSION_GRACE)

        # 先清理僵尸会话：客户端早已不再活跃（last_seen_at 超过访问令牌
        # 生命周期）的行不占用设备名额，避免陈旧标签页/测试遗留把活跃
        # 槽位占满，导致新登录误踢仍在线的真实设备。
        # 并发正确性由入口的 User 行锁串行化保证；QuerySet.update() 本身
        # 不携带 FOR UPDATE，这里的 select_for_update 只为迭代 SELECT
        # 的行内容一致性。
        stale_qs = (
            UserLoginDevice.objects.select_for_update()
            .filter(user=locked_user, revoked_at__isnull=True, last_seen_at__lt=stale_before)
        )
        for item in stale_qs:
            revoked_tokens.append((item.access_jti, item.refresh_jti))
        stale_qs.update(
            revoked_at=now,
            revoked_reason=UserLoginDevice.REVOKED_BY_EXPIRED,
        )

        session = UserLoginDevice.objects.create(
            user=locked_user,
            session_id=session_id,
            device_name=resolved_name,
            user_agent=user_agent,
            login_ip=login_ip,
            access_jti=access_jti,
            refresh_jti=refresh_jti,
        )

        active_qs = (
            UserLoginDevice.objects.select_for_update()
            .filter(user=locked_user, revoked_at__isnull=True)
            .order_by("login_at", "id")
        )
        overflow = active_qs.count() - limit
        if overflow > 0:
            revoke_ids: list[int] = []
            for item in active_qs[:overflow]:
                revoke_ids.append(item.id)
                revoked_tokens.append((item.access_jti, item.refresh_jti))
            UserLoginDevice.objects.filter(id__in=revoke_ids).update(
                revoked_at=now,
                revoked_reason=UserLoginDevice.REVOKED_BY_LIMIT,
            )

        transaction.on_commit(lambda: [_blacklist_token_pair(access, refresh) for access, refresh in revoked_tokens])
        return session


def validate_token_session(payload: TokenPayload) -> None:
    session = (
        UserLoginDevice.objects.filter(
            session_id=payload.session_id,
            user_id=payload.user_id,
        )
        .only("session_id", "access_jti", "refresh_jti", "revoked_at", "last_seen_at")
        .first()
    )
    if session is None or session.revoked_at is not None:
        raise TokenBlacklisted()

    expected_jti = session.access_jti if payload.token_type == "access" else session.refresh_jti
    if expected_jti and expected_jti != payload.jti:
        raise TokenBlacklisted()

    if payload.token_type == "access":
        touch_login_device(str(session.session_id))


def touch_login_device(session_id: str) -> None:
    cache_key = f"{CACHE_KEY_LOGIN_DEVICE_TOUCH}:{session_id}"
    try:
        if cache.get(cache_key):
            return
        cache.set(cache_key, True, timeout=TOUCH_THROTTLE_SECONDS)
    except Exception as error:
        raise TokenBackendUnavailable() from error
    UserLoginDevice.objects.filter(session_id=session_id, revoked_at__isnull=True).update(last_seen_at=timezone.now())


def rotate_login_device_tokens(
    *,
    session_id: str,
    user_id: int,
    access_jti: str,
    refresh_jti: str,
    expected_refresh_jti: str | None = None,
) -> None:
    with transaction.atomic():
        locked_user = User.objects.select_for_update().filter(id=user_id).first()
        if locked_user is None or locked_user.disable:
            raise TokenUserDisabled()
        session = UserLoginDevice.objects.select_for_update().filter(
            session_id=session_id,
            user_id=user_id,
            revoked_at__isnull=True,
        ).first()
        if session is None:
            raise TokenBlacklisted()
        # refresh token 严格单次使用：锁内必须与当前记录的 jti 完全一致。
        # 存量行 refresh_jti 为空说明会话状态已损坏，按失效处理而非放行。
        if expected_refresh_jti is not None and session.refresh_jti != expected_refresh_jti:
            raise TokenBlacklisted()
        session.access_jti = access_jti
        session.refresh_jti = refresh_jti
        session.last_seen_at = timezone.now()
        session.save(update_fields=["access_jti", "refresh_jti", "last_seen_at"])


def revoke_payload_device(payload: TokenPayload, *, reason: str = UserLoginDevice.REVOKED_BY_LOGOUT) -> None:
    if not payload.session_id or payload.is_node:
        return
    session = UserLoginDevice.objects.filter(
        session_id=payload.session_id,
        user_id=payload.user_id,
        revoked_at__isnull=True,
    ).first()
    if session is None:
        return
    revoke_login_device(session, reason=reason)


def revoke_login_device(session: UserLoginDevice, *, reason: str) -> None:
    token_pair = (session.access_jti, session.refresh_jti)
    UserLoginDevice.objects.filter(id=session.id, revoked_at__isnull=True).update(
        revoked_at=timezone.now(),
        revoked_reason=reason,
    )
    transaction.on_commit(lambda: _blacklist_token_pair(*token_pair))


def list_user_login_devices(*, user_id: int, current_session_id: str | None = None) -> list[dict]:
    sessions = UserLoginDevice.objects.filter(user_id=user_id, revoked_at__isnull=True).order_by("-last_seen_at", "-login_at")
    return [
        {
            "sessionId": str(session.session_id),
            "deviceName": session.device_name,
            "loginIp": session.login_ip,
            "loginAt": session.login_at,
            "lastSeenAt": session.last_seen_at,
            "current": current_session_id is not None and str(session.session_id) == str(current_session_id),
        }
        for session in sessions
    ]


def revoke_user_login_device(*, user_id: int, session_id: str, current_session_id: str | None = None) -> str:
    if current_session_id and str(session_id) == str(current_session_id):
        return "current"
    session = UserLoginDevice.objects.filter(
        user_id=user_id,
        session_id=session_id,
        revoked_at__isnull=True,
    ).first()
    if session is None:
        return "not_found"
    revoke_login_device(session, reason=UserLoginDevice.REVOKED_BY_USER)
    return "revoked"


def revoke_all_user_sessions(user_id: int, *, reason: str) -> int:
    """撤销用户所有活跃登录设备，并在事务提交后拉黑对应 JWT。"""
    sessions = list(
        UserLoginDevice.objects.filter(user_id=user_id, revoked_at__isnull=True)
        .only("id", "access_jti", "refresh_jti")
        .order_by("id")
    )
    if not sessions:
        return 0

    token_pairs = [(session.access_jti, session.refresh_jti) for session in sessions]
    ids = [session.id for session in sessions]
    updated = UserLoginDevice.objects.filter(id__in=ids, revoked_at__isnull=True).update(
        revoked_at=timezone.now(),
        revoked_reason=reason,
    )
    transaction.on_commit(lambda: [_blacklist_token_pair(access, refresh) for access, refresh in token_pairs])
    return int(updated)
