"""Gitea OAuth2 授权服务。

管理共享 OAuth 应用的创建与校验，并实现完整的 PKCE 授权码流程：
发起授权（begin）、回调完成（complete）、grant 生命周期与密钥管理。
"""

from __future__ import annotations

import base64
import hashlib
import secrets
from collections.abc import Callable, Mapping
from datetime import datetime, timedelta, timezone
from urllib.parse import urlencode, urlsplit

from .external_url import require_public_url_scheme
from src.plugin_sdk.time import parse_datetime_value


# 共享 OAuth 应用的固定名称与授权范围。
APPLICATION_NAME = "Tenon Workspace Git"
AUTHORIZATION_SCOPE = "write:repository"
# 授权 state 的存活时间与 refresh token 的存活时间。
AUTHORIZATION_TTL = timedelta(minutes=10)
REFRESH_TTL = timedelta(hours=24)


class SharedOAuthApplicationService:
    """共享 OAuth 应用服务：确保 Gitea 侧存在唯一的共享 OAuth2 应用。"""

    def __init__(
        self,
        *,
        client,
        get_client_id: Callable[[], str],
        resolve_client_secret: Callable[[], str],
        store_client_secret: Callable[[str], str],
        set_client_id: Callable[[str], object],
        callback_url: str,
    ) -> None:
        """初始化服务并校验回调 URL。

        Args:
            client: Gitea API 客户端。
            get_client_id: 读取已配置 client_id 的回调。
            resolve_client_secret: 解析 client_secret 的回调。
            store_client_secret: 持久化 client_secret 的回调，返回引用。
            set_client_id: 写回 client_id 的回调。
            callback_url: OAuth 回调地址（须为合法对外 URL）。

        Raises:
            ValueError: 回调 URL 不是合法的绝对公共 URL。
        """
        self._client = client
        self._get_client_id = get_client_id
        self._resolve_client_secret = resolve_client_secret
        self._store_client_secret = store_client_secret
        self._set_client_id = set_client_id
        self._callback_url = _external_url(callback_url, "OAuth callback URL")

    def ensure(self) -> dict[str, object]:
        """确保共享 OAuth 应用存在且配置正确，必要时创建或更新。

        Returns:
            应用状态字典，含 ``configured``、``client_id``、
            ``application_id`` 与 ``created``。

        Raises:
            RuntimeError: 应用列表响应非法、匹配到多个应用、
                创建/更新响应非法、凭据无效或 secret 未持久化。
        """
        applications = self._client.request(
            "GET",
            "/user/applications/oauth2",
            params={"page": 1, "limit": 50},
        )
        if not isinstance(applications, list):
            raise RuntimeError("Gitea OAuth application list is invalid")
        configured_client_id = str(self._get_client_id() or "").strip()
        matches = [
            item for item in applications
            if isinstance(item, Mapping)
            and (
                str(item.get("client_id") or "") == configured_client_id
                if configured_client_id
                else str(item.get("name") or "") == APPLICATION_NAME
            )
        ]
        if len(matches) > 1:
            raise RuntimeError("multiple Gitea OAuth applications match the shared client")

        existing = dict(matches[0]) if matches else None
        if existing and self._application_matches(existing):
            try:
                secret_available = bool(str(self._resolve_client_secret() or ""))
            except (KeyError, LookupError, RuntimeError, ValueError):
                secret_available = False
            if secret_available and str(existing.get("client_id") or "") == configured_client_id:
                return self._result(existing, created=False)

        payload = {
            "name": APPLICATION_NAME,
            "confidential_client": True,
            "skip_secondary_authorization": False,
            "redirect_uris": [self._callback_url],
        }
        if existing:
            application_id = _positive_int(existing.get("id"), "OAuth application id")
            application = self._client.request(
                "PATCH",
                f"/user/applications/oauth2/{application_id}",
                json=payload,
            )
            created = False
        else:
            application = self._client.request(
                "POST",
                "/user/applications/oauth2",
                json=payload,
            )
            created = True
        normalized = self._validate_created_application(application)
        secret_ref = str(self._store_client_secret(normalized["client_secret"]) or "")
        if not secret_ref:
            raise RuntimeError("Gitea OAuth client secret was not persisted")
        self._set_client_id(normalized["client_id"])
        return self._result(normalized, created=created)

    def _application_matches(self, application: Mapping[str, object]) -> bool:
        """判断既有应用是否与共享应用的目标配置一致。

        Args:
            application: Gitea OAuth 应用字典。

        Returns:
            名称、机密客户端、二次授权与回调地址全部一致时返回 ``True``。
        """
        return (
            str(application.get("name") or "") == APPLICATION_NAME
            and application.get("confidential_client") is True
            and (
                application.get("skip_secondary_authorization") is False
                or application.get("skip_secondary_authorization") is None
            )
            and application.get("redirect_uris") == [self._callback_url]
        )

    def _validate_created_application(self, value: object) -> dict[str, object]:
        """校验创建/更新后的 OAuth 应用响应。

        Args:
            value: Gitea 返回的应用字典。

        Returns:
            校验通过的应用字典（client_id/client_secret 已规范化）。

        Raises:
            RuntimeError: 响应不是映射、凭据缺失或超长、应用 ID 非法
                或应用配置与目标不一致。
        """
        if not isinstance(value, Mapping):
            raise RuntimeError("Gitea OAuth application response is invalid")
        application = dict(value)
        client_id = str(application.get("client_id") or "").strip()
        client_secret = str(application.get("client_secret") or "")
        _positive_int(application.get("id"), "OAuth application id")
        if not client_id or len(client_id) > 255 or not client_secret:
            raise RuntimeError("Gitea OAuth application credentials are invalid")
        if not self._application_matches(application):
            raise RuntimeError("Gitea OAuth application configuration differs")
        application["client_id"] = client_id
        application["client_secret"] = client_secret
        return application

    @staticmethod
    def _result(application: Mapping[str, object], *, created: bool) -> dict[str, object]:
        """构造共享 OAuth 应用的状态结果字典。

        Args:
            application: 校验通过的应用字典。
            created: 是否为本次新建。

        Returns:
            含 ``configured``、``client_id``、``application_id``、
            ``created`` 的状态字典。

        Raises:
            RuntimeError: 应用 ID 非法。
        """
        return {
            "configured": True,
            "client_id": str(application.get("client_id") or ""),
            "application_id": _positive_int(application.get("id"), "OAuth application id"),
            "created": bool(created),
        }


class OAuthAuthorizationService:
    """OAuth 授权服务：实现 PKCE 授权码流程的发起与回调完成。"""

    def __init__(
        self,
        *,
        store,
        client_id_provider: Callable[[], str],
        callback_url: str,
        public_url: str,
        store_pkce_secret: Callable[[str, str], str],
        resolve_secret: Callable[[str], str],
        store_refresh_secret: Callable[[str, str], str],
        delete_secret: Callable[[str], object],
        exchange_code: Callable[[Mapping[str, object]], Mapping[str, object]],
        now: Callable[[], datetime] | None = None,
        token_urlsafe: Callable[[int], str] | None = None,
    ) -> None:
        """初始化服务并校验回调与公共 URL。

        Args:
            store: OAuth 状态与 grant 存储仓储。
            client_id_provider: 提供 client_id 的回调。
            callback_url: OAuth 回调地址。
            public_url: Gitea 对外访问基址。
            store_pkce_secret: 持久化 PKCE verifier 的回调。
            resolve_secret: 按引用解析 secret 的回调。
            store_refresh_secret: 持久化 refresh token 的回调。
            delete_secret: 删除 secret 的回调。
            exchange_code: 用授权码换取 token 的回调。
            now: 当前时间提供函数，缺省返回 UTC 当前时间。
            token_urlsafe: 安全随机串生成函数，缺省使用
                ``secrets.token_urlsafe``。

        Raises:
            ValueError: 回调或公共 URL 不是合法的绝对公共 URL。
        """
        self._store = store
        self._client_id_provider = client_id_provider
        self._callback_url = _external_url(callback_url, "OAuth callback URL")
        self._public_url = _external_url(public_url, "Gitea public URL").rstrip("/")
        self._store_pkce_secret = store_pkce_secret
        self._resolve_secret = resolve_secret
        self._store_refresh_secret = store_refresh_secret
        self._delete_secret = delete_secret
        self._exchange_code = exchange_code
        self._now = now or (lambda: datetime.now(timezone.utc))
        self._token_urlsafe = token_urlsafe or secrets.token_urlsafe

    def begin(self, *, user_id: int) -> dict[str, object]:
        """发起 OAuth 授权：生成 PKCE state/verifier 并返回授权 URL。

        若用户已有有效 grant 则直接返回已授权状态，跳过授权流程。

        Args:
            user_id: Panel 用户主键（正整数）。

        Returns:
            授权状态字典：已授权时含 ``authorized=True``、``scope`` 与
            ``version``；未授权时含 ``authorization_url``、``expires_at``
            与 ``code_challenge``。

        Raises:
            ValueError: user_id 非法。
            RuntimeError: 安全随机串生成失败、PKCE verifier 未持久化
                或 client 未配置。
        """
        if isinstance(user_id, bool) or not isinstance(user_id, int) or user_id < 1:
            raise ValueError("user_id is invalid")
        now = _aware(self._now(), "now")
        existing = self._store.get_oauth_user_grant(user_id)
        if isinstance(existing, Mapping):
            active = self._active_grant(existing, now=now)
            if active is not None:
                return {
                    "authorized": True,
                    "user_id": user_id,
                    "scope": active[0],
                    "version": active[1],
                }
        client_id = self._client_id()
        state = str(self._token_urlsafe(32) or "")
        verifier = str(self._token_urlsafe(64) or "")
        if not 32 <= len(state) <= 256 or not 43 <= len(verifier) <= 128:
            raise RuntimeError("secure OAuth state generation failed")
        state_hash = hashlib.sha256(state.encode("utf-8")).hexdigest()
        verifier_ref = str(
            self._store_pkce_secret(f"state-{state_hash[:16]}", verifier) or ""
        )
        if not verifier_ref:
            raise RuntimeError("PKCE verifier was not persisted")
        try:
            persisted = self._store.create_oauth_authorization_state({
                "state_hash": state_hash,
                "user_id": user_id,
                "scope": AUTHORIZATION_SCOPE,
                "code_verifier_secret_ref": verifier_ref,
                "expires_at": now + AUTHORIZATION_TTL,
                "consumed_at": None,
            })
        except Exception:
            self._delete_secret(verifier_ref)
            raise
        if isinstance(persisted, Mapping):
            for old_ref in persisted.get("superseded_secret_refs") or []:
                old_ref = str(old_ref or "")
                if old_ref and old_ref != verifier_ref:
                    self._delete_secret(old_ref)
        challenge = base64.urlsafe_b64encode(
            hashlib.sha256(verifier.encode("ascii")).digest()
        ).rstrip(b"=").decode("ascii")
        query = urlencode({
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": self._callback_url,
            "state": state,
            "scope": AUTHORIZATION_SCOPE,
            "code_challenge_method": "S256",
            "code_challenge": challenge,
        })
        return {
            "authorized": False,
            "authorization_url": f"{self._public_url}/login/oauth/authorize?{query}",
            "expires_at": now + AUTHORIZATION_TTL,
            "code_challenge": challenge,
        }

    @staticmethod
    def _active_grant(
        grant: Mapping[str, object],
        *,
        now: datetime,
    ) -> tuple[str, int] | None:
        """判断既有 grant 是否仍处于活跃有效状态。

        Args:
            grant: 用户 OAuth grant 字典。
            now: 当前时间（须带时区）。

        Returns:
            活跃时返回 ``(scope, version)``；否则返回 ``None``。
        """
        if str(grant.get("state") or "") != "active":
            return None
        scope = str(grant.get("scope") or "")
        if scope != AUTHORIZATION_SCOPE:
            return None
        try:
            expires_at = _aware(grant.get("expires_at"), "OAuth grant expiry")
            version = _positive_int(grant.get("version"), "OAuth grant version")
        except (RuntimeError, ValueError, TypeError):
            return None
        if expires_at <= now:
            return None
        return scope, version

    def complete(
        self,
        *,
        state: object,
        code: object = "",
        error: object = "",
    ) -> dict[str, object]:
        """完成 OAuth 回调：校验 state、换取 token 并持久化 grant。

        Args:
            state: 授权流程返回的 state 字符串。
            code: Gitea 返回的授权码，可为空。
            error: Gitea 返回的授权错误，可为空。

        Returns:
            授权结果字典，含 ``authorized``、``user_id``、``scope``
            与 ``version``。

        Raises:
            PermissionError: state 非法或已消费、授权流程返回错误、
                授权码非法或 PKCE verifier 不可用。
            RuntimeError: refresh token 未持久化、grant 未持久化或
                token 响应违反平台 TTL 契约。
        """
        state_text = str(state or "")
        if not 32 <= len(state_text) <= 256:
            raise PermissionError("OAuth authorization state is invalid")
        state_hash = hashlib.sha256(state_text.encode("utf-8")).hexdigest()
        now = _aware(self._now(), "now")
        authorization = self._store.consume_oauth_authorization_state(
            state_hash,
            now=now,
        )
        if not isinstance(authorization, Mapping):
            raise PermissionError("OAuth authorization state is invalid")
        verifier_ref = str(authorization.get("code_verifier_secret_ref") or "")
        try:
            error_text = str(error or "")
            if error_text:
                if error_text not in {
                    "access_denied",
                    "invalid_request",
                    "invalid_scope",
                    "server_error",
                    "temporarily_unavailable",
                    "unauthorized_client",
                    "unsupported_response_type",
                }:
                    error_text = "oauth_error"
                raise PermissionError(f"Gitea OAuth authorization failed: {error_text}")
            code_text = str(code or "")
            if not code_text or len(code_text) > 1024:
                raise PermissionError("OAuth authorization code is invalid")
            verifier = str(self._resolve_secret(verifier_ref) or "")
            if not 43 <= len(verifier) <= 128:
                raise PermissionError("PKCE verifier is unavailable")
            token = _authorization_token_response(self._exchange_code({
                "grant_type": "authorization_code",
                "client_id": self._client_id(),
                "redirect_uri": self._callback_url,
                "code": code_text,
                "code_verifier": verifier,
            }))
            user_id = _positive_int(authorization.get("user_id"), "OAuth user id")
            current = self._store.get_oauth_user_grant(user_id)
            next_version = int((current or {}).get("version") or 0) + 1
            new_ref = str(
                self._store_refresh_secret(
                    f"user-{user_id}-v{next_version}",
                    token["refresh_token"],
                ) or ""
            )
            if not new_ref:
                raise RuntimeError("OAuth refresh token was not persisted")
            try:
                replaced = self._store.replace_oauth_user_grant({
                    "user_id": user_id,
                    "scope": str(authorization.get("scope") or ""),
                    "refresh_secret_ref": new_ref,
                    "state": "active",
                    "expires_at": now + REFRESH_TTL,
                })
            except Exception:
                self._delete_secret(new_ref)
                raise
            old_ref = str(replaced.get("old_refresh_secret_ref") or "")
            if old_ref and old_ref != new_ref:
                self._delete_secret(old_ref)
            grant = replaced.get("grant")
            if not isinstance(grant, Mapping):
                raise RuntimeError("OAuth user grant was not persisted")
            return {
                "authorized": True,
                "user_id": user_id,
                "scope": str(grant.get("scope") or ""),
                "version": _positive_int(grant.get("version"), "OAuth grant version"),
            }
        finally:
            if verifier_ref:
                self._delete_secret(verifier_ref)

    def _client_id(self) -> str:
        """读取并校验已配置的 OAuth client_id。

        Returns:
            非空且不超过 255 字符的 client_id。

        Raises:
            RuntimeError: client 未配置或 client_id 超长。
        """
        client_id = str(self._client_id_provider() or "").strip()
        if not client_id or len(client_id) > 255:
            raise RuntimeError("Gitea OAuth client is not configured")
        return client_id


def _authorization_token_response(value: object) -> dict[str, str]:
    """校验 Gitea OAuth token 响应并提取 access/refresh token。

    Args:
        value: token 端点返回的映射。

    Returns:
        含 ``access_token`` 与 ``refresh_token`` 的字典。

    Raises:
        RuntimeError: 响应不是映射、token 缺失、token_type 非 bearer
            或 expires_in 不等于平台契约要求的 600 秒。
    """
    if not isinstance(value, Mapping):
        raise RuntimeError("Gitea OAuth token response is invalid")
    access_token = str(value.get("access_token") or "")
    refresh_token = str(value.get("refresh_token") or "")
    token_type = str(value.get("token_type") or "").lower()
    expires_in = value.get("expires_in")
    if (
        not access_token
        or not refresh_token
        or token_type != "bearer"
        or isinstance(expires_in, bool)
        or not isinstance(expires_in, int)
        or expires_in != 600
    ):
        raise RuntimeError("Gitea OAuth token response violates the platform TTL contract")
    return {"access_token": access_token, "refresh_token": refresh_token}


def _external_url(value: object, field: str) -> str:
    """校验对外 URL 为合法的绝对公共地址。

    Args:
        value: 待校验的 URL 原始值。
        field: 用于错误提示的字段名。

    Returns:
        原始 URL 字符串（校验通过）。

    Raises:
        ValueError: 缺少主机名、携带凭据/片段、路径不以 ``/`` 开头，
            或协议不符合对外访问要求。
    """
    raw = str(value or "")
    parsed = urlsplit(raw)
    if (
        not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.fragment
        or (parsed.path and not parsed.path.startswith("/"))
    ):
        raise ValueError(
            f"{field} must be an absolute public URL "
            f"(type={type(value).__name__}, scheme={parsed.scheme!r}, "
            f"host={parsed.hostname!r}, path={parsed.path!r})"
        )
    require_public_url_scheme(parsed, field=field)
    return raw


def _positive_int(value: object, field: str) -> int:
    """校验并返回正整数。

    Args:
        value: 待校验的原始值。
        field: 用于错误提示的字段名。

    Returns:
        大于等于 1 的整数。

    Raises:
        RuntimeError: 值为布尔、无法转整数或小于 1。
    """
    if isinstance(value, bool):
        raise RuntimeError(f"{field} is invalid")
    try:
        result = int(value)
    except (TypeError, ValueError) as exc:
        raise RuntimeError(f"{field} is invalid") from exc
    if result < 1:
        raise RuntimeError(f"{field} is invalid")
    return result


def _aware(value: object, field: str) -> datetime:
    """解析带时区的时间值并转换为 UTC。

    Args:
        value: 待解析的时间原始值。
        field: 用于错误提示的字段名。

    Returns:
        转换到 UTC 时区的 ``datetime``。

    Raises:
        ValueError: 值无法解析或缺失时区信息。
    """
    parsed = parse_datetime_value(value)
    if parsed is None:
        raise ValueError(f"{field} must be timezone-aware")
    return parsed.astimezone(timezone.utc)


__all__ = [
    "APPLICATION_NAME",
    "AUTHORIZATION_SCOPE",
    "OAuthAuthorizationService",
    "SharedOAuthApplicationService",
]
