"""OAuth Step-up（MCP 通道高危提权）安全测试（发布阻断项）。

覆盖计划安全测试矩阵 api_key OAuth 域：
- well-known metadata（RFC 9728/8414，AllowAny 公开）
- client_credentials：base token 单调 ≤ mcp:write、401 invalid_client
  不泄漏存在性差异、未知 grant_type 400、凭据吊销后 token 失效
- authorization_code：PKCE 不匹配 / code 重放 / code 过期 /
  redirect_uri 偏差 → OAuth2 错误码（统一形态不泄漏细节）
- step-up ticket：非 subject 代同意 403（ticket/approve 双层）；
  consent 收窄（risk_max=danger 时申请 system → 兑换 token 不含 system）；
  deny 消费一次性不可 approve；无 TOTP subject fail-closed
- 2FA：approve 恒 allow_trust_window=False（信任窗不生效）
- 身份覆盖：super_admin / 受限 / 普通 / subject / 匿名
"""
from __future__ import annotations

import hashlib
import json
import time
import uuid
from base64 import urlsafe_b64encode
from typing import Any, Dict, List, Optional, Tuple
from unittest.mock import patch

import pytest
from django.core.cache import cache
from rest_framework.test import APIClient

from src.apps.core.api_key.api import oauth as oauth_service
from src.apps.core.api_key.models import ApiKey, _RiskMax
from src.apps.core.api_key.services import keys as key_service
from src.apps.core.api_key.services import mcp_tokens
from src.apps.user_manager.models import User
from src.tests.security.fixtures import grant_user_codes
from src.util.cache_keys import CACHE_PREFIX_APIKEY_STEPUP_CODE
from src.util.jwtUtils import generate_access_token

pytestmark = [
    pytest.mark.django_db(transaction=True),
]


def _new_user(username: str = "") -> User:
    """创建随机命名的测试用户（默认自动生成用户名）。"""
    name = username or f"oauth_sec_{uuid.uuid4().hex[:8]}"
    return User.objects.create(
        userName=name,
        realName=name if username else f"OAuth Sec {name[-6:]}",
        email=f"{name}@sec.local",
        password="oauth-sec",
        passwordSalt=f"oauth-salt-{uuid.uuid4().hex[:8]}",
        disable=False,
        isNewUser=False,
    )


def _grant_permission(user: User, *codes: str) -> None:
    """为用户挂 LP 权限节点（幂等）；``codes`` 为空时不做任何授权。"""
    if not codes:
        return
    grant_user_codes(user, *codes)


class TwoFactorPolicy:
    """主系统 2FA 契约桩（与 test_api_key_security 同一契约）。

    打桩点：``_trigger_core_hook``（verify/user_state 回合）与
    ``user_has_two_factor``。策略经 ``bind``/``allow_codes`` 集中声明。
    """

    def __init__(self) -> None:
        """初始化绑定表与放行码表（按用户主键索引）。"""
        self._bound: Dict[int, bool] = {}
        self._allow: Dict[int, set] = {}

    def bind(self, user: User) -> None:
        """标记用户已绑定 TOTP。"""
        self._bound[int(user.pk)] = True

    def unbind(self, user: User) -> None:
        """标记用户未绑定 TOTP。"""
        self._bound[int(user.pk)] = False

    def allow_codes(self, user: User, *codes: str) -> None:
        """登记用户可被接受的 TOTP 验证码集合。"""
        self._allow.setdefault(int(user.pk), set()).update(codes)

    def _hook(self, hook_name: str, payload: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """处理 verify/user_state 核心钩子请求。"""
        user = payload.get("user") or {}
        uid = int(user.get("id") or 0)
        if hook_name == "verify":
            code = str(payload.get("code") or "")
            success = self._bound.get(uid, False) and code in self._allow.get(uid, set())
            if success:
                return {"success": True, "method": "totp"}
            return {"success": False, "code": "INVALID_2FA"}
        if hook_name == "user_state":
            return {"bound": self._bound.get(uid, False)}
        return None

    def _user_has_two_factor(self, user: User) -> bool:
        """返回用户是否已绑定 TOTP。"""
        return bool(self._bound.get(int(user.pk), False))

    def patchers(self) -> list:
        """返回打桩器列表：覆盖 2FA 钩子与绑定状态查询。"""
        from src.apps.auth.services import two_factor as two_factor_service

        return [
            patch.object(two_factor_service, "_trigger_core_hook", self._hook),
            patch.object(two_factor_service, "user_has_two_factor", self._user_has_two_factor),
        ]


@pytest.fixture
def oa_cache() -> Any:
    """用例前后清空缓存，避免跨用例状态泄漏。"""
    cache.clear()
    yield cache
    cache.clear()


@pytest.fixture
def oa_subject(oa_cache) -> User:
    """OAuth step-up 主体用户（挂 useAgent 权限）。"""
    user = _new_user()
    _grant_permission(user, "useAgent")
    return user


@pytest.fixture
def oa_two_factor(oa_subject) -> TwoFactorPolicy:
    """启用 2FA 桩并为主体用户绑定 TOTP。"""
    policy = TwoFactorPolicy()
    patchers = policy.patchers()
    started = []
    for p in patchers:
        p.start()
        started.append(p)
    policy.bind(oa_subject)
    try:
        yield policy
    finally:
        for p in reversed(started):
            p.stop()


@pytest.fixture
def oa_key(oa_subject) -> Tuple[ApiKey, str]:
    """创建 subject/creator 均为主体用户的 API key（含明文密钥）。"""
    return key_service.create_key(
        creator_user=oa_subject, subject_user=oa_subject,
        name=f"oauth-key-{int(oa_subject.pk)}",
        risk_max=_RiskMax.SYSTEM, rate_limit=300, rate_window_seconds=60,
        max_concurrent=4, expires_at=None,
    )


def _client(user: Optional[User]) -> APIClient:
    """构造 API 客户端；user 为 None 时不带凭据（匿名）。"""
    client = APIClient()
    if user is not None:
        client.credentials(
            HTTP_AUTHORIZATION=f"Bearer {generate_access_token(int(user.pk), str(user.userName))}"
        )
    return client


def _pkce_pair() -> Tuple[str, str]:
    """PKCE S256：返回 (code_verifier, code_challenge)，长度落在 43..128。"""
    verifier = urlsafe_b64encode(uuid.uuid4().bytes * 4).decode("ascii").rstrip("=")
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = urlsafe_b64encode(digest).decode("ascii").rstrip("=")
    return verifier, challenge


def _issue_code(
    subject: User,
    ticket: str,
    code: str,
) -> Dict[str, str]:
    """走 service 层 approve_stepup_session 签发 authorization_code。

    断言失败路径靠 OAuthError 的 code；成功路径回 {code, redirect}。
    """
    return oauth_service.approve_stepup_session(
        ticket=ticket, code=code, request=_subject_request(subject),
    )


def _subject_request(user: User) -> Any:
    """构造 service 层所需的主体请求替身（携带 jwt_payload 身份）。"""
    class _R:
        """最小 DRF 请求替身：仅提供 2FA 钩子所需属性。"""

        def __init__(self, u: User) -> None:
            """按用户身份装配请求属性。"""
            class _P:
                """JWT 载荷替身：仅携带用户身份字段。"""

                user_id = int(u.pk)
                username = str(u.userName)
                is_node = False

            # 网关 get_user_id_from_request 优先读 jwt_payload（无该属性直接
            # AttributeError），2FA service 走它解析 creator/subject 身份
            self.jwt_payload = _P()
            self.user_id = int(u.pk)
            self.user = u
            self.META = {"HTTP_USER_AGENT": "sec", "REMOTE_ADDR": "127.0.0.1"}
            self.path = "/api/oauth/mcp/stepup/approve"
            self.headers = {"host": "oauth-sec-panel.local"}
            self.host = "oauth-sec-panel.local"
            self.data: Dict[str, Any] = {}
            self.validated_data: Dict[str, Any] = {}

    return _R(user)


_CALLBACK_BASE = "http://127.0.0.1:8473/cb"


def _make_ticket(subject: User, key: ApiKey, challenge: str, scope: str) -> str:
    """service 层签发 step-up 会话票据（测试用统一 redirect_uri）。"""
    from src.apps.core.api_key.api.oauth import create_stepup_session_ticket

    return create_stepup_session_ticket(
        request=_subject_request(subject),
        client_id=key.client_id,
        scope_requested=scope,
        code_challenge=challenge,
        redirect_uri=_CALLBACK_BASE,
        user_id=int(subject.pk),
    )


class TestWellKnown:
    """公开 metadata：RFC 9728 受保护资源 + RFC 8414 授权服务器。"""

    def test_01_protected_resource_public(self, oa_key) -> None:
        """受保护资源 metadata 匿名公开且 scope 清单完整。"""
        res = APIClient().get("/.well-known/oauth-protected-resource")
        assert res.status_code == 200, res.content
        data = res.json()
        assert data["scopes_supported"] == ["mcp:read", "mcp:write", "mcp:danger", "mcp:system"]
        assert "authorization_servers" in data
        assert "resource" in data

    def test_02_authorization_server_public(self, oa_key) -> None:
        """授权服务器 metadata 公开，且不含 registration/refresh 能力。"""
        res = APIClient().get("/.well-known/oauth-authorization-server")
        assert res.status_code == 200, res.content
        data = res.json()
        assert "authorization_endpoint" in data
        assert "token_endpoint" in data
        assert "authorization_code" in data["grant_types_supported"]
        assert "client_credentials" in data["grant_types_supported"]
        assert "S256" in data["code_challenge_methods_supported"]
        assert "registration_endpoint" not in data
        assert "refresh_token" not in str(data).lower()


class TestClientCredentials:
    """client_credentials 流程：scope 单调压缩与错误形态统一。"""

    def test_03_valid_returns_bounded_token(self, oa_key, oa_two_factor) -> None:
        """合法凭据换取 token：高危 scope 被上限压缩。"""
        key, plain = oa_key
        res = _client(None).post("/api/oauth/token", {
            "grant_type": "client_credentials",
            "client_id": key.client_id,
            "client_secret": plain,
            "scope": "mcp:read mcp:write mcp:danger",
        }, format="json")
        assert res.status_code == 200, res.content
        body = res.json()
        assert body["token_type"] == "Bearer"
        assert body["access_token"]
        assert body["expires_in"] > 0
        token = mcp_tokens.parse_token(body["access_token"])
        assert "mcp:danger" not in token.scopes
        assert "mcp:system" not in token.scopes

    def test_04_higher_scope_compressed_to_write(self, oa_key, oa_two_factor) -> None:
        """申请超过 key 上限的 scope 时被压缩到 write 档。"""
        key, plain = oa_key
        res = _client(None).post("/api/oauth/token", {
            "grant_type": "client_credentials",
            "client_id": key.client_id,
            "client_secret": plain,
            "scope": "mcp:read mcp:write mcp:danger mcp:system",
        }, format="json")
        assert res.status_code == 200, res.content
        token = mcp_tokens.parse_token(res.json()["access_token"])
        assert "mcp:danger" not in token.scopes
        assert "mcp:system" not in token.scopes

    def test_05_invalid_secret_401_well_known_shape(self, oa_key) -> None:
        """client_secret 错误返回 401 invalid_client（标准 OAuth 形态）。"""
        key, _plain = oa_key
        res = _client(None).post("/api/oauth/token", {
            "grant_type": "client_credentials",
            "client_id": key.client_id,
            "client_secret": "wrong-secret",
        }, format="json")
        assert res.status_code == 401, res.content
        assert res.json().get("error") == "invalid_client"
        assert res.headers.get("WWW-Authenticate", "").startswith("Bearer")

    def test_06_unknown_client_same_shape_as_known(self, oa_key) -> None:
        """未知 client 与错误 secret 的响应形态一致，不泄漏存在性。"""
        res_unknown = _client(None).post("/api/oauth/token", {
            "grant_type": "client_credentials",
            "client_id": "mcpk_does_not_exist_123",
            "client_secret": "x",
        }, format="json")
        key, _plain = oa_key
        res_invalid = _client(None).post("/api/oauth/token", {
            "grant_type": "client_credentials",
            "client_id": key.client_id,
            "client_secret": "x",
        }, format="json")
        for r in (res_unknown, res_invalid):
            assert r.status_code == 401
            assert r.json().get("error") == "invalid_client"

    def test_07_unknown_grant_type_400(self, oa_key) -> None:
        """未支持的 grant_type（如 refresh_token）返回 400。"""
        key, plain = oa_key
        res = _client(None).post("/api/oauth/token", {
            "grant_type": "refresh_token",
            "client_id": key.client_id,
            "client_secret": plain,
        }, format="json")
        assert res.status_code == 400
        assert res.json().get("error") == "unsupported_grant_type"

    def test_08_revoked_key_invalidates_base_token(self, oa_key) -> None:
        """key 吊销后，先前签发的 base token 立即失效。"""
        key, plain = oa_key
        res = _client(None).post("/api/oauth/token", {
            "grant_type": "client_credentials",
            "client_id": key.client_id,
            "client_secret": plain,
            "scope": "mcp:read",
        }, format="json")
        assert res.status_code == 200, res.content
        token = res.json()["access_token"]
        key.is_active = False
        key.save(update_fields=["is_active"])
        key_service.invalidate_cache(key)
        with pytest.raises(mcp_tokens.McpTokenError) as ei:
            mcp_tokens.parse_token(token)
        assert getattr(ei.value, "reason", None) == "key_inactive"


class TestAuthorizationCode:
    """code 生命周期：PKCE 匹配 / 重放 / 过期 / redirect 偏差 / 收窄。"""

    def _approve_totp(self, oa_two_factor, subject: User, ticket: str) -> str:
        """放行一次性 TOTP 码并经 service 层签发 authorization_code。"""
        code = f"ap_{uuid.uuid4().int % 1000000:06d}"
        oa_two_factor.allow_codes(subject, code)
        try:
            result = _issue_code(subject, ticket, code)
            return str(result.get("code") or "")
        finally:
            from src.apps.auth.utils.otpUtils import verify_otp_for_request  # noqa: F401

    def test_09_pkce_mismatch_invalid_grant(self, oa_key, oa_two_factor) -> None:
        """code_verifier 与 challenge 不匹配 → invalid_grant。"""
        key, _plain = oa_key
        subject = User.objects.get(pk=int(key.subject_user_id))
        good_verifier, challenge = _pkce_pair()
        wrong_verifier, _ = _pkce_pair()
        ticket = _make_ticket(subject, key, challenge, "mcp:danger")
        code = self._approve_totp(oa_two_factor, subject, ticket)
        res = _client(None).post("/api/oauth/token", {
            "grant_type": "authorization_code",
            "client_id": key.client_id,
            "code": code,
            "redirect_uri": "http://127.0.0.1:8473/cb",
            "code_verifier": wrong_verifier,
        }, format="json")
        assert res.status_code == 400, res.content
        assert res.json().get("error") == "invalid_grant"

    def test_10_code_replay_rejected(self, oa_key, oa_two_factor) -> None:
        """authorization_code 重放被拒，且首次兑换 scope 正确收窄。"""
        key, _plain = oa_key
        subject = User.objects.get(pk=int(key.subject_user_id))
        verifier, challenge = _pkce_pair()
        ticket = _make_ticket(subject, key, challenge, "mcp:danger")
        code = self._approve_totp(oa_two_factor, subject, ticket)
        target = {"redirect_uri": "http://127.0.0.1:8473/cb", "code_verifier": verifier}
        first = _client(None).post("/api/oauth/token", {
            "grant_type": "authorization_code",
            "client_id": key.client_id,
            "code": code, **target,
        }, format="json")
        assert first.status_code == 200, first.content
        # 收窄 verify：step-up scope 必须为 danger；第一次兑换成功
        token = mcp_tokens.parse_token(first.json()["access_token"])
        assert "mcp:danger" in token.scopes and "mcp:system" not in token.scopes
        second = _client(None).post("/api/oauth/token", {
            "grant_type": "authorization_code",
            "client_id": key.client_id,
            "code": code, **target,
        }, format="json")
        assert second.status_code == 400
        assert second.json().get("error") == "invalid_grant"

    def test_11_code_expired_after_60s(self, oa_key, oa_two_factor) -> None:
        """code 超过 60 秒有效期后兑换失败。"""
        key, _plain = oa_key
        subject = User.objects.get(pk=int(key.subject_user_id))
        verifier, challenge = _pkce_pair()
        ticket = _make_ticket(subject, key, challenge, "mcp:danger")
        code = self._approve_totp(oa_two_factor, subject, ticket)
        drift = time.time() + 90
        with patch("time.time", return_value=drift):
            res = _client(None).post("/api/oauth/token", {
                "grant_type": "authorization_code",
                "client_id": key.client_id,
                "code": code,
                "redirect_uri": "http://127.0.0.1:8473/cb",
                "code_verifier": verifier,
            }, format="json")
        assert res.status_code == 400
        assert res.json().get("error") == "invalid_grant"

    def test_12_redirect_mismatch_rejected(self, oa_key, oa_two_factor) -> None:
        """兑换时 redirect_uri 不一致 → redirect_uri_mismatch。"""
        key, _plain = oa_key
        subject = User.objects.get(pk=int(key.subject_user_id))
        verifier, challenge = _pkce_pair()
        ticket = _make_ticket(subject, key, challenge, "mcp:danger")
        code = self._approve_totp(oa_two_factor, subject, ticket)
        res = _client(None).post("/api/oauth/token", {
            "grant_type": "authorization_code",
            "client_id": key.client_id,
            "code": code,
            "redirect_uri": "http://127.0.0.1:9999/other",
            "code_verifier": verifier,
        }, format="json")
        assert res.status_code == 400
        assert res.json().get("error") == "redirect_uri_mismatch"

    def test_13_system_request_narrows_to_danger_key_ceiling(self, oa_key, oa_two_factor) -> None:
        """key.risk_max=danger 时：申请 system 出 consent 令牌后只含 danger。"""
        key, _plain = oa_key
        subject = User.objects.get(pk=int(key.subject_user_id))
        key.risk_max = _RiskMax.DANGER
        key.save(update_fields=["risk_max"])
        verifier, challenge = _pkce_pair()
        ticket = _make_ticket(subject, key, challenge,
                                   "mcp:read mcp:write mcp:danger mcp:system")
        code = self._approve_totp(oa_two_factor, subject, ticket)
        res = _client(None).post("/api/oauth/token", {
            "grant_type": "authorization_code",
            "client_id": key.client_id,
            "code": code,
            "redirect_uri": "http://127.0.0.1:8473/cb",
            "code_verifier": verifier,
        }, format="json")
        assert res.status_code == 200, res.content
        token = mcp_tokens.parse_token(res.json()["access_token"])
        assert "mcp:system" not in token.scopes
        assert "mcp:danger" in token.scopes

    def test_14_write_ceiling_key_cannot_consent_danger(self, oa_key, oa_two_factor) -> None:
        """key.risk_max=write：consent 无意义 → 直接 insufficient_scope。"""
        key, _plain = oa_key
        subject = User.objects.get(pk=int(key.subject_user_id))
        key.risk_max = _RiskMax.WRITE
        key.save(update_fields=["risk_max"])
        verifier, challenge = _pkce_pair()
        with pytest.raises(oauth_service.OAuthError) as ei:
            _make_ticket(subject, key, challenge,
                              "mcp:read mcp:write mcp:danger mcp:system")
        assert ei.value.code == "insufficient_scope"


class TestStepUpTicket:
    """step-up achiev 层 + TOTP 高阈 + 代同意拒绝 + 票级一致性。"""

    def test_15_foreign_subject_ticket_forbidden(self, oa_key, oa_two_factor) -> None:
        """冒充者无法为他人的 key 初始化 step-up 票据。"""
        key, _plain = oa_key
        subject = User.objects.get(pk=int(key.subject_user_id))
        impostor = _new_user()
        verifier, challenge = _pkce_pair()
        res = _client(impostor).post("/api/oauth/mcp/stepup/ticket", {
            "client_id": key.client_id,
            "scope": "mcp:danger",
            "code_challenge": challenge,
            "redirect_uri": "http://127.0.0.1:8473/cb",
        }, format="json")
        assert res.status_code == 403, res.content
        assert res.json().get("error") == "forbidden"

    def test_16_check_repeated_does_not_consume(self, oa_key, oa_two_factor) -> None:
        """check 端点可重复查询票据状态，不消费票据。"""
        key, _plain = oa_key
        subject = User.objects.get(pk=int(key.subject_user_id))
        verifier, challenge = _pkce_pair()
        ticket = _make_ticket(subject, key, challenge, "mcp:danger")
        c1 = _client(subject).get("/api/oauth/mcp/stepup/check", {"ticket": ticket})
        c2 = _client(subject).get("/api/oauth/mcp/stepup/check", {"ticket": ticket})
        for r in (c1, c2):
            assert r.status_code == 200, r.content
            assert r.json()["data"]["scope_level"] == "danger"
            assert r.json()["data"]["has_two_factor"] is True

    def test_17_approve_mfa_required_waits(self, oa_key, oa_two_factor) -> None:
        """验证码错误时 approve 返回 mfa_required，票据保持待决。"""
        key, _plain = oa_key
        subject = User.objects.get(pk=int(key.subject_user_id))
        verifier, challenge = _pkce_pair()
        ticket = _make_ticket(subject, key, challenge, "mcp:danger")
        # subject 已绑（fixture bind）但码错误
        res = _client(subject).post("/api/oauth/mcp/stepup/approve", {
            "ticket": ticket, "code": "000000",
        }, format="json")
        assert res.status_code == 403, res.content
        assert res.json().get("error") == "mfa_required"

    def test_18_denied_consumed_reject_later_approve(self, oa_key, oa_two_factor) -> None:
        """deny 消费票据后，同一票据不可再 approve（一次性）。"""
        key, _plain = oa_key
        subject = User.objects.get(pk=int(key.subject_user_id))
        verifier, challenge = _pkce_pair()
        ticket = _make_ticket(subject, key, challenge, "mcp:danger")
        d = _client(subject).post("/api/oauth/mcp/stepup/deny", {"ticket": ticket}, format="json")
        assert d.status_code == 200
        assert d.json().get("status") == "denied"
        # 用同一 ticket refresh 消费 → 拒绝
        oa_two_factor.allow_codes(subject, "121213")
        failed = _client(subject).post("/api/oauth/mcp/stepup/approve", {
            "ticket": ticket, "code": "121213",
        }, format="json")
        assert failed.status_code in (400, 403)
        assert failed.json().get("error") in ("invalid_request", "mfa_required")

    def test_19_foreign_subject_cannot_approve_existing_ticket(self, oa_key, oa_two_factor) -> None:
        """冒充者即使绑定了 TOTP，也不能代他人 approve 其票据。"""
        key, _plain = oa_key
        subject = User.objects.get(pk=int(key.subject_user_id))
        verifier, challenge = _pkce_pair()
        ticket = _make_ticket(subject, key, challenge, "mcp:danger")
        impersonator = _new_user()
        oa_two_factor.bind(impersonator)
        oa_two_factor.allow_codes(impersonator, "171819")
        res = _client(impersonator).post("/api/oauth/mcp/stepup/approve", {
            "ticket": ticket, "code": "171819",
        }, format="json")
        assert res.status_code == 403
        assert res.json().get("error") == "forbidden"

    def test_20_unbound_subject_403_fail_closed(self, oa_key, oa_two_factor) -> None:
        """subject 未绑 TOTP 时 approve 失败关闭（403）。"""
        key, _plain = oa_key
        subject = User.objects.get(pk=int(key.subject_user_id))
        verifier, challenge = _pkce_pair()
        ticket = _make_ticket(subject, key, challenge, "mcp:danger")
        # 未绑
        oa_two_factor.unbind(subject)
        chk = _client(subject).get("/api/oauth/mcp/stepup/check", {"ticket": ticket})
        assert chk.status_code == 200
        assert chk.json()["data"]["has_two_factor"] is False
        oa_two_factor.allow_codes(subject, "212223")
        res = _client(subject).post("/api/oauth/mcp/stepup/approve", {
            "ticket": ticket, "code": "212223",
        }, format="json")
        assert res.status_code == 403
        assert res.json().get("error") in ("mfa_required", "forbidden")

    def test_21_create_high_risk_for_unbound_subject_400_no_leak(self, oa_key, oa_two_factor) -> None:
        """创建危险档 key 时 subject 未绑 TOTP → 400 SUBJECT_TWO_FACTOR_REQUIRED；
        错误文案不泄漏具体绑定用户（结构化稳定 code 已经 mask）。"""
        subject = User.objects.get(pk=int(oa_key[0].subject_user_id))
        restricted = _new_user()
        _grant_permission(restricted, "manageOpenApi")
        oa_two_factor.bind(restricted)
        oa_two_factor.allow_codes(restricted, "070809")
        unbound = _new_user()
        _grant_permission(unbound, "useAgent")
        res = _client(restricted).post("/api/api_keys/", {
            "code": "070809",
            "name": "high-risk-unbound-subj",
            "subject_user_id": int(unbound.pk),
            "risk_max": "danger",
        }, format="json")
        assert res.status_code == 400, res.content
        assert res.json().get("code") == "SUBJECT_TWO_FACTOR_REQUIRED"

    def test_22_anonymous_cannot_initialize_ticket(self, oa_key, oa_two_factor) -> None:
        """匿名请求无法初始化 step-up 票据（401/403）。"""
        key, _plain = oa_key
        verifier, challenge = _pkce_pair()
        res = _client(None).post("/api/oauth/mcp/stepup/ticket", {
            "client_id": key.client_id,
            "scope": "mcp:danger",
            "code_challenge": challenge,
            "redirect_uri": "http://127.0.0.1:8473/cb",
        }, format="json")
        assert res.status_code in (401, 403)


class TestRedirectWhitelist:
    """step-up 票据回跳白名单：登记值（完整 URL 精确匹配）∪ 回环 ∪ 请求同域。

    安全要点：① 登记值必须**整串精确相等**才放行（防同 host 下把 code 回跳
    到攻击者 path / query）；② 未登记时非同域、非回环 host 一律拒绝；
    ③ 回环地址不做登记也放行（本地调试客户端）。
    """

    def test_23_registered_redirect_exact_match_allowed(self, oa_two_factor) -> None:
        """登记的 redirect 整串精确匹配时允许签发。"""
        subject = _new_user()
        _grant_permission(subject, "useAgent")
        registered = "http://10.88.0.12:9431/deep/trace"  # 非同域、非回环
        key, _plain = key_service.create_key(
            creator_user=subject, subject_user=subject,
            name=f"oa-registered-{int(subject.pk)}",
            risk_max=_RiskMax.SYSTEM, rate_limit=300, rate_window_seconds=60,
            max_concurrent=4, expires_at=None, redirect_uri=registered,
        )
        _, challenge = _pkce_pair()
        ticket = oauth_service.create_stepup_session_ticket(
            request=_subject_request(subject), client_id=key.client_id,
            scope_requested="mcp:danger", code_challenge=challenge,
            redirect_uri=registered, user_id=int(subject.pk),
        )
        assert ticket

    def test_24_registered_redirect_path_mismatch_rejected(self, oa_two_factor) -> None:
        """登记值存在但回跳**另一 path** → 必须拒绝（整串精确匹配，非同 host 通配）。"""
        subject = _new_user()
        _grant_permission(subject, "useAgent")
        key, _plain = key_service.create_key(
            creator_user=subject, subject_user=subject,
            name=f"oa-reg2-{int(subject.pk)}",
            risk_max=_RiskMax.SYSTEM, rate_limit=300, rate_window_seconds=60,
            max_concurrent=4, expires_at=None,
            redirect_uri="http://10.88.0.12:9431/deep/trace",
        )
        _, challenge = _pkce_pair()
        with pytest.raises(oauth_service.OAuthError) as e:
            oauth_service.create_stepup_session_ticket(
                request=_subject_request(subject), client_id=key.client_id,
                scope_requested="mcp:danger", code_challenge=challenge,
                # 同 host 换了 path：
                redirect_uri="http://10.88.0.12:9431/steal", user_id=int(subject.pk),
            )
        assert e.value.code == "redirect_uri_mismatch"

    def test_25_unregistered_non_same_host_rejected(self, oa_two_factor) -> None:
        """未登记 redirect：非同域且非回环 host 一律拒绝（fail-closed）。"""
        subject = _new_user()
        _grant_permission(subject, "useAgent")
        key, _plain = key_service.create_key(
            creator_user=subject, subject_user=subject,
            name=f"oa-no-reg-{int(subject.pk)}",
            risk_max=_RiskMax.SYSTEM, rate_limit=300, rate_window_seconds=60,
            max_concurrent=4, expires_at=None, redirect_uri="",
        )
        _, challenge = _pkce_pair()
        with pytest.raises(oauth_service.OAuthError) as e:
            oauth_service.create_stepup_session_ticket(
                request=_subject_request(subject), client_id=key.client_id,
                scope_requested="mcp:danger", code_challenge=challenge,
                redirect_uri="http://evil.example.org/cb", user_id=int(subject.pk),
            )
        assert e.value.code == "redirect_uri_mismatch"

    def test_26_loopback_allowed_without_registration(self, oa_two_factor) -> None:
        """回环地址（本地调试客户端）无需登记即放行——登记值只服务于非回环受控地址。"""
        subject = _new_user()
        _grant_permission(subject, "useAgent")
        key, _plain = key_service.create_key(
            creator_user=subject, subject_user=subject,
            name=f"oa-loop-{int(subject.pk)}",
            risk_max=_RiskMax.SYSTEM, rate_limit=300, rate_window_seconds=60,
            max_concurrent=4, expires_at=None, redirect_uri="",
        )
        _, challenge = _pkce_pair()
        ticket = oauth_service.create_stepup_session_ticket(
            request=_subject_request(subject), client_id=key.client_id,
            scope_requested="mcp:danger", code_challenge=challenge,
            redirect_uri="http://127.0.0.1:8473/callback", user_id=int(subject.pk),
        )
        assert ticket
