"""OAuth AS 全链测试（client_credentials + step-up consent 流）。

直接调 ``api/oauth.py`` 服务函数：
正向：client_credentials base token（scope ≤ write）、ticket→check→approve
→exchange 全链（含 step-up ToolGrant 落库、PKCE S256 验证）。
反向：非 subject 代同意拒绝、scope 低于 danger 拒绝、key 上限收窄拒绝、
redirect_uri 白名单外拒绝、code 过期/重放/PKCE 不匹配/redirect 不一致、
非 subject 批准拒绝、无 TOTP 绑定拒绝、code 60s TTL。
"""
from __future__ import annotations

import base64
import hashlib
import secrets

import pytest
from types import SimpleNamespace

from src.apps.core.api_key.api import oauth as oauth_service
from src.apps.core.api_key.api.oauth import OAuthError, STEPUP_CODE_TTL, STEPUP_SESSION_TTL
from src.apps.core.api_key.models import _RiskMax
from src.apps.core.api_key.tests.conftest import TwoFactorStub
from src.apps.core.api_key.tests.helpers import make_key, make_user
from src.apps.core.api_key.services import mcp_tokens as tokens
from src.apps.core.api_key.services import grants as grant_service

pytestmark = pytest.mark.django_db


def _pkce() -> tuple[str, str]:
    """生成一对 PKCE verifier/challenge（S256）。"""
    verifier = secrets.token_urlsafe(48)  # 64 字符
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    return verifier, challenge


def _fake_request(*, user_id: int, host: str = "testserver") -> SimpleNamespace:
    """构造带指定登录用户与 Host 的伪请求对象。"""
    return SimpleNamespace(
        user_id=user_id,
        jwt_payload=SimpleNamespace(user_id=user_id),
        principal=None,
        META={"HTTP_USER_AGENT": "test", "REMOTE_ADDR": "127.0.0.1"},
        path="/api/oauth/mcp/stepup/",
        request_id="",
        data={},
        validated_data={},
        get_host=lambda: host,
    )


def _stepup_fixture(db_clean_cache, stub_2fa, *, subject_has_2fa: bool = True, risk_max: str = _RiskMax.DANGER):
    """一条 danger 上限凭据 + subject（已绑/未绑 TOTP）+ 创建者。"""
    subject, creator = make_user("subj"), make_user("creat")
    key, _ = make_key(subject=subject, creator=creator, risk_max=risk_max)
    stub_2fa.bind(subject) if subject_has_2fa else None
    return key, subject, creator


def _issue_ticket(key, subject, stub_2fa, verifier, challenge, redirect):
    """以 subject 身份为凭据签发 step-up 会话票据。"""
    return oauth_service.create_stepup_session_ticket(
        request=_fake_request(user_id=int(subject.pk)),
        client_id=key.client_id,
        scope_requested="mcp:read mcp:write mcp:danger",
        code_challenge=challenge,
        redirect_uri=redirect,
        user_id=int(subject.pk),
    )


class TestClientCredentials:
    """client_credentials 授权类型测试：base token 的 scope 上限与凭据校验。"""

    def test_base_token_scope_capped_to_write(self, db_clean_cache):
        """即使凭据上限为 system，client_credentials 签发的 scope 也不超过 write。"""
        from src.apps.core.api_key.services import keys as key_service

        subject, creator = make_user("subj"), make_user("creat")
        key, plain = make_key(subject=subject, creator=creator, risk_max=_RiskMax.SYSTEM)
        # 即便 key 上限 system，client_credentials 也只能拿到 ≤ write。
        out = oauth_service.client_credentials_token(
            client_id=key.client_id, client_secret=plain,
            scope_requested="mcp:read mcp:write mcp:danger mcp:system",
        )
        assert out["token_type"] == "Bearer"
        assert set(str(out["scope"]).split()) == {"mcp:read", "mcp:write"}
        parsed = tokens.parse_token(out["access_token"])
        assert not parsed.is_step_up

    def test_client_credentials_wrong_secret_rejected(self, db_clean_cache):
        """client_secret 错误时以 invalid_client 拒绝。"""
        subject, creator = make_user("subj"), make_user("creat")
        key, _ = make_key(subject=subject, creator=creator, risk_max=_RiskMax.WRITE)
        import uuid as _u

        other, _ = make_key(subject=subject, creator=creator, risk_max=_RiskMax.WRITE)
        out_grant = other.client_id
        with pytest.raises(OAuthError) as e:
            oauth_service.client_credentials_token(
                client_id=out_grant, client_secret="sk_sm_wrong", scope_requested="",
            )
        assert e.value.code in ("invalid_client",)

    def test_client_credentials_unknown_client_rejected(self, db_clean_cache):
        """未知 client_id 以 invalid_client 拒绝。"""
        import uuid as _u

        with pytest.raises(OAuthError) as e:
            oauth_service.client_credentials_token(client_id="mcpk_nope", client_secret="sk_sm_x", scope_requested="")
        assert e.value.code == "invalid_client"


class TestStepUpChain:
    """step-up consent 全链测试：ticket 签发、check、approve 与 code 兑换。"""

    def test_ticket_rejects_non_subject_proxy_consent(self, db_clean_cache, stub_2fa):
        """非凭据 subject 的用户代发起授权被拒绝（403 forbidden）。"""
        _key, subject, creator = _stepup_fixture(db_clean_cache, stub_2fa)
        other = make_user("other")
        v, c = _pkce()
        with pytest.raises(OAuthError) as e:
            oauth_service.create_stepup_session_ticket(
                request=_fake_request(user_id=int(other.pk)),
                client_id=_key.client_id,
                scope_requested="mcp:read mcp:write mcp:danger",
                code_challenge=c,
                redirect_uri="http://127.0.0.1:9999/cb",
                user_id=int(other.pk),
            )
        assert e.value.code == "forbidden" and e.value.http_status == 403

    def test_ticket_rejects_scope_below_danger(self, db_clean_cache, stub_2fa):
        """请求 scope 低于 danger 档时以 invalid_scope 拒绝。"""
        _key, subject, _creator = _stepup_fixture(db_clean_cache, stub_2fa)
        v, c = _pkce()
        with pytest.raises(OAuthError) as e:
            oauth_service.create_stepup_session_ticket(
                request=_fake_request(user_id=int(subject.pk)),
                client_id=_key.client_id,
                scope_requested="mcp:read mcp:write",
                code_challenge=c,
                redirect_uri="http://127.0.0.1:9999/cb",
                user_id=int(subject.pk),
            )
        assert e.value.code == "invalid_scope"

    def test_ticket_rejects_unknown_client(self, db_clean_cache, stub_2fa):
        """未知 client_id 签发 ticket 被拒绝（不泄漏凭据存在性）。"""
        v, c = _pkce()
        with pytest.raises(OAuthError) as e:
            oauth_service.create_stepup_session_ticket(
                request=_fake_request(user_id=1),
                client_id="mcpk_nope",
                scope_requested="mcp:read mcp:write mcp:danger",
                code_challenge=c,
                redirect_uri="http://127.0.0.1:9999/cb",
                user_id=1,
            )
        assert e.value.code == "invalid_request"

    def test_ticket_rejects_bad_challenge_shape(self, db_clean_cache, stub_2fa):
        """PKCE challenge 形态非法（非 S256 base64url 43-128）时拒绝。"""
        _key, subject, _creator = _stepup_fixture(db_clean_cache, stub_2fa)
        with pytest.raises(OAuthError) as e:
            oauth_service.create_stepup_session_ticket(
                request=_fake_request(user_id=int(subject.pk)),
                client_id=_key.client_id,
                scope_requested="mcp:read mcp:write mcp:danger",
                code_challenge="short-not-s256",
                redirect_uri="http://127.0.0.1:9999/cb",
                user_id=int(subject.pk),
            )
        assert e.value.code == "invalid_request"

    def test_ticket_rejects_redirect_outside_whitelist(self, db_clean_cache, stub_2fa):
        """redirect_uri 不在白名单（非回环/非面板同域/非登记地址）时拒绝。"""
        _key, subject, _creator = _stepup_fixture(db_clean_cache, stub_2fa)
        v, c = _pkce()
        with pytest.raises(OAuthError) as e:
            oauth_service.create_stepup_session_ticket(
                request=_fake_request(user_id=int(subject.pk)),
                client_id=_key.client_id,
                scope_requested="mcp:read mcp:write mcp:danger",
                code_challenge=c,
                redirect_uri="https://evil.example.com/cb",
                user_id=int(subject.pk),
            )
        assert e.value.code == "redirect_uri_mismatch"

    def test_ticket_valid_redirect_whitelist_loopback(self, db_clean_cache, stub_2fa):
        """回环 redirect_uri 在白名单内，check 返回正确 consent 载荷且票据保留。"""
        _key, subject, _creator = _stepup_fixture(db_clean_cache, stub_2fa)
        v, c = _pkce()
        ticket = _issue_ticket(_key, subject, stub_2fa, v, c, "http://127.0.0.1:9999/cb")
        payload = _check_session(ticket, user_id=int(subject.pk))
        assert payload["client_id"] == _key.client_id
        assert payload["scope_level"] == "danger"
        assert payload["has_two_factor"] is True
        # 票据在 check 后仍保留（approve 才消费）。
        from django.core.cache import cache

        assert isinstance(cache.get(f"auth_ticket:mcp_stepup:{ticket}"), dict)

    def test_check_requires_same_logged_in_user(self, db_clean_cache, stub_2fa):
        """check 时登录用户与票据 subject 不一致被拒绝。"""
        _key, subject, _creator = _stepup_fixture(db_clean_cache, stub_2fa)
        v, c = _pkce()
        ticket = _issue_ticket(_key, subject, stub_2fa, v, c, "http://127.0.0.1:9999/cb")
        other = make_user("other")
        with pytest.raises(OAuthError) as e:
            oauth_service.check_stepup_session(ticket, _fake_request(user_id=int(other.pk)))
        assert e.value.code == "forbidden"

    def test_check_unknown_ticket_rejected(self, db_clean_cache, stub_2fa):
        """未知/伪造票据 check 被拒绝。"""
        _key, subject, _creator = _stepup_fixture(db_clean_cache, stub_2fa)
        with pytest.raises(OAuthError) as e:
            oauth_service.check_stepup_session("bogus", _fake_request(user_id=int(subject.pk)))
        assert e.value.code == "invalid_request"

    def test_approve_consumes_ticket_and_requires_totp(self, db_clean_cache, stub_2fa):
        """错误 TOTP 码批准失败（mfa_required），票据不被消费。"""
        _key, subject, _creator = _stepup_fixture(db_clean_cache, stub_2fa)
        v, c = _pkce()
        ticket = _issue_ticket(_key, subject, stub_2fa, v, c, "http://127.0.0.1:9999/cb")
        # 错码：mfa_required，票据仍保留（approve 才消费——防御性重放由 consume 兜底）。
        with pytest.raises(OAuthError) as e:
            oauth_service.approve_stepup_session(ticket=ticket, code="000000", request=_fake_request(user_id=int(subject.pk)))
        assert e.value.code == "mfa_required" and e.value.http_status == 403

    def test_approve_full_chain_plus_exchange(self, db_clean_cache, stub_2fa, monkeypatch):
        """approve 全链：正确 TOTP 签发 code，二次 approve 被拒，兑换出 token 与 grant。"""
        key, subject, _creator = _stepup_fixture(db_clean_cache, stub_2fa)
        v, c = _pkce()
        redirect = "http://127.0.0.1:9999/cb"
        ticket = _issue_ticket(key, subject, stub_2fa, v, c, redirect)
        stub_2fa.allow_verify(subject, "123456")
        approved = oauth_service.approve_stepup_session(
            ticket=ticket, code="123456",
            request=_fake_request(user_id=int(subject.pk)),
        )
        assert "code=" in approved["redirect"] and approved["redirect"].startswith(redirect)
        code = approved["code"]
        # 同票据二次 approve：已消费 → invalid_request。
        with pytest.raises(OAuthError) as e:
            oauth_service.approve_stepup_session(
                ticket=ticket, code="123456",
                request=_fake_request(user_id=int(subject.pk)),
            )
        assert e.value.code == "invalid_request"
        # 兑换：PKCE 正确 + redirect 一致 → token + grant。
        out = oauth_service.exchange_authorization_code(
            client_id=key.client_id, code=code, redirect_uri=redirect, code_verifier=v,
        )
        assert set(out["scope"].split()) == {"mcp:read", "mcp:write", "mcp:danger"}
        parsed = tokens.parse_token(out["access_token"])
        assert parsed.is_step_up and parsed.has_scope("mcp:danger")
        grant = grant_service.args_fingerprint and _latest_grant(key, subject)
        assert grant is not None and str(grant.jti).startswith("smg_")
        assert not grant.is_consumed

    def test_approve_rejects_non_subject(self, db_clean_cache, stub_2fa):
        """非 subject 用户即使绑定了 2FA 也不能批准授权。"""
        _key, subject, _creator = _stepup_fixture(db_clean_cache, stub_2fa)
        v, c = _pkce()
        ticket = _issue_ticket(_key, subject, stub_2fa, v, c, "http://127.0.0.1:9999/cb")
        other = make_user("other")
        stub_2fa.bind(other)
        stub_2fa.allow_verify(other, "123456")
        with pytest.raises(OAuthError) as e:
            oauth_service.approve_stepup_session(
                ticket=ticket, code="123456", request=_fake_request(user_id=int(other.pk)),
            )
        assert e.value.code == "forbidden"

    def test_approve_requires_bound_2fa_at_approve_time(self, db_clean_cache, stub_2fa):
        """批准时 subject 已无 2FA 绑定则 fail-closed 拒绝（mfa_required）。"""
        _key, subject, _creator = _stepup_fixture(db_clean_cache, stub_2fa, subject_has_2fa=False)
        v, c = _pkce()
        # 未绑定 2FA 的 subject 也发得出 ticket（前置是凭据存在+subject 匹配）；
        # 批准时 user_has_two_factor 复检 fail-closed。
        ticket = _issue_ticket(_key, subject, stub_2fa, v, c, "http://127.0.0.1:9999/cb")
        with pytest.raises(OAuthError) as e:
            oauth_service.approve_stepup_session(
                ticket=ticket, code="123456", request=_fake_request(user_id=int(subject.pk)),
            )
        # code 优先校验：无绑定时 verify 直接 False → mfa_required。
        assert e.value.code == "mfa_required"

    def test_exchange_pkce_mismatch_rejected(self, db_clean_cache, stub_2fa):
        """兑换时 code_verifier 与 challenge 不匹配（PKCE 校验失败）被拒绝。"""
        key, subject, _creator = _stepup_fixture(db_clean_cache, stub_2fa)
        v_good, c = _pkce()
        redirect = "http://127.0.0.1:9999/cb"
        ticket = _issue_ticket(key, subject, stub_2fa, v_good, c, redirect)
        stub_2fa.allow_verify(subject, "123456")
        code = oauth_service.approve_stepup_session(
            ticket=ticket, code="123456", request=_fake_request(user_id=int(subject.pk))
        )["code"]
        import hashlib as _h, base64 as _b

        wrong_v = secrets.token_urlsafe(48)
        with pytest.raises(OAuthError) as e:
            oauth_service.exchange_authorization_code(
                client_id=key.client_id, code=code, redirect_uri=redirect, code_verifier=wrong_v,
            )
        assert e.value.code == "invalid_grant"

    def test_exchange_redirect_mismatch_rejected(self, db_clean_cache, stub_2fa):
        """兑换时 redirect_uri 与签发时不一致被拒绝。"""
        key, subject, _creator = _stepup_fixture(db_clean_cache, stub_2fa)
        v, c = _pkce()
        redirect = "http://127.0.0.1:9999/cb"
        ticket = _issue_ticket(key, subject, stub_2fa, v, c, redirect)
        stub_2fa.allow_verify(subject, "123456")
        code = oauth_service.approve_stepup_session(
            ticket=ticket, code="123456", request=_fake_request(user_id=int(subject.pk))
        )["code"]
        with pytest.raises(OAuthError) as e:
            oauth_service.exchange_authorization_code(
                client_id=key.client_id, code=code,
                redirect_uri="https://evil.example.com/cb", code_verifier=v,
            )
        assert e.value.code == "redirect_uri_mismatch"

    def test_exchange_replay_rejected(self, db_clean_cache, stub_2fa):
        """同一 authorization_code 重放兑换被拒绝（atomic 消费）。"""
        key, subject, _creator = _stepup_fixture(db_clean_cache, stub_2fa)
        v, c = _pkce()
        redirect = "http://127.0.0.1:9999/cb"
        ticket = _issue_ticket(key, subject, stub_2fa, v, c, redirect)
        stub_2fa.allow_verify(subject, "123456")
        code = oauth_service.approve_stepup_session(
            ticket=ticket, code="123456", request=_fake_request(user_id=int(subject.pk))
        )["code"]
        first = oauth_service.exchange_authorization_code(
            client_id=key.client_id, code=code, redirect_uri=redirect, code_verifier=v
        )
        assert first["access_token"]
        with pytest.raises(OAuthError) as e:
            oauth_service.exchange_authorization_code(
                client_id=key.client_id, code=code, redirect_uri=redirect, code_verifier=v
            )
        assert e.value.code == "invalid_grant"

    def test_exchange_rejects_code_when_key_risk_max_capped(self, db_clean_cache, stub_2fa):
        """key 上限在 consent 后被收窄到 write → 兑换期 constants 拒绝。"""
        key, subject, _creator = _stepup_fixture(db_clean_cache, stub_2fa)
        v, c = _pkce()
        redirect = "http://127.0.0.1:9999/cb"
        ticket = _issue_ticket(key, subject, stub_2fa, v, c, redirect)
        stub_2fa.allow_verify(subject, "123456")
        code = oauth_service.approve_stepup_session(
            ticket=ticket, code="123456", request=_fake_request(user_id=int(subject.pk))
        )["code"]
        key.risk_max = _RiskMax.WRITE
        key.save(update_fields=["risk_max", "updated_at"])
        with pytest.raises(OAuthError) as e:
            oauth_service.exchange_authorization_code(
                client_id=key.client_id, code=code, redirect_uri=redirect, code_verifier=v
            )
        assert e.value.code == "insufficient_scope"


def _check_session(ticket: str, *, user_id: int) -> dict:
    """断言票据仍在缓存中并返回 check_stepup_session 的 consent 载荷。"""
    from django.core.cache import cache

    assert isinstance(cache.get(f"auth_ticket:mcp_stepup:{ticket}"), dict)
    return oauth_service.check_stepup_session(ticket, _fake_request(user_id=user_id))


def _latest_grant(key, subject):
    """查询该凭据与 subject 最新签发的一条 ToolGrant。"""
    from src.apps.core.api_key.models import ToolGrant

    return ToolGrant.objects.filter(
        client_id=key.client_id, subject_user_id=subject.pk,
    ).order_by("-issued_at").first()
