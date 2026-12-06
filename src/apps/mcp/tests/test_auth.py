"""MCP 鉴权层单测：scope 映射、scope_not_met、401/403 响应构造、
resolve_identity 的 Bearer 解析与逐场景封禁。

resolve_identity 内部经 sync_to_async(thread_sensitive=False) 走工作线程
读凭据/token 状态（孤儿连接）——必须挂 ``transaction=True``（探针验证的
线程模型硬约束；默认 django_db 下 SQLite 快照事务与 worker 连接互锁）。
"""
from __future__ import annotations

import asyncio

import jwt as pyjwt
import pytest
from django.http import HttpRequest

from src.apps.core.api_key.models import _RiskMax, ApiKey
from src.apps.core.api_key.services import mcp_tokens
from src.apps.mcp.services import auth as mcp_auth
from src.apps.user_manager.models import User
from src.apps.mcp.tests.conftest import _issue_identity, _make_api_key
from src.util.jwtUtils import JWT_SECRET

pytestmark = pytest.mark.django_db(transaction=True)


def _fake_request(authorization: str = "Bearer xxx") -> HttpRequest:
    """构造供 build_absolute_uri 的假 request（host 固定）。"""
    request = HttpRequest()
    request.META["HTTP_HOST"] = "mcp-test-panel.local"
    request.META["SERVER_NAME"] = "mcp-test-panel.local"
    request.META["SERVER_PORT"] = "443"
    request.META["wsgi.url_scheme"] = "https"
    if authorization:
        request.META["HTTP_AUTHORIZATION"] = authorization
    return request


def _web_jwt() -> str:
    """非 mcp 类型 JWT（解析应 type_mismatch → 401）。"""
    return pyjwt.encode(
        {"type": "web", "sub": "7", "jti": "p_web_probe", "exp": 9999999999, "iat": 1},
        JWT_SECRET,
        algorithm="HS512",
    )


def _subject_fixture(name: str) -> User:
    return User.objects.create(
        userName=name + "_t",
        password="x",
        passwordSalt=f"probe-{name}",
        disable=False,
    )


def _factory_key(subject: User, risk_max: str = _RiskMax.WRITE) -> tuple[ApiKey, str]:
    return _make_api_key(subject, subject, risk_max=risk_max, name=f"probe-{subject.userName}")


class TestScopeMapping:
    """required_scope_for / scope_not_met / 单调 scope 语义。"""

    @pytest.mark.parametrize(
        ("risk", "requires_approval", "expected"),
        [
            ("read", False, "mcp:read"),
            ("read", True, "mcp:danger"),
            ("write", False, "mcp:write"),
            ("write", True, "mcp:danger"),
            ("danger", False, "mcp:danger"),
            ("danger", True, "mcp:danger"),
            ("system", True, "mcp:system"),
            ("system", False, "mcp:system"),
        ],
    )
    def test_required_scope_for_all_risks(self, risk: str, requires_approval: bool, expected: str) -> None:
        assert mcp_auth.required_scope_for(risk, requires_approval) == expected

    def test_scope_not_met_matrix(self) -> None:
        subject = _subject_fixture("scope")
        key, _plain = _factory_key(subject, risk_max="system")
        identity = _issue_identity(key, subject)
        assert identity.max_scope == "mcp:system"
        assert identity.risk_level == _RiskMax.level("system")
        for scope in ("mcp:read", "mcp:write", "mcp:danger", "mcp:system"):
            assert not mcp_auth.scope_not_met(identity, scope)

    def test_low_token_scope_not_met_for_higher(self) -> None:
        subject = _subject_fixture("scope-low")
        key, _plain = _factory_key(subject, risk_max="system")
        identity = _issue_identity(key, subject, level="write")
        assert identity.max_scope == "mcp:write"
        assert identity.risk_level == _RiskMax.level("write")
        assert identity.has_scope("mcp:read")
        assert mcp_auth.scope_not_met(identity, "mcp:danger")
        assert mcp_auth.scope_not_met(identity, "mcp:system")

    def test_token_scope_capped_by_key_risk_max(self) -> None:
        """key.risk_max=write 时即使申请 system 位解析结果也只到 write 档。"""
        subject = _subject_fixture("scope-cap")
        key, _plain = _factory_key(subject, risk_max="write")
        identity = _issue_identity(key, subject, level="system")
        assert identity.max_scope == "mcp:write"


class Test401_403Builders:
    """auth_failed_response / insufficient_scope_response 逐字段断言。"""

    def test_auth_failed_response_fields(self) -> None:
        status, body = mcp_auth.auth_failed_response(_fake_request(), description="Token expired")
        assert status == 401
        assert body["error"] == "invalid_token"
        assert body["error_description"] == "Token expired"
        header = body["www_authenticate"]
        assert header.startswith("Bearer resource_metadata=")
        assert "mcp-test-panel.local/.well-known/oauth-protected-resource" in header

    def test_insufficient_scope_response_bearer_header_fields(self) -> None:
        subject = _subject_fixture("hdr")
        key, _plain = _factory_key(subject, risk_max="system")
        identity = _issue_identity(key, subject, level="write")
        status, body = mcp_auth.insufficient_scope_response(_fake_request(), identity, "mcp:danger")
        assert status == 403
        assert body["error"] == "insufficient_scope"
        assert body["required_scope"] == "mcp:danger"
        header = body["www_authenticate"]
        # 逐字段：error / error_description（转义）/ scope（现有+所需）/ resource_metadata
        assert header.startswith("Bearer error=")
        assert 'error="insufficient_scope"' in header
        # 单调 scope：现有 mcp:read mcp:write + 新增 mcp:danger
        assert 'scope="mcp:read mcp:write mcp:danger"' in header
        assert 'resource_metadata="' in header
        assert "oauth-protected-resource" in header
        assert 'error_description="' in header

    def test_insufficient_scope_appends_only_when_missing(self) -> None:
        subject = _subject_fixture("hdr2")
        key, _plain = _factory_key(subject, risk_max="system")
        identity = _issue_identity(key, subject, level="system")
        # token 已带 mcp:system（system token 四档全有）——scope 声明不重复追加
        status, body = mcp_auth.insufficient_scope_response(_fake_request(), identity, "mcp:system")
        header = body["www_authenticate"]
        # 现有 scope 已含所需，不产生 "mcp:system mcp:system"
        assert header.count("mcp:system") == 1


class TestResolveIdentity:
    """Bearer 解析入口：仅放行 type=mcp 的 token；逐场景 401。"""

    def _resolve(self, authorization: str) -> tuple[mcp_auth.McpAuthIdentity | None, int | None, dict | None]:
        return asyncio.run(mcp_auth.resolve_identity(_fake_request(authorization=authorization)))

    def test_missing_bearer_is_401(self) -> None:
        identity, status, body = self._resolve("")
        assert identity is None and status == 401
        assert body is not None and body["error"] == "invalid_token"
        assert body["www_authenticate"].startswith("Bearer resource_metadata=")

    def test_web_jwt_rejected(self) -> None:
        identity, status, _body = self._resolve(f"Bearer {_web_jwt()}")
        assert identity is None and status == 401

    def test_malformed_token_rejected(self) -> None:
        identity, status, _body = self._resolve("Bearer not-a-jwt")
        assert identity is None and status == 401

    def test_valid_mcp_token_resolves_identity(self) -> None:
        subject = _subject_fixture("ok")
        key, _plain = _factory_key(subject, risk_max="danger")
        raw = mcp_tokens.issue_token(
            client_id=key.client_id,
            subject_user_id=int(subject.pk),
            username=str(subject.userName),
            scope_str="mcp:read mcp:write mcp:danger",
            ttl_minutes=30,
            key_version=int(key.version),
        )
        identity, status, body = self._resolve(f"Bearer {raw}")
        assert status is None and body is None
        assert identity is not None
        assert identity.client_id == key.client_id
        assert identity.subject_user_id == int(subject.pk)
        assert identity.risk_max == "danger"
        assert identity.has_scope("mcp:danger")

    def test_revoked_key_rejected_even_with_fresh_token(self) -> None:
        """凭据吊销后刚签发的 token 立即失效（token_state 复查层）。"""
        subject = _subject_fixture("revo")
        key, _plain = _factory_key(subject)
        raw = mcp_tokens.issue_token(
            client_id=key.client_id,
            subject_user_id=int(subject.pk),
            username=str(subject.userName),
            scope_str="mcp:read mcp:write",
            ttl_minutes=30,
            key_version=int(key.version),
        )
        key.is_active = False
        key.save(update_fields=["is_active", "updated_at"])
        mcp_tokens.invalidate_token_state(key.client_id)
        identity, status, _body = self._resolve(f"Bearer {raw}")
        assert identity is None and status == 401

    def test_blacklisted_jti_rejected(self) -> None:
        subject = _subject_fixture("jti")
        key, _plain = _factory_key(subject)
        raw = mcp_tokens.issue_token(
            client_id=key.client_id,
            subject_user_id=int(subject.pk),
            username=str(subject.userName),
            scope_str="mcp:read mcp:write",
            ttl_minutes=30,
            jti="jti_black_probe",
            key_version=int(key.version),
        )
        assert mcp_tokens.parse_token(raw).jti == "jti_black_probe"
        mcp_tokens.revoke_jti("jti_black_probe")
        identity, status, _body = self._resolve(f"Bearer {raw}")
        assert identity is None and status == 401

    def test_expired_token_rejected(self) -> None:
        subject = _subject_fixture("exp")
        key, _plain = _factory_key(subject)
        # ttl 最小 1 分钟；直接手造过期 token（HS256 同密钥可签）
        raw = mcp_tokens.issue_token(
            client_id=key.client_id,
            subject_user_id=int(subject.pk),
            username=str(subject.userName),
            scope_str="mcp:read mcp:write",
            ttl_minutes=-1,
            key_version=int(key.version),
        )
        identity, status, _body = self._resolve(f"Bearer {raw}")
        assert identity is None and status == 401
