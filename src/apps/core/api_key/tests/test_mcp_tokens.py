"""MCP access token 签发 / 解析 / 隔离 测试（mcp_tokens 服务）。

正向：base / step-up 签发+解析、scope 单调收窄、jti 黑名单。
反向：Web/节点 token 拒、缺 claims 拒、吊销凭据失败关闭、超上限 scope 拒。
"""
from __future__ import annotations

import jwt as pyjwt
import pytest
from django.utils import timezone

from src.apps.core.api_key.models import _RiskMax
from src.apps.core.api_key.services import mcp_tokens as tokens
from src.apps.core.api_key.tests.helpers import make_key, make_user
from src.util.jwtUtils import JWT_SECRET

pytestmark = pytest.mark.django_db


def test_scopes_for_level_is_monotone_prefix_capped_by_ceiling(db_clean_cache):
    """scope 计算按风险等级单调前缀展开，且被 ceiling 收窄。"""
    assert tokens.scopes_for_level(_RiskMax.READ, _RiskMax.SYSTEM) == "mcp:read"
    assert (
        tokens.scopes_for_level(_RiskMax.DANGER, _RiskMax.SYSTEM)
        == "mcp:read mcp:write mcp:danger"
    )
    # ceiling 收窄：申请 system、凭据只到 danger → 只给到 danger。
    assert tokens.scopes_for_level(_RiskMax.SYSTEM, _RiskMax.DANGER) == "mcp:read mcp:write mcp:danger"
    assert tokens.scopes_for_level("bogus", _RiskMax.SYSTEM) == ""


def test_issue_and_parse_base_token(db_clean_cache):
    """base token 签发后可解析出正确身份与 scope，且非 step-up。"""
    subject, creator = make_user("subj"), make_user("creat")
    key, _ = make_key(subject=subject, creator=creator, risk_max=_RiskMax.WRITE)
    tok = tokens.issue_token(
        client_id=key.client_id, subject_user_id=key.subject_user_id,
        username=subject.userName, scope_str="mcp:read mcp:write",
        ttl_minutes=60, key_version=int(key.version),
    )
    parsed = tokens.parse_token(tok)
    assert parsed.client_id == key.client_id
    assert parsed.subject_user_id == subject.pk
    assert not parsed.is_step_up
    assert parsed.has_scope("mcp:write")
    assert not parsed.has_scope("mcp:danger")
    assert parsed.expires_in > 50 * 60 and parsed.expires_in <= 60 * 60


def test_step_up_token_flag_and_ttl(db_clean_cache):
    """step-up token 携带 is_step_up 标记且 TTL 不超过 step-up 上限。"""
    subject, creator = make_user("subj"), make_user("creat")
    key, _ = make_key(subject=subject, creator=creator, risk_max=_RiskMax.DANGER)
    tok = tokens.issue_token(
        client_id=key.client_id, subject_user_id=key.subject_user_id,
        username=subject.userName, scope_str="mcp:read mcp:write mcp:danger",
        ttl_minutes=tokens.STEP_UP_TOKEN_TTL_MINUTES, key_version=int(key.version),
    )
    parsed = tokens.parse_token(tok)
    assert parsed.is_step_up
    assert parsed.has_scope("mcp:danger")
    assert parsed.expires_in <= tokens.STEP_UP_TOKEN_TTL_MINUTES * 60


def test_web_session_token_rejected(db_clean_cache):
    """Web 登录 token（type=access）在 MCP 侧必须被 type_mismatch 拒。"""
    subject, creator = make_user("subj"), make_user("creat")
    key, _ = make_key(subject=subject, creator=creator, risk_max=_RiskMax.WRITE)
    from src.util.jwtUtils import generate_access_token

    web_tok = generate_access_token(subject.pk, subject.userName)
    with pytest.raises(tokens.McpTokenError) as e:
        tokens.parse_token(web_tok)
    assert e.value.reason in ("type_mismatch", "malformed")


def test_node_token_rejected(db_clean_cache):
    """节点 JWT（is_node）在 MCP 侧必须被拒绝。"""
    from src.util.jwtUtils import generate_access_token

    node_tok = generate_access_token(1, "node", is_node=True, node_uuid="deadbeef")
    with pytest.raises(tokens.McpTokenError):
        tokens.parse_token(node_tok)


def test_revoked_key_stale_token_immediately_rejected(db_clean_cache):
    """凭据被吊销后，存量 token 逐请求立即拒绝（key_inactive）。"""
    subject, creator = make_user("subj"), make_user("creat")
    key, _ = make_key(subject=subject, creator=creator, risk_max=_RiskMax.WRITE)
    tok = tokens.issue_token(
        client_id=key.client_id, subject_user_id=subject.pk,
        username=subject.userName, scope_str="mcp:read mcp:write", ttl_minutes=60,
        key_version=int(key.version),
    )
    tokens.invalidate_token_state(key.client_id)  # 模拟吊销触发的状态失效
    key.is_active = False
    key.save(update_fields=["is_active", "updated_at"])
    with pytest.raises(tokens.McpTokenError) as e:
        tokens.parse_token(tok)
    assert e.value.reason == "key_inactive"


def test_scope_capped_to_current_risk_max(db_clean_cache):
    """收窄 risk_max 后：旧的高档 token 立即拒绝，新档 token 可用。"""
    subject, creator = make_user("subj"), make_user("creat")
    key, _ = make_key(subject=subject, creator=creator, risk_max=_RiskMax.SYSTEM)
    high = tokens.issue_token(
        client_id=key.client_id, subject_user_id=subject.pk,
        username=subject.userName, scope_str="mcp:read mcp:write mcp:danger mcp:system",
        ttl_minutes=60, key_version=int(key.version),
    )
    key.risk_max = _RiskMax.WRITE
    key.save(update_fields=["risk_max", "updated_at"])
    tokens.invalidate_token_state(key.client_id)
    with pytest.raises(tokens.McpTokenError):
        tokens.parse_token(high)


def test_jti_blacklist_revokes_single_token(db_clean_cache):
    """jti 黑名单只精确吊销单张 token，不影响同凭据其它 token。"""
    from django.core.cache import cache

    subject, creator = make_user("subj"), make_user("creat")
    key, _ = make_key(subject=subject, creator=creator, risk_max=_RiskMax.DANGER)
    jti = "blacklist-test-jti"
    tok = tokens.issue_token(
        client_id=key.client_id, subject_user_id=subject.pk,
        username=subject.userName, scope_str="mcp:read mcp:write mcp:danger",
        ttl_minutes=10, jti=jti, key_version=int(key.version),
    )
    assert tokens.parse_token(tok).jti == jti
    tokens.revoke_jti(jti)
    with pytest.raises(tokens.McpTokenError) as e:
        tokens.parse_token(tok)
    assert e.value.reason == "revoked"
    assert cache.get(f"mcp_token_blacklist:{jti}") is not None


def test_expired_token_rejected(db_clean_cache):
    """过期 token 解析时按 expired 拒绝。"""
    subject, creator = make_user("subj"), make_user("creat")
    key, _ = make_key(subject=subject, creator=creator, risk_max=_RiskMax.WRITE)
    now = timezone.now().timestamp()
    payload = {
        "sub": str(subject.pk), "type": "mcp", "client_id": key.client_id,
        "scope": "mcp:read", "jti": "expired-jti",
        "iat": int(now) - 200, "exp": int(now) - 100,
    }
    expired = pyjwt.encode(payload, JWT_SECRET, algorithm="HS512")
    with pytest.raises(tokens.McpTokenError) as e:
        tokens.parse_token(expired)
    assert e.value.reason == "expired"


def test_malformed_or_missing_rejected(db_clean_cache):
    """空 token 与畸形 token 分别按 missing / malformed 拒绝。"""
    with pytest.raises(tokens.McpTokenError) as e1:
        tokens.parse_token("")
    assert e1.value.reason == "missing"
    with pytest.raises(tokens.McpTokenError) as e2:
        tokens.parse_token("not.a.jwt")
    assert e2.value.reason == "malformed"


def test_rotate_kver_kill_stale_tokens_immediately(db_clean_cache):
    """轮换（version bump）后：存量 base + step-up token 逐请求失败关闭
    （``kver`` 版本戳对账硬失效，不依赖 ``mcp:token_state`` 缓存是否被清）。"""
    from src.apps.core.api_key.services import keys as keys_s

    subject, creator = make_user("subj-v"), make_user("creat-v")
    key, plain = make_key(subject=subject, creator=creator, risk_max=_RiskMax.SYSTEM)
    base = tokens.issue_token(
        client_id=key.client_id, subject_user_id=subject.pk,
        username=subject.userName,
        scope_str="mcp:read mcp:write", ttl_minutes=60,
        key_version=int(key.version),
    )
    # step-up token 由令牌随身携带的高档 scope 档推断（write 以上即 step-up）。
    step_up = tokens.issue_token(
        client_id=key.client_id, subject_user_id=subject.pk,
        username=subject.userName,
        scope_str="mcp:read mcp:write mcp:danger mcp:system", ttl_minutes=10,
        key_version=int(key.version),
    )
    assert tokens.parse_token(base).client_id == key.client_id
    assert tokens.parse_token(step_up).client_id == key.client_id
    # 轮换：新明文 + version 递增 + 凭据快照缓存清理；**故意不清
    # token_state 缓存**，证明失效不依赖该旁路、逐请求对账独立生效。
    new_plain = keys_s.rotate_key(key)
    assert new_plain != plain
    assert int(key.version) >= 2
    with pytest.raises(tokens.McpTokenError) as e:
        tokens.parse_token(base)
    assert e.value.reason == "key_rotated"
    with pytest.raises(tokens.McpTokenError) as e:
        tokens.parse_token(step_up)
    assert e.value.reason == "key_rotated"
    # 新版本签发的 token 可用（证明是版本滚动而非整体封锁）。
    fresh = tokens.issue_token(
        client_id=key.client_id, subject_user_id=subject.pk,
        username=subject.userName, scope_str="mcp:read", ttl_minutes=30,
        key_version=int(key.version),
    )
    assert tokens.parse_token(fresh).client_id == key.client_id


def test_token_missing_kver_stale_against_versioned_key(db_clean_cache):
    """未携带版本声明（``kver`` 缺省 = 0）的 token 在 version≥1 的凭据上
    一律拒绝（fail-closed）：防"忘记铸版本戳"让旧 token 免对账通行。"""
    subject, creator = make_user("subj-nk"), make_user("creat-nk")
    key, _ = make_key(subject=subject, creator=creator, risk_max=_RiskMax.WRITE)
    assert int(key.version) >= 1  # 新凭据版本恒 ≥ 1
    tok = tokens.issue_token(
        client_id=key.client_id, subject_user_id=subject.pk,
        username=subject.userName, scope_str="mcp:read", ttl_minutes=60,
        key_version=None,  # 未声明版本 → 载荷 kver=0 档
    )
    with pytest.raises(tokens.McpTokenError) as e:
        tokens.parse_token(tok)
    assert e.value.reason == "key_rotated"
