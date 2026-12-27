"""api_key 凭据生命周期 / 认证 / 限流 服务层测试。

直接调 service 函数，验证 DB 最终状态（不依赖前端）。
正向：创建/轮换/吊销/认证/限流窗口/并发槽 全链路。
反向：明文不落库、错误 key 拒、吊销即时失效、限流 429 事实、并发槽取满 + 释放。
"""
from __future__ import annotations

from datetime import timedelta

import pytest
from django.utils import timezone

from src.apps.core.api_key.models import _RiskMax, ApiKey
from src.apps.core.api_key.services import keys as key_service
from src.apps.core.api_key.tests.helpers import make_key, make_user

pytestmark = pytest.mark.django_db


def _cred(key) -> key_service.Credential:
    """从凭据行构造测试用 Credential 快照。"""
    return key_service.Credential(
        credential_id=key.pk, client_id=key.client_id, key_prefix=key.key_prefix,
        subject_user_id=key.subject_user_id,
        subject_username=key.subject_user.userName,
        risk_max=key.risk_max, rate_limit=key.rate_limit,
        rate_window=key.rate_window_seconds, max_concurrent=key.max_concurrent,
        version=key.version,
    )


class TestKeyLifecycle:
    """凭据生命周期：创建、轮换、吊销、过期与异常输入。"""

    def test_create_returns_plain_once_and_never_stored(self, db_clean_cache):
        """验证创建只返回一次明文，且 DB 任何列都不存明文。"""
        subject = make_user("subj")
        creator = make_user("creat")
        key, plain = key_service.create_key(
            creator_user=creator, subject_user=subject, name="dev-key",
            risk_max=_RiskMax.WRITE, rate_limit=60, rate_window_seconds=60,
            max_concurrent=4,
        )
        assert plain.startswith("sk_sm_") and len(plain) > 30
        # DB 只存哈希与前缀；任何列都不出现明文。
        row = ApiKey.objects.get(pk=key.pk)
        assert row.key_hash == key_service._hash_key(plain)
        for field in ("name", "key_prefix", "key_hash"):
            assert plain not in getattr(row, field)

    def test_rotate_invalidates_old_plain_and_bumps_version(self, db_clean_cache):
        """验证轮换后旧明文立即失效、version 递增且新明文可认证。"""
        subject, creator = make_user("subj"), make_user("creat")
        key, plain_old = make_key(subject=subject, creator=creator)
        old_version = key.version
        new_plain = key_service.rotate_key(key)
        assert new_plain != plain_old
        key.refresh_from_db()
        assert key.version == old_version + 1
        assert key_service.authenticate(plain_old) is None
        cred = key_service.authenticate(new_plain)
        assert cred is not None and cred.client_id == key.client_id

    def test_revoke_stops_authentication_and_invalidates_token_state(self, db_clean_cache):
        """验证吊销（行级禁用 + version 递增）后认证与旧 token 均失效。"""
        from src.apps.core.api_key.services import mcp_tokens as tokens

        subject, creator = make_user("subj"), make_user("creat")
        key, plain = make_key(subject=subject, creator=creator)
        token = tokens.issue_token(
            client_id=key.client_id, subject_user_id=key.subject_user_id,
            username=subject.userName, scope_str="mcp:read mcp:write", ttl_minutes=60,
            key_version=int(key.version),
        )
        assert tokens.parse_token(token).client_id == key.client_id
        # management.revoke 链路 = 行级禁用 + token 状态清理（DRY SEQ：
        # 改 is_active + version → kver 对账 + invalidate_token_state）。
        key.is_active = False
        key.version += 1
        key.save(update_fields=["is_active", "version", "updated_at"])
        tokens.invalidate_token_state(key.client_id)
        with pytest.raises(tokens.McpTokenError):
            tokens.parse_token(token)
        assert key_service.authenticate(plain) is None

    def test_expired_key_not_authenticable(self, db_clean_cache):
        """验证过期凭据不可认证。"""
        subject, creator = make_user("subj"), make_user("creat")
        key, plain = make_key(subject=subject, creator=creator)
        key.expires_at = timezone.now() - timedelta(minutes=1)
        key.save(update_fields=["expires_at", "updated_at"])
        key_service.invalidate_cache(key)
        assert key_service.authenticate(plain) is None

    def test_authenticate_unknown_or_malformed_returns_none(self, db_clean_cache):
        """验证未知或畸形 key 一律返回 None（不泄漏原因）。"""
        for junk in ("", "not-a-key", "sk_sm_" + "b" * 40, "mcpk_xxx"):
            assert key_service.authenticate(junk) is None


class TestRateAndConcurrency:
    """速率窗口与并发槽：超限、释放与上限行为。"""

    def test_rate_window_exceeded(self, db_clean_cache):
        """验证超出速率窗口上限后抛 RateLimited。"""
        subject, creator = make_user("subj"), make_user("creat")
        key, plain = make_key(subject=subject, creator=creator, rate_limit=4, rate_window=60)
        for _ in range(4):
            assert key_service.authenticate(plain) is not None
        with pytest.raises(key_service.RateLimited) as e:
            key_service.authenticate(plain)
        assert e.value.reason == "rate" and e.value.retry_after >= 1

    def test_rate_window_only_helper_skips_concurrent(self, db_clean_cache):
        """验证 check_rate_window 只检查速率窗口、不占并发槽。"""
        subject, creator = make_user("subj"), make_user("creat")
        key, plain = make_key(subject=subject, creator=creator, rate_limit=2, rate_window=60)
        assert key_service.authenticate(plain) is not None  # 消耗速率窗口 1
        key_service.check_rate_window(_cred(key), key.client_id)  # 窗口内 2，不抛
        with pytest.raises(key_service.RateLimited) as e:
            key_service.check_rate_window(_cred(key), key.client_id)
        assert e.value.reason == "rate"

    def test_concurrent_slot_acquired_released_and_capped(self, db_clean_cache):
        """验证并发槽取得、释放与上限：取满被拒，释放后可再取得。"""
        subject, creator = make_user("subj"), make_user("creat")
        key, _ = make_key(subject=subject, creator=creator, max_concurrent=2)
        cred = _cred(key)
        ok1, _, _ = key_service.acquire_concurrent(cred, key.client_id)
        ok2, _, _ = key_service.acquire_concurrent(cred, key.client_id)
        assert ok1 and ok2
        ok3, current, wait = key_service.acquire_concurrent(cred, key.client_id)
        assert not ok3 and current == 2 and wait >= 1
        key_service.release_concurrent(key.client_id)
        ok4, _, _ = key_service.acquire_concurrent(cred, key.client_id)
        assert ok4
        for _ in range(2):
            key_service.release_concurrent(key.client_id)

    def test_concurrent_cap_rejected_at_edge(self, db_clean_cache):
        """``acquire_concurrent`` 超并发上限的第三次持槽被拒并带回退时长
        （边缘层 → 429 Retry-After 的 service 面依据）。"""
        subject, creator = make_user("subj"), make_user("creat")
        key, _ = make_key(subject=subject, creator=creator, max_concurrent=1)
        cred = _cred(key)
        ok, _cur, _wait = key_service.acquire_concurrent(cred, key.client_id)
        assert ok
        ok2, current, wait = key_service.acquire_concurrent(cred, key.client_id)
        assert not ok2 and current == 1 and wait >= 1
        key_service.release_concurrent(key.client_id)
        ok3, _, _ = key_service.acquire_concurrent(cred, key.client_id)
        assert ok3
        key_service.release_concurrent(key.client_id)

    def test_release_concurrent_never_negative(self, db_clean_cache):
        """验证释放不存在的计数不会使计数变负，后续取得仍成功。"""
        subject, creator = make_user("subj"), make_user("creat")
        key, _ = make_key(subject=subject, creator=creator, max_concurrent=4)
        key_service.release_concurrent(key.client_id)  # 释放不存在的计数
        ok, _, _ = key_service.acquire_concurrent(_cred(key), key.client_id)
        assert ok
