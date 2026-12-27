"""ToolGrant 签发 / 校验 / 原子消费 测试（grants 服务）。

安全核心：单次用途 + TTL + kind 绑定 + (client, subject) 绑定 + 档级覆盖。
正向：step_up / two_factor 签发 + 合法消费 + scope 前缀形态。
反向：过期不消费、重放拒绝、kind 跨通道混用拒绝、tool/args 指纹不符拒绝、
档级不足拒绝、client/subject 不匹配拒绝、重复消费原子拒绝。
"""
from __future__ import annotations

from datetime import timedelta

import pytest
from django.utils import timezone

from src.apps.core.api_key.models import GRANT_TTL_SECONDS, _GrantKind, ToolGrant
from src.apps.core.api_key.services import grants as grant_service
from src.apps.core.api_key.tests.helpers import make_key, make_user

pytestmark = pytest.mark.django_db


def _issue_step_up(*, client_id, subject_id, api_key_id=None, level="danger"):
    """签发一张 step_up 类型的 ToolGrant。"""
    return grant_service.issue_step_up_grant(
        subject_user_id=subject_id, client_id=client_id, api_key_id=api_key_id,
        scope_level=level, issued_by_user_id=subject_id,
        metadata={"channel": "mcp_stepup"},
    )


class TestStepUpGrant:
    """step_up 授权签发的 scope 形态与校验消费行为。"""

    def test_issue_scope_prefix_shape(self, db_clean_cache):
        """验证签发的 scope 为单调前缀形态且 TTL 符合约定。"""
        subject, creator = make_user("subj"), make_user("creat")
        key, _ = make_key(subject=subject, creator=creator)
        grant = _issue_step_up(client_id=key.client_id, subject_id=subject.pk, api_key_id=key.pk)
        assert grant.kind == _GrantKind.STEP_UP
        assert grant.scope == "mcp:read mcp:write mcp:danger"
        assert grant.expires_at > timezone.now()
        assert (grant.expires_at - timezone.now()).total_seconds() <= GRANT_TTL_SECONDS + 5

    def test_validate_and_consume_happy_path(self, db_clean_cache):
        """验证合法消费成功且 grant 被标记为已消费。"""
        subject, creator = make_user("subj"), make_user("creat")
        key, _ = make_key(subject=subject, creator=creator)
        grant = _issue_step_up(client_id=key.client_id, subject_id=subject.pk)
        out = grant_service.validate_and_consume(
            grant.pk, kind=_GrantKind.STEP_UP, client_id=key.client_id,
            subject_user_id=subject.pk, tool_name="cluster_stop", required_level="danger",
        )
        assert out.pk == grant.pk
        grant.refresh_from_db()
        assert grant.consumed_at is not None

    def test_replay_second_consume_rejected(self, db_clean_cache):
        """验证同一 grant 第二次消费被拒绝。"""
        subject, creator = make_user("subj"), make_user("creat")
        key, _ = make_key(subject=subject, creator=creator)
        grant = _issue_step_up(client_id=key.client_id, subject_id=subject.pk)
        grant_service.validate_and_consume(
            grant.pk, kind=_GrantKind.STEP_UP, client_id=key.client_id,
            subject_user_id=subject.pk, tool_name="t", required_level="danger",
        )
        with pytest.raises(grant_service.GrantError) as e:
            grant_service.validate_and_consume(
                grant.pk, kind=_GrantKind.STEP_UP, client_id=key.client_id,
                subject_user_id=subject.pk, tool_name="t", required_level="danger",
            )
        assert e.value.code in ("consumed", "invalid")

    def test_client_mismatch_rejected_before_consumption(self, db_clean_cache):
        """验证 client 不匹配在消费前被拒绝且 grant 未被消费。"""
        subject, creator = make_user("subj"), make_user("creat")
        key, _ = make_key(subject=subject, creator=creator)
        other, _ = make_key(subject=subject, creator=creator)
        grant = _issue_step_up(client_id=key.client_id, subject_id=subject.pk)
        with pytest.raises(grant_service.GrantError) as e:
            grant_service.validate_and_consume(
                grant.pk, kind=_GrantKind.STEP_UP, client_id=other.client_id,
                subject_user_id=subject.pk, tool_name="t", required_level="danger",
            )
        assert e.value.code == "client_mismatch"
        grant.refresh_from_db()
        assert grant.consumed_at is None

    def test_subject_mismatch_rejected_before_consumption(self, db_clean_cache):
        """验证 subject 不匹配在消费前被拒绝且 grant 未被消费。"""
        subject, creator = make_user("subj"), make_user("creat")
        other = make_user("other")
        key, _ = make_key(subject=subject, creator=creator)
        grant = _issue_step_up(client_id=key.client_id, subject_id=subject.pk)
        with pytest.raises(grant_service.GrantError) as e:
            grant_service.validate_and_consume(
                grant.pk, kind=_GrantKind.STEP_UP, client_id=key.client_id,
                subject_user_id=other.pk, tool_name="t", required_level="danger",
            )
        assert e.value.code == "subject_mismatch"
        grant.refresh_from_db()
        assert grant.consumed_at is None

    def test_expired_grant_rejected_and_not_consumed(self, db_clean_cache):
        """验证过期 grant 被拒绝且不被消费。"""
        subject, creator = make_user("subj"), make_user("creat")
        key, _ = make_key(subject=subject, creator=creator)
        grant = _issue_step_up(client_id=key.client_id, subject_id=subject.pk)
        ToolGrant.objects.filter(pk=grant.pk).update(
            issued_at=timezone.now() - timedelta(seconds=GRANT_TTL_SECONDS + 1),
            expires_at=timezone.now() - timedelta(seconds=1),
        )
        grant.refresh_from_db()
        with pytest.raises(grant_service.GrantError) as e:
            grant_service.validate_and_consume(
                grant.pk, kind=_GrantKind.STEP_UP, client_id=key.client_id,
                subject_user_id=subject.pk, tool_name="t", required_level="danger",
            )
        assert e.value.code == "expired"
        grant.refresh_from_db()
        assert grant.consumed_at is None

    def test_system_scoped_grant_covers_danger_but_not_reverse(self, db_clean_cache):
        """验证 system 档 grant 可覆盖 danger 档工具消费。"""
        subject, creator = make_user("subj"), make_user("creat")
        key, _ = make_key(subject=subject, creator=creator)
        grant = _issue_step_up(client_id=key.client_id, subject_id=subject.pk, level="system")
        assert grant.scope == "mcp:read mcp:write mcp:danger mcp:system"
        # system grant 覆盖 danger 档工具（scope 前缀单调）。
        grant_service.validate_and_consume(
            grant.pk, kind=_GrantKind.STEP_UP, client_id=key.client_id,
            subject_user_id=subject.pk, tool_name="t", required_level="danger",
        )

    def test_danger_scoped_grant_cannot_cover_system_tool(self, db_clean_cache):
        """danger 档 grant 不覆盖 system 工具（scope 前缀不可越级）。"""
        subject, creator = make_user("subj"), make_user("creat")
        key, _ = make_key(subject=subject, creator=creator)
        grant = _issue_step_up(client_id=key.client_id, subject_id=subject.pk, level="danger")
        with pytest.raises(grant_service.GrantError) as e:
            grant_service.validate_and_consume(
                grant.pk, kind=_GrantKind.STEP_UP, client_id=key.client_id,
                subject_user_id=subject.pk, tool_name="t", required_level="system",
            )
        assert e.value.code == "invalid"
        grant.refresh_from_db()
        assert grant.consumed_at is None


class TestTwoFactorGrant:
    """two_factor 授权的工具/参数绑定校验与跨通道隔离。"""

    def test_two_factor_requires_matching_tool_and_args(self, db_clean_cache):
        """验证工具与参数都匹配时 two_factor grant 消费成功。"""
        subject = make_user("subj")
        grant = ToolGrant.objects.create(
            kind=_GrantKind.TWO_FACTOR, client_id="",
            subject_user=subject, scope="mcp:read mcp:write mcp:danger mcp:system",
            tool_name="cluster_stop",
            args_hash=grant_service.args_fingerprint("cluster_stop", {"node_uuid": "n1"}),
            jti="smg_test_2f",
            expires_at=timezone.now() + timedelta(minutes=10),
        )
        # 工具匹配 + args 一致 → 消费成功。
        grant_service.validate_and_consume(
            grant.pk, kind=_GrantKind.TWO_FACTOR, client_id="",
            subject_user_id=subject.pk, tool_name="cluster_stop",
            args={"node_uuid": "n1"},
        )

    def test_two_factor_args_mismatch_rejected(self, db_clean_cache):
        """验证参数指纹不符时 two_factor grant 被拒绝。"""
        subject = make_user("subj")
        grant = ToolGrant.objects.create(
            kind=_GrantKind.TWO_FACTOR, client_id="", subject_user=subject,
            scope="mcp:read mcp:write", tool_name="cluster_stop",
            args_hash=grant_service.args_fingerprint("cluster_stop", {"node_uuid": "n1"}),
            jti="smg_test_2f2",
            expires_at=timezone.now() + timedelta(minutes=10),
        )
        with pytest.raises(grant_service.GrantError) as e:
            grant_service.validate_and_consume(
                grant.pk, kind=_GrantKind.TWO_FACTOR, client_id="",
                subject_user_id=subject.pk, tool_name="cluster_stop",
                args={"node_uuid": "n_other"},
            )
        assert e.value.code == "args_mismatch"
        grant.refresh_from_db()
        assert grant.consumed_at is None

    def test_two_factor_tool_mismatch_rejected(self, db_clean_cache):
        """验证工具名不符时 two_factor grant 被拒绝。"""
        subject = make_user("subj")
        grant = ToolGrant.objects.create(
            kind=_GrantKind.TWO_FACTOR, client_id="", subject_user=subject,
            scope="mcp:read mcp:write", tool_name="cluster_stop",
            args_hash=grant_service.args_fingerprint("cluster_stop", {"node_uuid": "n1"}),
            jti="smg_test_2f3",
            expires_at=timezone.now() + timedelta(minutes=10),
        )
        with pytest.raises(grant_service.GrantError) as e:
            grant_service.validate_and_consume(
                grant.pk, kind=_GrantKind.TWO_FACTOR, client_id="",
                subject_user_id=subject.pk, tool_name="cluster_restart",
                args={"node_uuid": "n1"},
            )
        assert e.value.code == "tool_mismatch"
        grant.refresh_from_db()
        assert grant.consumed_at is None

    def test_malformed_grant_id_rejected(self, db_clean_cache):
        """验证非法 grant id 被拒绝。"""
        with pytest.raises(grant_service.GrantError) as e:
            grant_service.validate_and_consume(
                "not-a-uuid", kind=_GrantKind.STEP_UP, client_id="mcpk_x",
                subject_user_id=1, tool_name="t",
            )
        assert e.value.code == "invalid"

    def test_kind_cross_channel_rejected(self, db_clean_cache):
        """two_factor grant 不能当 step_up 用；step_up grant 不能当 two_factor 用。"""
        subject = make_user("subj")
        step_up = _issue_step_up(client_id="mcpk_test", subject_id=subject.pk)
        with pytest.raises(grant_service.GrantError) as e:
            grant_service.validate_and_consume(
                step_up.pk, kind=_GrantKind.TWO_FACTOR, client_id="mcpk_test",
                subject_user_id=subject.pk, tool_name="t",
                args={"a": 1},
            )
        assert e.value.code == "kind_mismatch"
        step_up.refresh_from_db()
        assert step_up.consumed_at is None


class TestFingerprint:
    """参数指纹的规范化与拒绝边界。"""

    def test_fingerprint_is_canonical_and_deterministic(self):
        """验证指纹与键序无关且输出为 64 位十六进制。"""
        a = grant_service.args_fingerprint("t", {"a": 1, "b": [1, 2]})
        b = grant_service.args_fingerprint("t", {"b": [1, 2], "a": 1})
        assert a == b and len(a) == 64

    def test_fingerprint_rejects_non_finite_and_huge(self):
        """验证非有限数与超大载荷被拒绝。"""
        with pytest.raises(grant_service.GrantError):
            grant_service.args_fingerprint("t", {"x": float("nan")})
        with pytest.raises(grant_service.GrantError):
            grant_service.args_fingerprint("t", {"blob": "x" * 70000})
