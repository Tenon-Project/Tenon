"""审批 step-up 服务端校验的回归。

此前 OTP 只由前端调 REST 预验、后端采信 `otp_verified` 布尔值——一个
伪造的 WebSocket 帧即可让系统级操作在未验证的情况下通过。本文件验证
服务端确实自行判定：要么命中信任窗，要么实核 OTP，两者都不满足就拒绝。
"""
from __future__ import annotations

import pytest
from django.core.cache import cache
from django.test import override_settings

from src.apps.agent import repositories as repo
from src.apps.agent.models import AgentApproval, ApprovalStatus
from src.apps.agent.services import chat as chat_service
from src.apps.core.two_factor import trust
from src.apps.user_manager.models import User


@pytest.fixture(autouse=True)
def _locmem_cache():
    """用本地内存缓存，避免测试依赖 Redis。"""
    with override_settings(CACHES={
        "default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"},
    }):
        cache.clear()
        yield
        cache.clear()


@pytest.fixture
def owner(db) -> User:
    """审批人。"""
    return User.objects.create(
        userName="stepup_owner", password="x", passwordSalt="salt-stepup",
    )


def _make_approval(
    owner: User,
    *,
    requires_step_up: bool,
    risk_level: str = "system",
    args: dict | None = None,
) -> AgentApproval:
    """建一条带指定 step-up 要求与风险等级的待审批。"""
    session = repo.create_session(owner, title="step-up")
    run = repo.create_run(session.pk, user_message="重启节点")
    call = repo.create_tool_call(
        run.pk, tool_name="node_reboot", risk_level=risk_level,
        user_id=owner.pk, session_id=session.pk,
        args_redacted=dict(args or {}),
    )
    return repo.create_approval(
        tool_call_id=call.pk, approver=owner, run_id=run.pk, session_id=session.pk,
        metadata={"requires_step_up": requires_step_up},
    )


@pytest.mark.django_db
def test_no_step_up_needed_passes_without_code(owner: User) -> None:
    """不需要 step-up 的审批直接通过，不被验证码挡住。"""
    approval = _make_approval(owner, requires_step_up=False)

    outcome = chat_service._verify_approval_step_up(owner, approval.pk, "")

    assert outcome.verified is True
    assert outcome.denial_code is None


@pytest.mark.django_db
def test_step_up_required_and_no_code_is_denied(owner: User) -> None:
    """需要 step-up 但没有验证码、也没有信任窗时拒绝。

    这是"伪造布尔值"的直接回归：后端不再接受前端自报的验证状态。
    """
    approval = _make_approval(owner, requires_step_up=True)

    outcome = chat_service._verify_approval_step_up(owner, approval.pk, "")

    assert outcome.verified is False
    assert outcome.denial_code is not None


@pytest.mark.django_db
def test_trust_window_skips_otp(owner: User) -> None:
    """命中信任窗时无需输码（窗口由此前的验证授予）。"""
    approval = _make_approval(owner, requires_step_up=True)
    trust.grant_trust(int(owner.pk), seconds=600)

    outcome = chat_service._verify_approval_step_up(owner, approval.pk, "")

    assert outcome.verified is True


@pytest.mark.django_db
def test_wrong_otp_is_rejected(owner: User, monkeypatch) -> None:
    """信任窗不存在且验证码错误时拒绝。"""
    approval = _make_approval(owner, requires_step_up=True)
    import src.apps.auth.services.two_factor as two_factor_service

    monkeypatch.setattr(two_factor_service, "verify_two_factor", lambda *a, **k: False)

    outcome = chat_service._verify_approval_step_up(owner, approval.pk, "000000")

    assert outcome.verified is False
    assert outcome.denial_code is not None


@pytest.mark.django_db
def test_correct_otp_passes_and_grants_window(owner: User, monkeypatch) -> None:
    """验证码正确时通过，且按请求时长登记窗口。

    窗口在**验证成功之后**登记：先登记再校验会让失败也获得信任。
    """
    approval = _make_approval(owner, requires_step_up=True)
    import src.apps.auth.services.two_factor as two_factor_service

    calls: list[dict] = []

    def _fake_verify(user, code, **kwargs):
        """记录验证入参并固定返回通过。"""
        calls.append({"user": user, "code": code, **kwargs})
        return True

    monkeypatch.setattr(two_factor_service, "verify_two_factor", _fake_verify)

    outcome = chat_service._verify_approval_step_up(owner, approval.pk, "123456", 600)

    assert outcome.verified is True
    assert calls and calls[0]["code"] == "123456"
    assert calls[0]["trust_seconds"] == 600


@pytest.mark.django_db
def test_wrong_otp_does_not_grant_window(owner: User, monkeypatch) -> None:
    """验证失败不登记窗口——否则一次失败尝试就等于获得信任。"""
    approval = _make_approval(owner, requires_step_up=True)
    import src.apps.auth.services.two_factor as two_factor_service

    def _fake_verify(user, code, **kwargs):
        """模拟二次验证失败。"""
        # 被真实实现调用时，只有验证失败才会走到这里；这里模拟失败。
        return False

    monkeypatch.setattr(two_factor_service, "verify_two_factor", _fake_verify)

    chat_service._verify_approval_step_up(owner, approval.pk, "000000", 600)

    assert trust.trust_active(int(owner.pk)) is False


@pytest.mark.django_db
def test_other_users_approval_cannot_be_verified(owner: User) -> None:
    """他人不能对不属于自己的审批做 step-up（归属校验）。"""
    approval = _make_approval(owner, requires_step_up=False)
    other = User.objects.create(
        userName="stepup_other", password="x", passwordSalt="salt-other",
    )

    outcome = chat_service._verify_approval_step_up(other, approval.pk, "")

    assert outcome.verified is False
    assert outcome.denial_code is not None


def _session_grants(session_id: int | None):
    """返回某会话的 Agent 会话级预授权。"""
    from src.apps.core.guard.models import GuardGrant

    return GuardGrant.objects.filter(
        kind_id="agent.tool.call",
        lifetime="session",
        session_ref=str(session_id or ""),
        revoked_at__isnull=True,
    )


@pytest.mark.django_db
def test_remember_approval_records_session_grant(owner: User) -> None:
    """勾选记忆后登记会话级预授权，供后续同工具同参数免审批。"""
    approval = _make_approval(
        owner, requires_step_up=False, risk_level="write",
        args={"node_uuid": "n-1"},
    )
    repo.decide_approval(
        approver=owner, approval_id=approval.pk,
        status=ApprovalStatus.APPROVED, otp_verified=False,
    )

    chat_service._remember_approval(approval.pk)

    grants = list(_session_grants(approval.session_id))
    assert len(grants) == 1
    assert grants[0].grantee_user_id == owner.id
    assert grants[0].max_risk >= 2
    assert grants[0].match_fingerprint


@pytest.mark.django_db
def test_remember_approval_skips_system_risk(owner: User) -> None:
    """系统级操作不登记会话预授权。"""
    approval = _make_approval(owner, requires_step_up=True)
    repo.decide_approval(
        approver=owner, approval_id=approval.pk,
        status=ApprovalStatus.APPROVED, otp_verified=True,
    )

    chat_service._remember_approval(approval.pk)

    assert _session_grants(approval.session_id).count() == 0


@pytest.mark.django_db
def test_remember_only_for_approved(owner: User) -> None:
    """未批准的审批不登记预授权（拒绝不能变成"下次免问"）。"""
    approval = _make_approval(owner, requires_step_up=False)
    # 保持 pending：`_remember_approval` 按 APPROVED 过滤。

    chat_service._remember_approval(approval.pk)

    assert _session_grants(approval.session_id).count() == 0
