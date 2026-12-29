"""单次与批量投票 API 回归：不能伪造二次验证。只在隔离数据中运行。"""
from __future__ import annotations

import pytest
from rest_framework.test import APIClient

from src.apps.core.guard.contracts import Risk
from src.util.jwtUtils import generate_access_token
from .test_approval_ops import _grant_permission, _registry, _request, _user

pytestmark = pytest.mark.django_db


@pytest.mark.parametrize("batch", [False, True])
def test_vote_requiring_step_up_rejects_arbitrary_unenrolled_code(monkeypatch, batch):
    """验证要求 step-up 的投票拒绝未绑定的任意验证码。"""
    requester = _user("vote-followup-requester")
    reviewer = _user("vote-followup-reviewer")
    _grant_permission(reviewer, "guard.center.access")
    request = _request(requester, reviewer, risk=Risk.MEDIUM, step_up_required=True)
    registry = _registry()
    monkeypatch.setattr("src.apps.core.guard.approval.service.default_guard_registry", lambda: registry)
    # 只 mock 明确已知的未绑定状态，不 mock 实际核验、投票端点或审批服务。
    # 旧版核验在该配置下会错误接受任意非空码。
    monkeypatch.setattr("src.apps.auth.services.two_factor.get_two_factor_state",
                        lambda *_a, **_k: {"enabled": True, "bound": False, "required": False, "methods": []})
    monkeypatch.setattr("src.apps.auth.services.two_factor._force_required", lambda: False)
    client = APIClient()
    client.credentials(HTTP_AUTHORIZATION="Bearer " + generate_access_token(reviewer.id, reviewer.userName))
    path = "/api/guard/requests/batch-vote" if batch else f"/api/guard/requests/{request.id}/vote"
    data = {"decision": "approve", "step_up_code": "000000", "step_up_method": "totp"}
    if batch:
        data["request_ids"] = [str(request.id)]
    response = client.post(path, data, format="json")
    request.refresh_from_db()
    assert response.status_code == 403 or request.status == "pending", (
        f"unverified step-up advanced approval: HTTP {response.status_code}, state {request.status}")


@pytest.mark.parametrize("batch", [False, True])
def test_vote_without_required_step_up_accepts_no_code(monkeypatch, batch):
    """未要求 step-up 的审批请求投票时无需验证码即可通过。"""
    requester = _user("vote-normal-requester")
    reviewer = _user("vote-normal-reviewer")
    _grant_permission(reviewer, "guard.center.access")
    request = _request(requester, reviewer, risk=Risk.MEDIUM, step_up_required=False)
    registry = _registry()
    monkeypatch.setattr("src.apps.core.guard.approval.service.default_guard_registry", lambda: registry)
    client = APIClient()
    client.credentials(HTTP_AUTHORIZATION="Bearer " + generate_access_token(reviewer.id, reviewer.userName))
    path = "/api/guard/requests/batch-vote" if batch else f"/api/guard/requests/{request.id}/vote"
    data = {"decision": "approve"}
    if batch:
        data["request_ids"] = [str(request.id)]
    response = client.post(path, data, format="json")
    request.refresh_from_db()
    assert response.status_code == 200
    assert request.status == "approved"
