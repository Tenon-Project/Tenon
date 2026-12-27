"""已知的非确认路径 MFA 缺口；与确认热修复分开跟踪。

当投票/批量投票强制核验真实 step-up 回执后移除 xfail。这是孤立的安全
回归预期，绝不针对真实数据运行。
"""
from __future__ import annotations

import pytest
from rest_framework.test import APIClient

from src.apps.core.guard.contracts import Risk
from src.util.jwtUtils import generate_access_token
from .test_approval_ops import _grant_permission, _registry, _request, _user

pytestmark = pytest.mark.django_db


@pytest.mark.xfail(strict=True, reason="non-confirm vote path still calls legacy verify_two_factor(strict=False)")
@pytest.mark.parametrize("batch", [False, True])
def test_vote_requiring_step_up_rejects_arbitrary_unenrolled_code(monkeypatch, batch):
    """验证要求 step-up 的投票拒绝任意未绑定的 MFA 码（已知缺口，xfail）。"""
    requester = _user("vote-followup-requester")
    reviewer = _user("vote-followup-reviewer")
    _grant_permission(reviewer, "guard.center.access")
    request = _request(requester, reviewer, risk=Risk.MEDIUM, step_up_required=True)
    registry = _registry()
    monkeypatch.setattr("src.apps.core.guard.approval.service.default_guard_registry", lambda: registry)
    # 只 mock 明确已知未绑定的 enrollment 状态，不 mock 实际核验或投票
    # 端点/审批服务。该配置下旧版 verify 对任何非空码都返回 True。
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
