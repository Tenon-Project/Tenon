"""Known non-confirmation MFA gap; tracked separately from the confirmation hotfix.

Remove xfail when vote/batch vote enforce a genuine step-up receipt. This is
an isolated security regression expectation, never run against live data.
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
    requester = _user("vote-followup-requester")
    reviewer = _user("vote-followup-reviewer")
    _grant_permission(reviewer, "guard.center.access")
    request = _request(requester, reviewer, risk=Risk.MEDIUM, step_up_required=True)
    registry = _registry()
    monkeypatch.setattr("src.apps.core.guard.approval.service.default_guard_registry", lambda: registry)
    # Mock only the positively known unbound enrollment state, not the actual
    # verification or vote endpoint/approval service. Legacy verify returns True
    # for any nonempty code under this configuration.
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
