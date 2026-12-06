from uuid import uuid4

import pytest

from src.apps.core.approval.models import ApprovalRequest
from src.apps.core.approval.plugin_decisions import get_decision, request_decision
from src.apps.core.approval.services.approval_service import ApprovalService, ReviewerResolver
from src.apps.core.plugin_services.contracts import PluginInvocationIdentity
from src.plugin_sdk.errors import PluginConflictError, PluginPermissionError


def identity(plugin="example", user=None, source="worker"):
    return PluginInvocationIdentity(plugin, user, (), str(uuid4()), source)


@pytest.mark.django_db(transaction=True)
def test_worker_approval_is_scoped_idempotent_and_uses_real_review(monkeypatch):
    monkeypatch.setattr(ReviewerResolver, "resolve_reviewer_ids", lambda _self, _requester: [7])
    owner = identity()
    first = request_decision(owner, "执行受控操作", {"resource_id": "one"}, idempotency_key="action-one")
    again = request_decision(owner, "执行受控操作", {"resource_id": "one"}, idempotency_key="action-one")
    assert first == again
    assert first["status"] == "pending"
    with pytest.raises(PluginConflictError):
        request_decision(owner, "执行受控操作", {"resource_id": "two"}, idempotency_key="action-one")
    with pytest.raises(PluginPermissionError):
        get_decision(identity("other"), first["approval_id"])
    with pytest.raises(PluginPermissionError):
        request_decision(owner, "执行受控操作", {}, requester_user_id=7, idempotency_key="forged-user")
    with pytest.raises(PluginPermissionError):
        request_decision(identity(source="http"), "执行受控操作", {}, idempotency_key="no-user")
    ApprovalService().approve(first["approval_id"], reviewer_id=7)
    assert get_decision(owner, first["approval_id"])["status"] == "approved"
    assert ApprovalRequest.objects.count() == 1
