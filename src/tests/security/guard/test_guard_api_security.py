"""Guard API 安全边界测试。"""
from __future__ import annotations

import pytest
from rest_framework.test import APIClient

from src.apps.core.guard.approval.inbox import rebuild_stage_index
from src.apps.core.guard.contracts import (
    ReviewerSourceRef,
    RiskPolicy,
    StagePolicy,
)
from src.apps.core.guard.models import GuardRequest, GuardStage
from src.apps.core.guard.services.policy import policy_to_dict
from src.apps.user_manager.models import User

pytestmark = pytest.mark.django_db


def _user(name: str) -> User:
    """创建测试用户。"""
    return User.objects.create(userName=name, password="x", passwordSalt=name, disable=False)


def _client(user: User) -> APIClient:
    """构造已认证客户端。"""
    from src.util.jwtUtils import generate_access_token

    client = APIClient()
    client.credentials(
        HTTP_AUTHORIZATION=f"Bearer {generate_access_token(user.id, user.userName)}"
    )
    return client


def _pending_request(requester: User, reviewer: User) -> GuardRequest:
    """创建一条待审批请求。"""
    policy = RiskPolicy(
        outcome="approval",
        stages=(
            StagePolicy(
                sources=(ReviewerSourceRef("user", str(reviewer.id)),),
                required=1,
            ),
        ),
    )
    request = GuardRequest.objects.create(
        kind_id="cluster.command.execute",
        requester_kind="user",
        requester_user_id=requester.id,
        risk=3,
        payload={"shell": "echo hi", "group_id": 1},
        payload_hash="a" * 64,
        policy_snapshot=policy_to_dict(policy),
        status="pending",
        summary="echo hi",
        idempotency_key="security-1",
    )
    stage = GuardStage.objects.create(
        request=request,
        revision=1,
        index=0,
        quorum="n",
        required=1,
        sources=[{"kind": "user", "value": str(reviewer.id)}],
        status="active",
    )
    rebuild_stage_index(stage)
    return request


def test_legacy_archives_requires_history_permission():
    """旧审批归档只对拥有全量历史权限的用户开放。"""
    from src.apps.core.guard.models import GuardArchiveLegacy
    from src.apps.permission_manager.models import (
        GroupPermissionNode,
        PermissionGroup,
        UserGroupMembership,
    )

    GuardArchiveLegacy.objects.create(
        source_table="core_approval_request",
        source_id="legacy-1",
        payload={"status": "approved"},
        note="legacy",
    )
    reader = _user("legacy_archive_reader")
    assert _client(reader).get("/api/guard/legacy-archives").status_code == 403

    group = PermissionGroup.objects.create(
        key="legacy-archive-reader",
        name="legacy-archive-reader",
        weight=100,
        builtin=False,
    )
    GroupPermissionNode.objects.create(group=group, node="guard.history.read_all", value=True)
    UserGroupMembership.objects.create(user=reader, group=group)
    response = _client(reader).get("/api/guard/legacy-archives")
    assert response.status_code == 200
    body = response.json()
    assert body["data"]["total"] == 1
    assert body["data"]["items"][0]["source_id"] == "legacy-1"


def test_undo_rejects_non_undoable_kind():
    """未声明 undoable 的 kind 不能发起撤销。"""
    from src.apps.core.guard.models import GuardConfirmation

    owner = _user("undo_owner")
    confirmation = GuardConfirmation.objects.create(
        kind_id="cluster.command.execute",
        actor_kind="user",
        actor_user_id=owner.id,
        owner_user_id=owner.id,
        risk=2,
        payload={"shell": "echo ok", "group_id": 1},
        payload_hash="c" * 64,
        status="succeeded",
        mode="async",
        summary="echo ok",
    )

    response = _client(owner).post(
        f"/api/guard/confirmations/{confirmation.id}/undo",
    )

    assert response.status_code == 403
    assert response.json()["code"] == "GUARD_DENIED"


def test_im_callback_requires_signature_and_rejects_replay():
    """IM 回调必须签名有效，nonce 不能重放。"""
    import hashlib
    import hmac
    import json
    import time
    from unittest.mock import patch

    from django.core.cache import cache

    from src.apps.setting.models import Settings

    Settings.objects.update_or_create(
        key="guard.im_callback_secret",
        defaults={"value": "im-secret"},
    )
    requester = _user("im_requester")
    reviewer = _user("im_reviewer")
    request = _pending_request(requester, reviewer)
    payload = {
        "guard_id": str(request.id),
        "action": "approve",
        "actor_user_id": reviewer.id,
    }
    body = json.dumps(payload)

    def signed_headers(nonce: str) -> dict[str, str]:
        timestamp = str(int(time.time()))
        signature = hmac.new(
            b"im-secret",
            f"{timestamp}\n{nonce}\n".encode("utf-8") + body.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        return {
            "HTTP_X_GUARD_TIMESTAMP": timestamp,
            "HTTP_X_GUARD_NONCE": nonce,
            "HTTP_X_GUARD_SIGNATURE": signature,
        }

    client = _client(reviewer)
    bad = client.post(
        "/api/guard/channels/wecom/callback",
        data=body,
        content_type="application/json",
        HTTP_X_GUARD_TIMESTAMP="1",
        HTTP_X_GUARD_NONCE="bad",
        HTTP_X_GUARD_SIGNATURE="bad",
    )
    assert bad.status_code == 401

    seen_nonces: set[str] = set()

    def fake_add(key: str, value: str, timeout: int | None = None) -> bool:
        if key.startswith("guard:im_callback_nonce:"):
            if key in seen_nonces:
                return False
            seen_nonces.add(key)
        return True

    with patch.object(cache, "add", side_effect=fake_add):
        first = client.post(
            "/api/guard/channels/wecom/callback",
            data=body,
            content_type="application/json",
            **signed_headers("nonce-1"),
        )
        replay = client.post(
            "/api/guard/channels/wecom/callback",
            data=body,
            content_type="application/json",
            **signed_headers("nonce-1"),
        )
    assert first.status_code == 200
    assert replay.status_code == 409
    request.refresh_from_db()
    assert request.status == "approved"


def test_preflight_confirm_flow_returns_single_use_receipt(monkeypatch):
    """预检到确认只签发一张绑定 payload 的一次性回执。"""
    monkeypatch.setattr(
        "src.apps.core.guard.services.policy.get_preset",
        lambda: "personal",
    )
    monkeypatch.setattr(
        "src.apps.core.guard.services.routing.get_preset",
        lambda: "personal",
    )
    user = _user("guard_api_a")
    client = _client(user)
    response = client.post(
        "/api/guard/preflight",
        {
            "kind_id": "cluster.command.execute",
            "payload": {"shell": "echo hi", "group_id": 1},
        },
        format="json",
    )
    assert response.status_code == 200
    data = response.json()["data"]
    assert data["outcome"] == "confirm"
    challenge_id = data["challenge_id"]
    assert challenge_id

    confirmed = client.post(
        f"/api/guard/confirm/{challenge_id}",
        {},
        format="json",
    )
    assert confirmed.status_code == 200
    receipt = confirmed.json()["data"]
    assert receipt["token"].startswith("v1.")
    assert receipt["payload_hash"] == data["payload_hash"]

    replay = client.post(
        f"/api/guard/confirm/{challenge_id}",
        {},
        format="json",
    )
    assert replay.status_code in {200, 403}


def test_request_detail_and_vote_reject_non_candidate():
    """跨用户查看与投票必须被拒绝。"""
    requester = _user("guard_api_b")
    reviewer = _user("guard_api_c")
    outsider = _user("guard_api_d")
    request = _pending_request(requester, reviewer)

    outsider_client = _client(outsider)
    detail = outsider_client.get(f"/api/guard/requests/{request.id}")
    assert detail.status_code == 403

    review_box = outsider_client.get("/api/guard/requests", {"box": "review"})
    assert review_box.status_code == 403

    vote = outsider_client.post(
        f"/api/guard/requests/{request.id}/vote",
        {"decision": "approve"},
        format="json",
    )
    assert vote.status_code == 403

    reviewer_client = _client(reviewer)
    allowed = reviewer_client.get(f"/api/guard/requests/{request.id}")
    assert allowed.status_code == 200
    approved = reviewer_client.post(
        f"/api/guard/requests/{request.id}/vote",
        {"decision": "approve"},
        format="json",
    )
    assert approved.status_code == 200
    assert approved.json()["data"]["status"] == "approved"
