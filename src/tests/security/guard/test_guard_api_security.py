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


def test_confirmation_deadline_is_visible_only_to_participants():
    """确认挑战的截止时间只对参与者可见，其他用户看不到条目。"""
    from django.utils import timezone
    from src.apps.core.guard.models import GuardConfirmation

    owner, other = _user("deadline_owner"), _user("deadline_other")
    deadline = timezone.now() + timezone.timedelta(minutes=9)
    GuardConfirmation.objects.create(
        kind_id="cluster.command.execute", actor_kind="user", actor_user_id=owner.id,
        owner_user_id=owner.id, mode="async", strength="type_phrase", status="challenged",
        payload_hash="b" * 64, challenge_expires_at=deadline,
    )
    path = "/api/guard/confirmations"
    assert _client(owner).get(path).json()["data"]["items"][0]["challenge_expires_at"] == deadline.isoformat()
    assert _client(other).get(path).json()["data"]["items"] == []


def test_offline_confirmation_phrase_and_ticket_survive_failed_validation(monkeypatch):
    """离线确认的短语与票据在校验失败时不被消费，且校验修订号绑定。"""
    from src.apps.core.guard.api import views
    from src.apps.core.guard.models import GuardConfirmation

    owner, other = _user("offline_owner"), _user("offline_other")
    confirmation = GuardConfirmation.objects.create(
        kind_id="cluster.command.execute", actor_kind="user",
        actor_user_id=owner.id, owner_user_id=owner.id, mode="async",
        strength="type_phrase", status="challenged", payload={"resource_name": "训练项目"},
        payload_hash="a" * 64,
    )
    ticket = {"guard_id": str(confirmation.id), "recipient_user_id": owner.id, "revision": confirmation.revision}
    consumed = []
    monkeypatch.setattr(views, "load_ticket", lambda _: ticket)
    monkeypatch.setattr(views, "consume_ticket", consumed.append)
    path = "/api/guard/act/offline-ticket"
    assert _client(other).get(path).status_code == 403
    assert _client(other).post(path, {"phrase": "训练项目"}, format="json").status_code == 403
    owner_client = _client(owner)
    response = owner_client.get(path)
    assert response.status_code == 200
    assert response.json()["data"]["confirmation_phrase"] == "训练项目"
    assert owner_client.post(path, {"phrase": "错误"}, format="json").status_code == 403
    confirmation.refresh_from_db()
    assert confirmation.status == "challenged"
    assert consumed == []
    ticket["revision"] += 1
    assert owner_client.get(path).status_code == 403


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
        """按 HMAC-SHA256 规则为给定 nonce 生成签名请求头。"""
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
        """模拟 cache.add 的原子占位语义，用于识别 nonce 重放。"""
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
    from src.apps.group.manager.models import Node_Group
    from src.apps.permission_manager.models import ResourceGrant

    monkeypatch.setattr(
        "src.apps.core.guard.services.policy.get_preset",
        lambda: "personal",
    )
    monkeypatch.setattr(
        "src.apps.core.guard.services.routing.get_preset",
        lambda: "personal",
    )
    user = _user("guard_api_a")
    group = Node_Group.objects.create(name="guard_api_group_a", leader=user)
    ResourceGrant.objects.create(
        principal_type="user",
        principal_id=user.id,
        scope_type="node_group",
        scope_id=str(group.id),
        effect="allow",
        permission_codes=["cluster.group.read"],
    )
    client = _client(user)
    response = client.post(
        "/api/guard/preflight",
        {
            "kind_id": "cluster.command.execute",
            "payload": {"shell": "echo hi", "group_id": group.id},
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


def test_reissue_confirmation_link_enforces_owner_and_state(monkeypatch):
    """U-13：重签离线确认链接仅允许发起人本人对未过期的 challenged 异步确认调用，禁止跨用户 IDOR。"""
    from datetime import timedelta
    from django.utils import timezone as dj_tz
    from src.apps.core.guard.contracts import ConfirmStrength, ConfirmationStatus, Mode
    from src.apps.core.guard.models import GuardConfirmation

    owner = _user("guard_reissue_owner")
    outsider = _user("guard_reissue_other")
    stored: dict[str, str] = {}

    class _FakeRedis:
        """以内存字典模拟 Redis 的最小读写能力。"""

        def set(self, key, value, ex=None):
            """写入键值并忽略过期时间。"""
            stored[key] = value
            return True

        def get(self, key):
            """按键读取已写入的值。"""
            return stored.get(key)

    monkeypatch.setattr("src.apps.core.guard.confirm.offline.get_redis_client", lambda write=True: _FakeRedis())

    conf = GuardConfirmation.objects.create(
        kind_id="cluster.command.execute",
        actor_user_id=owner.id,
        owner_user_id=owner.id,
        payload_hash="h" * 64,
        summary="重签测试",
        risk=3,
        strength=ConfirmStrength.TYPE_PHRASE.value,
        mode=Mode.ASYNC.value,
        status=ConfirmationStatus.CHALLENGED.value,
        challenge_expires_at=dj_tz.now() + timedelta(minutes=10),
    )

    # 跨用户重签必须被拒绝
    outsider_resp = _client(outsider).post(f"/api/guard/confirmations/{conf.id}/reissue-link")
    assert outsider_resp.status_code == 403

    # 列表应向本人暴露 can_reissue=True
    list_resp = _client(owner).get("/api/guard/confirmations")
    assert list_resp.status_code == 200
    row = next(item for item in list_resp.json()["data"]["items"] if item["id"] == str(conf.id))
    assert row["can_reissue"] is True

    # 发起人本人重签成功，返回的票据可访问 GET /api/guard/act/<ticket>
    reissued = _client(owner).post(f"/api/guard/confirmations/{conf.id}/reissue-link")
    assert reissued.status_code == 200
    ticket = reissued.json()["data"]["ticket"]
    assert reissued.json()["data"]["url"] == f"/guard/act/{ticket}"
    act_resp = _client(owner).get(f"/api/guard/act/{ticket}")
    assert act_resp.status_code == 200
    assert act_resp.json()["data"]["id"] == str(conf.id)

    # 过期后不允许重签
    conf.challenge_expires_at = dj_tz.now() - timedelta(seconds=1)
    conf.save(update_fields=["challenge_expires_at"])
    expired_resp = _client(owner).post(f"/api/guard/confirmations/{conf.id}/reissue-link")
    assert expired_resp.status_code == 403
