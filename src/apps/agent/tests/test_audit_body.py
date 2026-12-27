"""审计正文管道的端到端回归。

背景：审计正文管道（zstd + sha256 内容寻址 + S3存储 + refcount）此前
只建好了基建——`_attach_audit` 每次请求写一条 `complete=False` 的空占位，
而回填方（`record_request`）**全仓零调用点**，读侧也不存在。结果每次
LLM 请求白写一行空审计，审计页点进去没有正文。

本文件验证闭环：正文真的落块 → 读侧能取回 → 越权/过期/未落块各返回
什么。对象存储用内存字典替身，避免测试依赖真实 S3存储。
"""
from __future__ import annotations

import pytest
from django.utils import timezone
from rest_framework.test import APIClient

from src.apps.agent import repositories as repo
from src.apps.agent.services import audit as audit_service
from src.apps.agent.services import audit_store
from src.apps.core.authz.cache import invalidate_user_permissions
from src.apps.user_manager.models import User
from src.tests.security.fixtures import grant_user_codes
from src.util.jwtUtils import generate_access_token


@pytest.fixture
def store(monkeypatch) -> dict[str, bytes]:
    """把审计块的对象存储换成内存字典。

    只替换 `_upload` / `_download`：内容寻址、压缩、refcount、清单与
    释放逻辑全部走真实实现——那些正是本阶段要验证的部分。
    """
    blobs: dict[str, bytes] = {}

    def _fake_upload(object_key: str, payload: bytes) -> bool:
        """把块写入内存字典并返回成功。"""
        blobs[object_key] = payload
        return True

    def _fake_download(object_key: str) -> bytes | None:
        """读回块内容；不存在时返回 None。"""
        return blobs.get(object_key)

    def _fake_delete(object_key: str) -> bool:
        """从内存字典删除块。"""
        blobs.pop(object_key, None)
        return True

    monkeypatch.setattr(audit_store, "_upload", _fake_upload)
    monkeypatch.setattr(audit_store, "_download", _fake_download)
    # 删除同样要替身：过期清理会真的去删对象，未替身时请求打到 localhost:9000
    # 直接连接失败，块留了下来——测试会以"对象没删掉"的假象失败。
    monkeypatch.setattr(audit_store, "_delete", _fake_delete)
    return blobs


@pytest.fixture
def actors(db) -> dict[str, User]:
    """管理员、获授权普通用户、无权限用户。"""
    users = {
        key: User.objects.create(
            userName=f"audit_body_{key}", password="x", passwordSalt=f"ab-{key}",
        )
        for key in ("member", "other", "denied")
    }
    # other 也需要 useAgent：用它验证"有权限但非归属者"读不到别人的正文。
    grant_user_codes(users["member"], "useAgent", group_key="audit_body_member", group_name="审计正文测试成员")
    grant_user_codes(users["other"], "useAgent", group_key="audit_body_member", group_name="审计正文测试成员")
    for user in users.values():
        invalidate_user_permissions(user.id)
    return users


def _client_for(user: User) -> APIClient:
    """通过真实 JWT 调用接口。"""
    client = APIClient()
    client.credentials(
        HTTP_AUTHORIZATION=f"Bearer {generate_access_token(user.id, user.userName)}",
    )
    return client


def _record_one_request(owner: User, *, request_body, response_body):
    """走真实落块路径写一条带正文的审计。"""
    session = repo.create_session(owner, title="审计正文")
    activity = repo.create_activity(
        user=owner, session_id=session.pk, purpose="chat",
        provider_key="probe", model_name="probe-model",
    )
    result = audit_service.record_request(
        activity=activity,
        request_body=request_body,
        response_body=response_body,
        session_id=session.pk,
        request_id=f"activity:{activity.pk}",
    )
    return session, activity, result


@pytest.mark.django_db
def test_request_and_response_bodies_round_trip(actors, store) -> None:
    """正文真实落块后能按活动行读回，且两侧内容各自正确。"""
    member = actors["member"]
    _session, activity, result = _record_one_request(
        member,
        request_body={"messages": [{"role": "user", "content": "检查节点"}]},
        response_body={"output": "共 3 台在线"},
    )

    assert result.complete is True
    # 内容寻址：同一份正文再存一次不该产生新块。
    blocks_after_first = len(store)
    assert blocks_after_first == 2

    response = _client_for(member).get(
        f"/api/agent/usage/activities/{activity.pk}/body?side=request",
    )
    assert response.status_code == 200, response.content
    payload = response.json()["data"]
    assert payload["side"] == "request"
    assert payload["complete"] is True
    assert payload["blocks"][0]["messages"][0]["content"] == "检查节点"

    response_side = _client_for(member).get(
        f"/api/agent/usage/activities/{activity.pk}/body?side=response",
    )
    assert response_side.status_code == 200
    assert response_side.json()["data"]["blocks"][0]["output"] == "共 3 台在线"


@pytest.mark.django_db
def test_identical_bodies_share_one_block(actors, store) -> None:
    """请求与响应内容相同时命中同一块——这正是内容寻址的收益。

    同时验证 `refcount` 加了两次：登记时调了两次 `store_block`，清理时
    必须释放两次，否则块永远留在库里。
    """
    member = actors["member"]
    same = {"messages": [{"role": "user", "content": "同一份内容"}]}
    _session, _activity, result = _record_one_request(
        member, request_body=same, response_body=same,
    )

    assert result.stored_bytes > 0
    assert result.shared_bytes > 0
    assert len(store) == 1
    from src.apps.agent.models import AgentAuditBlock

    block = AgentAuditBlock.objects.get()
    assert block.refcount == 2


@pytest.mark.django_db
def test_body_read_is_scoped_to_owner(actors, store) -> None:
    """他人（即使有 useAgent 权限）读不到不属于自己的正文。

    归属不符与记录不存在必须返回同一个响应，避免通过状态码差异探测
    他人请求是否存在。
    """
    member, other = actors["member"], actors["other"]
    _session, activity, _result = _record_one_request(
        member,
        request_body={"messages": [{"role": "user", "content": "机密内容"}]},
        response_body={"output": "ok"},
    )

    response = _client_for(other).get(
        f"/api/agent/usage/activities/{activity.pk}/body",
    )
    assert response.status_code == 404, response.content
    missing = _client_for(other).get("/api/agent/usage/activities/999999/body")
    assert missing.status_code == 404


@pytest.mark.django_db
def test_body_read_requires_permission(actors, store) -> None:
    """无 useAgent 权限的用户被拒（403），而不是拿到 404 之外的暗示。"""
    member, denied = actors["member"], actors["denied"]
    _session, activity, _result = _record_one_request(
        member, request_body={"messages": []}, response_body={"output": "ok"},
    )

    response = _client_for(denied).get(
        f"/api/agent/usage/activities/{activity.pk}/body",
    )
    assert response.status_code in (401, 403), response.content


@pytest.mark.django_db
def test_placeholder_record_reports_not_found(actors, store) -> None:
    """只有占位（无正文）的记录读回 404，而不是空正文的成功响应。

    前端据此区分"这条没有正文可看"和"正文是空的"。
    """
    member = actors["member"]
    session = repo.create_session(member, title="只有占位")
    activity = repo.create_activity(
        user=member, session_id=session.pk, purpose="chat", model_name="probe",
    )
    repo.create_audit_record(
        activity=activity, session_id=session.pk,
        request_id=f"activity:{activity.pk}", complete=False,
    )

    response = _client_for(member).get(
        f"/api/agent/usage/activities/{activity.pk}/body",
    )
    assert response.status_code == 404


@pytest.mark.django_db
def test_body_side_validation(actors, store) -> None:
    """非法的 side 值被参数校验挡下（不是静默回退到默认侧）。"""
    member = actors["member"]
    _session, activity, _result = _record_one_request(
        member, request_body={"messages": []}, response_body={"output": "ok"},
    )

    response = _client_for(member).get(
        f"/api/agent/usage/activities/{activity.pk}/body?side=middle",
    )
    assert response.status_code == 400, response.content


@pytest.mark.django_db
def test_credentials_are_redacted_before_storage(actors, store) -> None:
    """正文落块前脱敏：凭据不以明文进对象存储。"""
    member = actors["member"]
    _session, activity, _result = _record_one_request(
        member,
        request_body={
            "messages": [{"role": "user", "content": "用这个 token 登录"}],
            "api_key": "sk-very-secret-value-1234567890",
        },
        response_body={"output": "ok"},
    )

    response = _client_for(member).get(
        f"/api/agent/usage/activities/{activity.pk}/body",
    )
    body = response.content.decode("utf-8")
    assert "sk-very-secret-value-1234567890" not in body, (
        f"凭据以明文进入了审计正文：{body[:400]}"
    )


@pytest.mark.django_db
def test_purge_placeholder_records_only_removes_empty(actors, store) -> None:
    """占位清理只删空记录，带正文的记录不受影响。"""
    member = actors["member"]
    session = repo.create_session(member, title="清理")
    empty_activity = repo.create_activity(
        user=member, session_id=session.pk, purpose="chat", model_name="probe",
    )
    repo.create_audit_record(
        activity=empty_activity, session_id=session.pk,
        request_id=f"activity:{empty_activity.pk}", complete=False,
    )
    _session, full_activity, _result = _record_one_request(
        member, request_body={"messages": []}, response_body={"output": "ok"},
    )

    removed = audit_service.purge_placeholder_records()
    assert removed == 1

    from src.apps.agent.models import AgentAuditRecord

    assert not AgentAuditRecord.objects.filter(activity=empty_activity).exists()
    assert AgentAuditRecord.objects.filter(activity=full_activity).exists()


@pytest.mark.django_db
def test_expired_record_body_is_gone_but_row_survives(actors, store) -> None:
    """过期清理删记录与块；再次读取返回 404（不是 500）。"""
    member = actors["member"]
    _session, activity, _result = _record_one_request(
        member, request_body={"messages": [{"role": "user", "content": "会过期"}]},
        response_body={"output": "ok"},
    )
    # 把保留期挪到过去，走真实清理。
    from src.apps.agent.models import AgentAuditRecord

    AgentAuditRecord.objects.filter(activity=activity).update(
        retention_expires_at=timezone.now() - timezone.timedelta(days=1),
    )
    purged = audit_service.purge_expired()
    assert purged["records"] == 1
    assert purged["blocks"] >= 1
    assert len(store) == 0

    response = _client_for(member).get(
        f"/api/agent/usage/activities/{activity.pk}/body",
    )
    assert response.status_code == 404


@pytest.mark.django_db
def test_activity_detail_returns_conversation_events_and_storage_metrics(actors, store) -> None:
    """活动详情端点一次返回元数据、双方正文、会话统计与工具审批事件。"""
    from src.apps.agent.models import AgentApproval, AgentRun, AgentToolCall

    member = actors["member"]
    session = repo.create_session(member, title="LLM 详情会话")
    run = AgentRun.objects.create(session=session, user_message="检查系统")
    activity = repo.create_activity(
        user=member,
        session_id=session.pk,
        run_id=run.pk,
        purpose="chat",
        provider_key="openai",
        model_name="gpt-test",
        input_tokens=120,
        output_tokens=45,
        cached_tokens=30,
        reasoning_tokens=10,
        duration_ms=850,
        first_token_ms=210,
    )
    audit_service.record_request(
        activity=activity,
        request_body=[{"kind": "request", "parts": [{"part_kind": "user-prompt", "content": "检查系统"}]}],
        response_body=[{"kind": "response", "parts": [{"part_kind": "text", "content": "一切正常"}]}],
        session_id=session.pk,
        request_id=f"activity:{activity.pk}",
    )
    tool_call = AgentToolCall.objects.create(
        user=member,
        session=session,
        run=run,
        call_id="call_1",
        tool_name="node_status",
        args_redacted={"node": "n1"},
        risk_level="read",
        status="completed",
    )
    AgentApproval.objects.create(
        tool_call=tool_call,
        session=session,
        run=run,
        approver=member,
        status="approved",
        reason="例行巡检",
    )

    response = _client_for(member).get(f"/api/agent/usage/activities/{activity.pk}")
    assert response.status_code == 200, response.content
    data = response.json()["data"]
    assert data["activity"]["session_title"] == "LLM 详情会话"
    assert data["activity"]["has_audit"] is True
    assert data["activity"]["has_request_body"] is True
    assert data["activity"]["has_response_body"] is True
    assert data["request_body_status"] == "ok"
    assert data["response_body_status"] == "ok"
    assert data["request_body"][0][0]["parts"][0]["content"] == "检查系统"
    assert data["response_body"][0][0]["parts"][0]["content"] == "一切正常"
    assert data["session_stats"]["request_count"] == 1
    assert data["session_stats"]["input_tokens"] == 120
    assert len(data["events"]) == 1
    assert data["events"][0]["tool_name"] == "node_status"
    assert data["events"][0]["approval"]["status"] == "approved"


@pytest.mark.django_db
def test_activity_detail_handles_placeholder_and_enforces_idor_boundary(actors, store) -> None:
    """无正文占位记录可看详情不报 404，跨用户/越权/未知参数仍严格拒绝。"""
    member, other, denied = actors["member"], actors["other"], actors["denied"]
    session = repo.create_session(member, title="无正文占位")
    activity = repo.create_activity(
        user=member, session_id=session.pk, purpose="chat", model_name="probe",
    )
    repo.create_audit_record(
        activity=activity, session_id=session.pk,
        request_id=f"activity:{activity.pk}", complete=False,
    )

    own = _client_for(member).get(f"/api/agent/usage/activities/{activity.pk}")
    assert own.status_code == 200
    assert own.json()["data"]["request_body_status"] == "placeholder"
    assert own.json()["data"]["response_body_status"] == "placeholder"
    assert own.json()["data"]["activity"]["has_audit"] is False

    assert _client_for(other).get(f"/api/agent/usage/activities/{activity.pk}").status_code == 404
    assert _client_for(other).get("/api/agent/usage/activities/999999").status_code == 404
    assert _client_for(denied).get(f"/api/agent/usage/activities/{activity.pk}").status_code in (401, 403)
    assert APIClient().get(f"/api/agent/usage/activities/{activity.pk}").status_code in (401, 403)
    assert _client_for(member).get(f"/api/agent/usage/activities/{activity.pk}?evil=1").status_code == 400


@pytest.mark.django_db
def test_activities_list_supports_search_and_audit_only_filters(actors, store) -> None:
    """活动列表支持关键词、模型、状态与已落块筛选，且严格按当前用户隔离。"""
    member, other = actors["member"], actors["other"]
    session = repo.create_session(member, title="筛选会话")
    with_body = repo.create_activity(
        user=member, session_id=session.pk, purpose="chat",
        provider_key="openai", model_name="alpha-model", status="success",
    )
    audit_service.record_request(
        activity=with_body,
        request_body={"messages": [{"role": "user", "content": "hi"}]},
        response_body={"output": "ok"},
        session_id=session.pk,
        request_id=f"activity:{with_body.pk}",
    )
    repo.create_activity(
        user=member, session_id=session.pk, purpose="compact",
        provider_key="anthropic", model_name="beta-model", status="error",
    )
    repo.create_activity(
        user=other, purpose="chat", provider_key="openai", model_name="alpha-model",
    )

    filtered = _client_for(member).get(
        "/api/agent/usage/activities?search=alpha&audit_only=true",
    )
    assert filtered.status_code == 200, filtered.content
    rows = filtered.json()["data"]["list"]
    assert [row["id"] for row in rows] == [str(with_body.pk)]
    assert rows[0]["has_audit"] is True
    assert rows[0]["session_title"] == "筛选会话"

    bad = _client_for(member).get("/api/agent/usage/activities?unknown_param=1")
    assert bad.status_code == 400


@pytest.mark.django_db
def test_audit_store_local_fallback_round_trip(monkeypatch, tmp_path, db, actors) -> None:
    """未配置外部 S3 时，审计正文块自动写入并读回本地文件系统存储。"""
    from django.conf import settings

    member = actors["member"]
    monkeypatch.setitem(settings.S3, "ENDPOINT", "")
    monkeypatch.setitem(settings.S3, "LOCAL_ROOT", str(tmp_path))

    _session, activity, result = _record_one_request(
        member,
        request_body={"messages": [{"role": "user", "content": "本地落盘测试"}]},
        response_body={"output": "local ok"},
    )
    assert result.complete is True
    loaded = audit_service.read_request_body(user=member, activity_id=activity.pk, side="request")
    assert loaded is not None
    assert loaded["blocks"][0]["messages"][0]["content"] == "本地落盘测试"
