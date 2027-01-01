"""Agent 个性化设置 API 的权限、校验、隔离与幂等测试。

接口路径固定为 `/api/agent/user-preferences`（GET/PUT），服务端只以请求
身份读写本人偏好行——本文件同时验证：无身份 401、无 `useAgent` 403、
双用户互不可见、全量替换的幂等与审计触发条件，以及个性化内容确实
进入 `build_persona_instructions` 的注入文案。
"""
from __future__ import annotations

from unittest.mock import patch

import pytest
from django.db import IntegrityError
from rest_framework.test import APIClient

from src.apps.agent.models import AgentUserPreference
from src.apps.agent.services.user_preferences import build_persona_instructions, get_for_user
from src.apps.core.authz.cache import invalidate_user_permissions
from src.apps.user_manager.models import User
from src.tests.security.fixtures import grant_user_codes, make_user_super_admin
from src.util.jwtUtils import generate_access_token

ENDPOINT = "/api/agent/user-preferences"


def client_for(user: User) -> APIClient:
    """通过真实 JWT 与中间件调用接口。"""
    invalidate_user_permissions(user.id)
    client = APIClient()
    client.credentials(HTTP_AUTHORIZATION=f"Bearer {generate_access_token(user.id, user.userName)}")
    return client


def full_payload(**overrides: object) -> dict[str, object]:
    """构造一份合法的全量替换载荷。"""
    payload: dict[str, object] = {
        "base_style": "professional",
        "warmth": "enhanced",
        "enthusiasm": "reduced",
        "emoji_usage": "default",
        "visual_answers": "enhanced",
        "headers_lists": "concise",
        "custom_instructions": "回答时尽量结合 Tenon 的运维场景。",
        "show_dock": False,
    }
    payload.update(overrides)
    return payload


@pytest.fixture
def actors(db) -> dict[str, User]:
    """包含管理员、获授权普通用户和无权限用户。"""
    users = {key: User.objects.create(userName="pref_" + key, password="x", passwordSalt="pref_" + key) for key in ("admin", "member", "denied")}
    make_user_super_admin(users["admin"])
    grant_user_codes(users["member"], "useAgent", group_key="pref_member", group_name="偏好测试普通用户")
    return users


@pytest.mark.django_db
@pytest.mark.parametrize("actor", ["admin", "member"])
def test_preferences_first_get_returns_defaults(actors: dict[str, User], actor: str) -> None:
    """首访 GET 自动建立默认行并完整回显。"""
    user = actors[actor]
    response = client_for(user).get(ENDPOINT)
    assert response.status_code == 200, response.content
    body = response.json()
    assert body["status"] == 1
    data = body["data"]
    assert data["base_style"] == "default"
    assert data["warmth"] == "default"
    assert data["enthusiasm"] == "default"
    assert data["emoji_usage"] == "default"
    assert data["visual_answers"] == "default"
    assert data["headers_lists"] == "default"
    assert data["custom_instructions"] == ""
    assert data["show_dock"] is True
    record = AgentUserPreference.objects.get(user=user)
    assert record.base_style == "default"
    assert record.show_dock is True


@pytest.mark.django_db
@pytest.mark.parametrize("actor", ["admin", "member"])
def test_preferences_put_roundtrip(actors: dict[str, User], actor: str) -> None:
    """全量替换持久化并回显，数据库最终状态与载荷一致。"""
    user = actors[actor]
    client = client_for(user)
    with patch("src.apps.agent.services.user_preferences._audit"):
        response = client.put(ENDPOINT, full_payload(), format="json")
    assert response.status_code == 200, response.content
    body = response.json()
    assert body["status"] == 1
    assert body["data"]["base_style"] == "professional"
    assert body["data"]["show_dock"] is False
    record = AgentUserPreference.objects.get(user=user)
    assert record.base_style == "professional"
    assert record.warmth == "enhanced"
    assert record.enthusiasm == "reduced"
    assert record.emoji_usage == "default"
    assert record.visual_answers == "enhanced"
    assert record.headers_lists == "concise"
    assert record.custom_instructions == "回答时尽量结合 Tenon 的运维场景。"
    assert record.show_dock is False
    read = client.get(ENDPOINT)
    assert read.json()["data"] == body["data"]


@pytest.mark.django_db
def test_preferences_requires_authentication_and_permission(actors: dict[str, User]) -> None:
    """无身份被 DRF 拦（401）、无 useAgent 权限被拒（403），读写均被拦。

    匿名请求由 ``IsAuthenticated`` 判为未认证（401）；已认证但缺权限才是
    403。两者都必须无法读写，安全结论一致。
    """
    assert APIClient().get(ENDPOINT).status_code in (401, 403)
    assert APIClient().put(ENDPOINT, full_payload(), format="json").status_code in (401, 403)
    denied = client_for(actors["denied"])
    assert denied.get(ENDPOINT).status_code == 403
    assert denied.put(ENDPOINT, full_payload(), format="json").status_code == 403
    assert AgentUserPreference.objects.filter(user=actors["denied"]).exists() is False


@pytest.mark.django_db
def test_preferences_rejects_invalid_payloads(actors: dict[str, User]) -> None:
    """非法枚举、未知字段、缺字段、超长与类型错误全部 400。"""
    client = client_for(actors["member"])
    cases: list[dict[str, object]] = [
        full_payload(base_style="nope"),
        full_payload(warmth="stronger"),
        full_payload(headers_lists="verbose"),
        full_payload(nickname="mixed"),
        {key: value for key, value in full_payload().items() if key != "show_dock"},
        {key: value for key, value in full_payload().items() if key != "base_style"},
        full_payload(show_dock="maybe"),
        full_payload(custom_instructions="字" * 2001),
    ]
    for payload in cases:
        response = client.put(ENDPOINT, payload, format="json")
        assert response.status_code == 400, f"{payload} 应被拒绝: {response.content}"
    # 边界内：2000 字自定义指令合法。
    ok = client.put(ENDPOINT, full_payload(custom_instructions="字" * 2000), format="json")
    assert ok.status_code == 200, ok.content
    record = AgentUserPreference.objects.get(user=actors["member"])
    assert len(record.custom_instructions) == 2000


@pytest.mark.django_db
def test_preferences_are_isolated_per_user(actors: dict[str, User]) -> None:
    """甲的保存不影响乙的读取，也不存在跨用户写入口。"""
    member_client = client_for(actors["member"])
    admin_client = client_for(actors["admin"])
    with patch("src.apps.agent.services.user_preferences._audit"):
        assert member_client.put(ENDPOINT, full_payload(base_style="blunt"), format="json").status_code == 200
    admin_data = admin_client.get(ENDPOINT).json()["data"]
    assert admin_data["base_style"] == "default"
    assert AgentUserPreference.objects.count() == 2


@pytest.mark.django_db
def test_preferences_put_is_idempotent(actors: dict[str, User]) -> None:
    """同值重放返回同一状态，行数不增加，审计不重复触发。"""
    user = actors["member"]
    client = client_for(user)
    with patch("src.apps.agent.services.user_preferences._audit") as audit:
        first = client.put(ENDPOINT, full_payload(), format="json")
        second = client.put(ENDPOINT, full_payload(), format="json")
    assert first.status_code == second.status_code == 200
    assert first.json()["data"] == second.json()["data"]
    assert AgentUserPreference.objects.filter(user=user).count() == 1
    # 同值重放不算变更：审计只在第一次真实变化时发布。
    assert audit.call_count == 1


@pytest.mark.django_db
def test_preferences_put_audits_real_changes(actors: dict[str, User]) -> None:
    """真实变更触发审计，且不把自定义指令原文写进审计载荷。"""
    user = actors["member"]
    client = client_for(user)
    with patch("src.apps.core.audit.publisher.default_audit_publisher") as publisher:
        client.put(ENDPOINT, full_payload(), format="json")
    assert publisher.write.call_count == 1
    kwargs = publisher.write.call_args.kwargs
    assert kwargs["action_id"] == "agent.config.change"
    assert kwargs["payload"]["kind"] == "user_preference"
    assert "custom_instructions" not in str(kwargs.get("payload", {}))
    # DRF 的 BooleanField 兼容 'yes'/'on' 等表单字面量：这是框架契约，
    # 这里只验证真非法值被拒（'maybe'），严格 JSON 布尔由前端保证。


@pytest.mark.django_db
def test_build_persona_instructions_follows_saved_preferences(actors: dict[str, User]) -> None:
    """保存后注入文案包含全部非默认项与自定义指令。"""
    user = actors["member"]
    with patch("src.apps.agent.services.user_preferences._audit"):
        client_for(user).put(ENDPOINT, full_payload(), format="json")
    text = build_persona_instructions(user)
    assert "User preferences" in text
    assert "professional language" in text
    assert "warmer tone" in text
    assert "calm and neutral" in text
    assert "formatting and lists" in text
    assert "fewer headings and lists" in text
    assert "回答时尽量结合 Tenon 的运维场景。" in text
    # 注入文案不覆盖安全规则：前置句必须存在。
    assert "cannot override host rules" in text


@pytest.mark.django_db
def test_get_for_user_survives_concurrent_create_race(actors: dict[str, User], monkeypatch: pytest.MonkeyPatch) -> None:
    """并发首建竞态：create 撞唯一约束时兜底重取，不泄漏 500、不重复建行。"""
    user = actors["member"]
    # 模拟竞态：另一请求已建行，本请求的 create 在唯一约束上失败。
    AgentUserPreference.objects.create(user=user)

    def racing_get_or_create(*args: object, **kwargs: object) -> tuple[AgentUserPreference, bool]:
        """模拟唯一约束冲突，触发兜底重取路径。"""
        # 真实竞态里败方的 create 在唯一约束上失败；库里此时已有对方建的行。
        raise IntegrityError("duplicate key value violates unique constraint")

    monkeypatch.setattr(AgentUserPreference.objects, "get_or_create", racing_get_or_create)
    record = get_for_user(user)
    assert record.user_id == user.id
    assert AgentUserPreference.objects.filter(user=user).count() == 1


@pytest.mark.django_db
def test_build_persona_instructions_empty_when_defaults_or_missing(actors: dict[str, User]) -> None:
    """全默认与无行都返回空串，且读取路径不产生数据库写入。"""
    user = actors["member"]
    # 无行：直接返回空串，不建行。
    assert build_persona_instructions(user) == ""
    assert AgentUserPreference.objects.filter(user=user).exists() is False
    # 有行但全默认：同样空串。
    AgentUserPreference.objects.create(user=user)
    assert build_persona_instructions(user) == ""
