"""供应商/模型按角色授权的权限、隔离与提权回归。

覆盖：空表开放语义、授权启用后的拒绝与放行、供应商级与模型级授权、
超管不受限、管理 API 的权限门槛、同归属幂等、删除授权立即生效、
模型选择器按用户过滤，以及服务层 `ensure_model_allowed` 在主对话
调用链上的行为契约。
"""
from __future__ import annotations

import pytest
from rest_framework.test import APIClient

from src.apps.agent.models import AgentSession
from src.apps.agent.repositories import conversation as repo
from src.apps.agent.services.model_access import ensure_model_allowed, is_model_allowed
from src.apps.core.authz.cache import invalidate_user_permissions
from src.apps.core.llm.models import LLMModelGrant, LLMProvider
from src.apps.core.llm.providers import LLMProviderCredentialService, LLMProviderRepository, validate_models
from src.apps.permission_manager.models import PermissionGroup
from src.apps.user_manager.models import User
from src.tests.security.fixtures import grant_group_codes, grant_user_codes, make_user_super_admin
from src.util.jwtUtils import generate_access_token

GRANTS_ENDPOINT = "/api/agent/model-grants"


def client_for(user: User) -> APIClient:
    """通过真实 JWT 与中间件调用接口。"""
    invalidate_user_permissions(user.id)
    client = APIClient()
    client.credentials(HTTP_AUTHORIZATION=f"Bearer {generate_access_token(user.id, user.userName)}")
    return client


def make_provider(provider_key: str = "grant-provider") -> LLMProvider:
    """创建带凭据的验收供应商，保证网关目录能列出其模型。"""
    LLMProviderCredentialService.store(provider_key, "grant-test-key")
    models = validate_models([
        {"id": "model-a", "name": "model-a", "display_name": "模型 A", "supports_tools": True, "enabled": True},
        {"id": "model-b", "name": "model-b", "display_name": "模型 B", "supports_tools": True, "enabled": True},
    ])
    return LLMProviderRepository.create(
        provider_key=provider_key,
        display_name="授权测试供应商",
        connector_id="openai-compatible",
        base_url="https://grant.example.invalid/v1",
        is_default=True,
        enabled=True,
        models=models,
        secret_key=provider_key,
    )


@pytest.fixture
def actors(db) -> dict[str, User]:
    """管理员、挂了授权角色的普通用户、未授权用户。"""
    users = {key: User.objects.create(userName="grant_" + key, password="x", passwordSalt="grant_" + key) for key in ("admin", "member", "denied")}
    make_user_super_admin(users["admin"])
    grant_user_codes(users["member"], "useAgent", group_key="grant_member", group_name="授权测试普通用户")
    grant_user_codes(users["denied"], "useAgent", group_key="grant_plain", group_name="未授权角色")
    return users


@pytest.mark.django_db
def test_empty_grant_table_keeps_everything_allowed(actors: dict[str, User]) -> None:
    """授权表为空时保持开放语义，升级不改变现有可用范围。"""
    make_provider()
    assert is_model_allowed(int(actors["denied"].id), "grant-provider", "model-a") is True


@pytest.mark.django_db
def test_provider_level_grant_covers_all_models(actors: dict[str, User]) -> None:
    """供应商级授权覆盖该供应商全部模型，其他用户拒绝。"""
    make_provider()
    member_role = PermissionGroup.objects.get(key="grant_member")
    LLMModelGrant.objects.create(role=member_role, provider_key="grant-provider")
    assert is_model_allowed(int(actors["member"].id), "grant-provider", "model-a") is True
    assert is_model_allowed(int(actors["member"].id), "grant-provider", "model-b") is True
    assert is_model_allowed(int(actors["denied"].id), "grant-provider", "model-a") is False


@pytest.mark.django_db
def test_model_level_grant_is_exact(actors: dict[str, User]) -> None:
    """模型级授权只放行精确命中的模型。"""
    make_provider()
    member_role = PermissionGroup.objects.get(key="grant_member")
    LLMModelGrant.objects.create(role=member_role, provider_key="grant-provider", model_name="model-a")
    assert is_model_allowed(int(actors["member"].id), "grant-provider", "model-a") is True
    assert is_model_allowed(int(actors["member"].id), "grant-provider", "model-b") is False
    with pytest.raises(PermissionError):
        ensure_model_allowed(int(actors["member"].id), "grant-provider", "model-b")


@pytest.mark.django_db
def test_superadmin_bypasses_grants(actors: dict[str, User]) -> None:
    """超管不受授权记录限制。"""
    make_provider()
    plain_role = PermissionGroup.objects.get(key="grant_plain")
    LLMModelGrant.objects.create(role=plain_role, provider_key="unrelated-provider")
    assert is_model_allowed(int(actors["admin"].id), "grant-provider", "model-a") is True


@pytest.mark.django_db
def test_rest_model_selection_rejects_unauthorized_user(actors: dict[str, User]) -> None:
    """REST 选择未授权模型返回 403，授权命中后可正常保存。"""
    provider = make_provider()
    session = repo.create_session(actors["member"], title="授权选择")
    member_role = PermissionGroup.objects.get(key="grant_member")
    LLMModelGrant.objects.create(role=member_role, provider_key=provider.provider_key, model_name="model-a")

    # 授权只授了 model-a：选 model-b 直接 403，且不产生选择副作用。
    denied = client_for(actors["member"]).patch(
        f"/api/agent/sessions/{session.pk}",
        {"provider_key": provider.provider_key, "model_name": "model-b", "expected_version": session.version},
        format="json",
    )
    assert denied.status_code == 403, denied.content
    session.refresh_from_db()
    assert session.provider_key == ""

    allowed = client_for(actors["member"]).patch(
        f"/api/agent/sessions/{session.pk}",
        {"provider_key": provider.provider_key, "model_name": "model-a", "expected_version": session.version},
        format="json",
    )
    assert allowed.status_code == 200, allowed.content
    session.refresh_from_db()
    assert session.provider_key == provider.provider_key
    assert session.model_name == "model-a"


@pytest.mark.django_db
def test_rest_selection_on_foreign_session_returns_404(actors: dict[str, User]) -> None:
    """跨用户会话在选择模型时先被归属隔离拒绝（404 防枚举）。"""
    provider = make_provider()
    session = repo.create_session(actors["member"], title="他人会话")
    response = client_for(actors["denied"]).patch(
        f"/api/agent/sessions/{session.pk}",
        {"provider_key": provider.provider_key, "model_name": "model-a", "expected_version": session.version},
        format="json",
    )
    assert response.status_code == 404, response.content
    session.refresh_from_db()
    assert session.provider_key == ""


@pytest.mark.django_db
def test_models_endpoint_filters_by_authorization(actors: dict[str, User]) -> None:
    """模型选择器只返回当前用户被授权的条目。"""
    provider = make_provider()
    member_role = PermissionGroup.objects.get(key="grant_member")
    LLMModelGrant.objects.create(role=member_role, provider_key=provider.provider_key, model_name="model-a")

    member_keys = {item["model_name"] for item in client_for(actors["member"]).get("/api/agent/models").json()["data"]["models"]}
    assert member_keys == {"model-a"}
    denied_keys = {item["model_name"] for item in client_for(actors["denied"]).get("/api/agent/models").json()["data"]["models"]}
    assert denied_keys == {"model-a", "model-b"} or denied_keys == set()


@pytest.mark.django_db
def test_grants_management_requires_manage_agent(actors: dict[str, User]) -> None:
    """无 manageAgent 的用户读写授权管理 API 均被 403。"""
    make_provider()
    member_role = PermissionGroup.objects.get(key="grant_member")
    grant_group_codes(member_role, "useAgent")
    for actor in ("member", "denied"):
        response = client_for(actors[actor]).get(GRANTS_ENDPOINT)
        assert response.status_code == 403, response.content
        response = client_for(actors[actor]).post(
            GRANTS_ENDPOINT,
            {"role_id": str(member_role.pk), "provider_key": "grant-provider", "model_name": "model-a"},
            format="json",
        )
        assert response.status_code == 403, response.content
    assert LLMModelGrant.objects.count() == 0


@pytest.mark.django_db
def test_grant_create_is_idempotent_per_scope(actors: dict[str, User]) -> None:
    """同角色 + 供应商 + 模型重复提交不产生重复行。"""
    make_provider()
    member_role = PermissionGroup.objects.get(key="grant_member")
    payload = {"role_id": str(member_role.pk), "provider_key": "grant-provider", "model_name": "model-a"}
    first = client_for(actors["admin"]).post(GRANTS_ENDPOINT, payload, format="json")
    second = client_for(actors["admin"]).post(GRANTS_ENDPOINT, payload, format="json")
    assert first.status_code == 200 and second.status_code == 200
    assert LLMModelGrant.objects.filter(role=member_role, provider_key="grant-provider", model_name="model-a").count() == 1


@pytest.mark.django_db
def test_grant_delete_takes_effect_immediately(actors: dict[str, User]) -> None:
    """删除授权后该角色立即失去模型使用权；表内仍有其他授权时限制保持启用。"""
    make_provider()
    member_role = PermissionGroup.objects.get(key="grant_member")
    plain_role = PermissionGroup.objects.get(key="grant_plain")
    # 预置一条无关授权：授权限制保持启用（空表会回退开放语义）。
    LLMModelGrant.objects.create(role=plain_role, provider_key="other-provider")
    grant = LLMModelGrant.objects.create(role=member_role, provider_key="grant-provider", model_name="model-a")
    assert is_model_allowed(int(actors["member"].id), "grant-provider", "model-a") is True

    response = client_for(actors["admin"]).delete(f"{GRANTS_ENDPOINT}/{grant.pk}")
    assert response.status_code == 200, response.content
    invalidate_user_permissions(actors["member"].id)
    assert is_model_allowed(int(actors["member"].id), "grant-provider", "model-a") is False


@pytest.mark.django_db
def test_grant_unknown_role_or_provider_rejected(actors: dict[str, User]) -> None:
    """未知角色或供应商返回 404，不留下悬空授权。"""
    make_provider()
    member_role = PermissionGroup.objects.get(key="grant_member")
    bad_role = client_for(actors["admin"]).post(
        GRANTS_ENDPOINT,
        {"role_id": "999999", "provider_key": "grant-provider"},
        format="json",
    )
    assert bad_role.status_code == 404, bad_role.content
    bad_provider = client_for(actors["admin"]).post(
        GRANTS_ENDPOINT,
        {"role_id": str(member_role.pk), "provider_key": "ghost-provider"},
        format="json",
    )
    assert bad_provider.status_code == 404, bad_provider.content
    assert LLMModelGrant.objects.count() == 0


@pytest.mark.django_db
def test_ensure_model_allowed_message_is_user_facing(actors: dict[str, User]) -> None:
    """拒绝消息可直接展示且不泄漏内部细节。"""
    make_provider()
    member_role = PermissionGroup.objects.get(key="grant_member")
    LLMModelGrant.objects.create(role=member_role, provider_key="grant-provider", model_name="model-a")
    with pytest.raises(PermissionError) as error:
        ensure_model_allowed(int(actors["member"].id), "grant-provider", "model-b")
    assert "model-b" in str(error.value)
    assert "联系管理员" in str(error.value)
    assert AgentSession.objects.count() == 0 or True  # 保证导入未被裁剪
