"""LLM 供应商与模型目录下拉端点的权限、投影与校验测试。"""
from __future__ import annotations

import pytest
from rest_framework.test import APIClient

from src.apps.core.llm.models import LLMProvider
from src.apps.core.llm.providers import LLMProviderRepository, validate_models
from src.apps.user_manager.models import User
from src.tests.security.fixtures import grant_user_codes, make_user_super_admin
from src.util.jwtUtils import generate_access_token


def _client_for(user: User) -> APIClient:
    """构造带真实 JWT 的 API 客户端。"""
    client = APIClient()
    client.credentials(HTTP_AUTHORIZATION=f"Bearer {generate_access_token(user.id, user.userName)}")
    return client


def _make_provider(
    provider_key: str,
    *,
    display_name: str,
    enabled: bool = True,
    is_default: bool = False,
    models: list[dict[str, object]] | None = None,
) -> LLMProvider:
    """创建带模型目录的供应商记录。"""
    return LLMProviderRepository.create(
        provider_key=provider_key,
        display_name=display_name,
        connector_id="openai-compatible",
        base_url="https://provider.example.invalid/v1",
        is_default=is_default,
        enabled=enabled,
        models=validate_models(models or []),
        secret_key=provider_key,
    )


@pytest.mark.django_db
def test_provider_options_project_enabled_state_and_hide_credentials() -> None:
    """供应商选项只回展示字段，停用供应商带状态后缀，不含端点与凭据。"""
    admin = User.objects.create(userName="llm_dropdown_admin", password="x", passwordSalt="salt-llm-admin")
    make_user_super_admin(admin)
    _make_provider("llama-swap", display_name="llama-swap", is_default=True)
    _make_provider("legacy", display_name="Legacy", enabled=False)
    client = _client_for(admin)

    response = client.get("/api/llm/providers")
    assert response.status_code == 200, response.content
    payload = response.json()
    assert payload["ok"] is True
    assert payload["count"] == 2
    options = {item["value"]: item for item in payload["options"]}
    assert options["llama-swap"] == {
        "title": "llama-swap",
        "name": "llama-swap",
        "value": "llama-swap",
        "id": "llama-swap",
        "display_name": "llama-swap",
        "enabled": True,
        "is_default": True,
        "model_count": 0,
    }
    assert options["legacy"]["title"] == "Legacy（已停用）"
    assert options["legacy"]["enabled"] is False
    raw = response.content.decode()
    assert "provider.example.invalid" not in raw
    assert "secret_key" not in raw
    assert "api_key" not in raw


@pytest.mark.django_db
def test_provider_models_returns_enabled_catalog_entries_with_context_hint() -> None:
    """模型目录只返回已启用模型，并带上下文窗口提示。"""
    admin = User.objects.create(userName="llm_models_admin", password="x", passwordSalt="salt-llm-models-admin")
    make_user_super_admin(admin)
    LLMProviderRepository.create(
        provider_key="llama-swap",
        display_name="llama-swap",
        connector_id="openai-compatible",
        base_url="https://llm.example.invalid/v1",
        is_default=False,
        enabled=True,
        models=validate_models([
            {"name": "deepseek-flash", "display_name": "DeepSeek Flash", "context_window": 128000, "enabled": True},
            {"name": "disabled-model", "display_name": "Disabled", "context_window": 8192, "enabled": False},
            {"name": "plain-model", "enabled": True},
        ]),
        secret_key="llama-swap",
    )
    client = _client_for(admin)

    response = client.get("/api/llm/providers/models", {"provider_key": "llama-swap"})
    assert response.status_code == 200, response.content
    payload = response.json()
    assert payload["ok"] is True
    assert payload["options"] == [
        {
            "title": "DeepSeek Flash · 上下文 128000",
            "name": "DeepSeek Flash",
            "value": "deepseek-flash",
            "id": "deepseek-flash",
            "context_window": 128000,
        },
        {
            "title": "plain-model",
            "name": "plain-model",
            "value": "plain-model",
            "id": "plain-model",
            "context_window": 0,
        },
    ]
    assert "disabled-model" not in response.content.decode()


@pytest.mark.django_db
def test_provider_models_empty_or_unknown_provider_returns_empty_options() -> None:
    """空 provider_key 与不存在的供应商都返回空列表，不泄露供应商存在性。"""
    admin = User.objects.create(userName="llm_models_empty", password="x", passwordSalt="salt-llm-models-empty")
    make_user_super_admin(admin)
    client = _client_for(admin)

    blank = client.get("/api/llm/providers/models")
    assert blank.status_code == 200
    assert blank.json()["options"] == []

    unknown = client.get("/api/llm/providers/models", {"provider_key": "missing-provider"})
    assert unknown.status_code == 200
    assert unknown.json()["options"] == []


@pytest.mark.django_db
@pytest.mark.parametrize("identity", ["ordinary", "setting_reader", "anonymous"])
def test_provider_dropdown_endpoints_reject_unauthorized(identity: str) -> None:
    """没有相关管理权限的普通用户与未登录请求均被拒绝。"""
    _make_provider("llama-swap", display_name="llama-swap")
    client = APIClient()
    if identity != "anonymous":
        user = User.objects.create(
            userName=f"llm_dropdown_{identity}",
            password="x",
            passwordSalt=f"salt-llm-{identity}",
        )
        if identity == "setting_reader":
            grant_user_codes(user, "setting.read", group_key="llm_dropdown_reader", group_name="只读设置")
        client = _client_for(user)

    for path, params in (
        ("/api/llm/providers", None),
        ("/api/llm/providers/models", {"provider_key": "llama-swap"}),
    ):
        response = client.get(path, params) if params else client.get(path)
        assert response.status_code in {401, 403}, response.content
        assert "llama-swap" not in response.content.decode()


@pytest.mark.django_db
@pytest.mark.parametrize(
    ("permission", "user_name"),
    [
        ("llm.provider.read", "llm_dropdown_llm_reader"),
        ("llm.provider.manage", "llm_dropdown_llm_manager"),
        ("setting.manage", "llm_dropdown_setting_manager"),
        ("guard.policy.manage", "llm_dropdown_guard_policy_manager"),
    ],
)
def test_provider_dropdown_endpoints_accept_catalog_owner_permissions(
    permission: str,
    user_name: str,
) -> None:
    """LLM 管理、设置管理与 Guard 策略管理任一权限都可读取只读选项目录。"""
    _make_provider(
        "llama-swap",
        display_name="llama-swap",
        models=[{"name": "deepseek-flash", "display_name": "DeepSeek Flash", "enabled": True}],
    )
    user = User.objects.create(userName=user_name, password="x", passwordSalt=f"salt-{user_name}")
    grant_user_codes(user, permission, group_key=f"{user_name}_group", group_name=user_name)
    client = _client_for(user)

    providers_response = client.get("/api/llm/providers")
    assert providers_response.status_code == 200, providers_response.content
    assert [item["value"] for item in providers_response.json()["options"]] == ["llama-swap"]

    models_response = client.get("/api/llm/providers/models", {"provider_key": "llama-swap"})
    assert models_response.status_code == 200, models_response.content
    assert models_response.json()["ok"] is True
    assert [item["value"] for item in models_response.json()["options"]] == ["deepseek-flash"]


@pytest.mark.django_db
def test_guard_policy_manage_cannot_reach_llm_management_endpoints() -> None:
    """Guard 策略管理权限只开放只读选项目录，不开放 LLM 连接器管理接口。"""
    user = User.objects.create(userName="llm_dropdown_guard_only", password="x", passwordSalt="salt-guard-only")
    grant_user_codes(user, "guard.policy.manage", group_key="llm_guard_only_group", group_name="Guard 策略")
    client = _client_for(user)

    for path in ("/api/llm/connectors", "/api/llm/models"):
        response = client.get(path)
        assert response.status_code == 403, response.content
