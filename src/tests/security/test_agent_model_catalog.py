"""供应商模型目录的真实 HTTP 权限与脱敏回归。"""
from __future__ import annotations

import pytest
from rest_framework.test import APIClient

from src.apps.core.llm.models import LLMProvider
from src.apps.core.authz.cache import invalidate_user_permissions
from src.apps.user_manager.models import User
from src.tests.security.fixtures import grant_user_codes, make_user_super_admin
from src.util.jwtUtils import generate_access_token


@pytest.mark.django_db
@pytest.mark.parametrize("identity", ["admin", "member", "denied", "anonymous"])
def test_model_catalog_provider_names_and_permission(identity: str) -> None:
    """真实路由仅向获授权身份提供安全目录，隐藏禁用项与内部配置。"""
    client = APIClient()
    if identity != "anonymous":
        user = User.objects.create(userName=f"catalog_{identity}", password="x", passwordSalt="catalog-salt")
        invalidate_user_permissions(user.id)
        if identity == "admin":
            make_user_super_admin(user)
        elif identity == "member":
            grant_user_codes(user, "useAgent", group_key="catalog_reader", group_name="目录读取者")
        client.credentials(HTTP_AUTHORIZATION=f"Bearer {generate_access_token(user.id, user.userName)}")

    for key, enabled in (("first", True), ("second", True), ("hidden", False)):
        LLMProvider.objects.create(
            provider_key=f"catalog_{key}", display_name=f"供应商 {key}",
            connector_id="openai-compatible", base_url="https://private.example.invalid/v1",
            secret_key="private-secret-reference", enabled=enabled,
            model_catalog=[
                {"name": "shared", "display_name": "共享模型", "enabled": True},
                {"name": "disabled-model", "enabled": False},
            ],
        )

    response = client.get("/api/agent/models")
    if identity in {"denied", "anonymous"}:
        assert response.status_code in {401, 403}
        assert "供应商 first" not in response.content.decode()
        return

    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == 1
    entries = [item for item in payload["data"]["models"] if item["provider_key"].startswith("catalog_")]
    assert {item["selection_key"] for item in entries} == {"catalog_first::shared", "catalog_second::shared"}
    assert {item["provider_display_name"] for item in entries} == {"供应商 first", "供应商 second"}
    assert all(set(item).isdisjoint({"base_url", "secret_key", "api_key"}) for item in entries)
    raw = response.content.decode()
    assert "private.example.invalid" not in raw
    assert "private-secret-reference" not in raw
