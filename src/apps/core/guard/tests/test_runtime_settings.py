"""Guard 运行期设置 API 测试。"""
from __future__ import annotations

import pytest
from rest_framework.test import APIClient

from src.apps.core.guard.services.runtime_settings import (
    load_runtime_settings,
    save_runtime_settings,
)
from src.apps.permission_manager.models import (
    GroupPermissionNode,
    PermissionGroup,
    UserGroupMembership,
)
from src.apps.user_manager.models import User

pytestmark = pytest.mark.django_db


def _super_admin() -> User:
    """创建超级管理员用户。"""
    user = User.objects.create(
        userName="guard-settings-admin",
        password="x",
        passwordSalt="guard-settings-admin",
        disable=False,
    )
    group = PermissionGroup.objects.create(
        key="super_admin",
        name="guard-settings-super",
        weight=1000,
        builtin=True,
    )
    UserGroupMembership.objects.create(user=user, group=group)
    return user


def _api_client(user: User) -> APIClient:
    """返回携带真实 JWT 的客户端。"""
    from src.util.jwtUtils import generate_access_token

    client = APIClient()
    token = generate_access_token(user.id, user.userName)
    client.credentials(HTTP_AUTHORIZATION=f"Bearer {token}")
    return client


def test_load_runtime_settings_returns_defaults() -> None:
    """未配置时返回 Guard 默认值。"""
    values = load_runtime_settings()
    assert values["preset"] == "personal"
    assert values["guard.personal_approval_force_mfa"] is False
    assert values["guard.receipt_ttl_seconds"] == 120
    assert values["guard.shell.danger_command_mode"] == "off"
    assert values["guard.shell.ai_enabled"] is False


def test_save_runtime_settings_normalizes_and_persists() -> None:
    """布尔/浮点/JSON 值按类型落库并可重新读出。"""
    user = _super_admin()
    saved = save_runtime_settings(
        {
            "guard.receipt_ttl_seconds": 300,
            "guard.agent_risk_bump": True,
            "guard.personal_approval_force_mfa": True,
            "guard.shell.ai_threshold": 0.75,
            "guard.approval_backend_by_kind": {"cluster.command.execute": "builtin"},
        },
        user_id=user.id,
    )
    assert saved["guard.receipt_ttl_seconds"] == 300
    assert saved["guard.agent_risk_bump"] is True
    assert saved["guard.personal_approval_force_mfa"] is True
    assert saved["guard.shell.ai_threshold"] == 0.75
    assert saved["guard.approval_backend_by_kind"] == {
        "cluster.command.execute": "builtin"
    }


def test_save_runtime_settings_rejects_unknown_and_out_of_range() -> None:
    """未声明键与越界值必须拒绝。"""
    user = _super_admin()
    with pytest.raises(ValueError, match="不允许修改"):
        save_runtime_settings({"guard.unknown": 1}, user_id=user.id)
    with pytest.raises(ValueError, match="不能小于"):
        save_runtime_settings({"guard.receipt_ttl_seconds": 1}, user_id=user.id)
    with pytest.raises(ValueError, match="取值非法"):
        save_runtime_settings({"guard.shell.danger_command_mode": "blocked"}, user_id=user.id)


def test_runtime_settings_api_get_and_put(monkeypatch: pytest.MonkeyPatch) -> None:
    """未授权拒绝，管理员在二次验证后可读取并更新设置。"""
    monkeypatch.setattr(
        "src.apps.auth.services.two_factor.verify_two_factor_for_request",
        lambda *args, **kwargs: True,
    )
    user = _super_admin()
    client = _api_client(user)

    response = client.get("/api/guard/settings")
    assert response.status_code == 200
    assert response.json()["data"]["receipt_ttl_seconds"] == 120
    assert response.json()["data"]["personal_approval_force_mfa"] is False

    response = client.put(
        "/api/guard/settings",
        {
            "receipt_ttl_seconds": 240,
            "personal_approval_force_mfa": True,
            "shell_danger_command_mode": "warn",
            "step_up_code": "123456",
            "step_up_method": "totp",
        },
        format="json",
    )
    assert response.status_code == 200
    assert response.json()["data"]["receipt_ttl_seconds"] == 240
    assert response.json()["data"]["personal_approval_force_mfa"] is True
    assert response.json()["data"]["shell_danger_command_mode"] == "warn"

    missing_step_up = client.put(
        "/api/guard/settings",
        {"personal_approval_force_mfa": False},
        format="json",
    )
    assert missing_step_up.status_code in {400, 403}

    rejected = client.put(
        "/api/guard/settings",
        {"receipt_ttl_seconds": 1},
        format="json",
    )
    assert rejected.status_code == 400


def test_runtime_settings_api_requires_policy_permission() -> None:
    """普通用户不能读取或修改 Guard 设置。"""
    user = User.objects.create(
        userName="guard-settings-user",
        password="x",
        passwordSalt="guard-settings-user",
        disable=False,
    )
    group = PermissionGroup.objects.create(
        key="guard-settings-user-group",
        name="guard-settings-user-group",
        weight=100,
        builtin=False,
    )
    GroupPermissionNode.objects.create(group=group, node="guard.center.access", value=True)
    UserGroupMembership.objects.create(user=user, group=group)

    response = _api_client(user).get("/api/guard/settings")
    assert response.status_code == 403


def test_center_meta_is_readable_with_center_access() -> None:
    """审批中心元信息对可访问中心但无策略权限的用户开放。"""
    user = User.objects.create(
        userName="guard-center-meta-user",
        password="x",
        passwordSalt="guard-center-meta-user",
        disable=False,
    )
    group = PermissionGroup.objects.create(
        key="guard-center-meta-group",
        name="guard-center-meta-group",
        weight=100,
    )
    GroupPermissionNode.objects.create(
        group=group,
        node="guard.center.access",
        context_hash="global",
        value=True,
    )
    UserGroupMembership.objects.create(user=user, group=group)
    response = _api_client(user).get("/api/guard/center-meta")
    assert response.status_code == 200
    assert response.json()["data"]["preset"] == "personal"


def test_center_meta_requires_center_permission() -> None:
    """无审批中心访问权限的用户不能读取中心元信息。"""
    user = User.objects.create(
        userName="guard-center-meta-denied",
        password="x",
        passwordSalt="guard-center-meta-denied",
        disable=False,
    )
    response = _api_client(user).get("/api/guard/center-meta")
    assert response.status_code == 403


def test_policies_api_lists_kinds_and_saves_scope_override() -> None:
    """策略 API 返回可编辑类型，并按类型×风险×范围保存覆盖。"""
    user = _super_admin()
    client = _api_client(user)

    listed = client.get("/api/guard/policies")
    assert listed.status_code == 200
    data = listed.json()["data"]
    kind_ids = {item["id"] for item in data["kinds"]}
    assert "cluster.group_task.schedule" in kind_ids
    assert "agent.tool.call" in kind_ids

    policy = {
        "outcome": "approval",
        "confirm_strength": "click",
        "step_up_required": False,
        "cooldown_seconds": 0,
        "stages": [
            {
                "sources": [{"kind": "permission", "value": "guard.review"}],
                "quorum": "n",
                "required": 1,
            }
        ],
        "degrade": "full",
        "break_glass": True,
        "grantable": False,
        "allow_self_approval": False,
        "transfer": "readonly_ok",
    }
    saved = client.put(
        "/api/guard/policies",
        {
            "kind_id": "agent.tool.call",
            "risk": 4,
            "scope": {"kind": "system", "id": "agent"},
            "policy": policy,
        },
        format="json",
    )
    assert saved.status_code == 200
    assert saved.json()["data"]["kind_id"] == "agent.tool.call"

    refreshed = client.get("/api/guard/policies").json()["data"]["items"]
    row = next(
        item
        for item in refreshed
        if item["kind_id"] == "agent.tool.call"
        and item["risk"] == 4
        and item["scope_kind"] == "system"
        and item["scope_id"] == "agent"
    )
    assert row["policy"]["outcome"] == "approval"
    assert row["version"] >= 1
