"""scm-gitea 插件清单、模型定义、API 契约与迁移链测试。"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import yaml


PLUGIN_ROOT = Path(__file__).resolve().parents[1]


def test_manifest_declares_private_gitea_egress_and_secret_permissions():
    """验证清单声明私有 Gitea 出口与 Secret 权限，且不声明数据库直连。"""
    manifest = yaml.safe_load((PLUGIN_ROOT / "plugin.yaml").read_text(encoding="utf-8"))

    assert manifest["id"] == "scm-gitea"
    assert manifest["api_version"] == 2
    assert manifest["sdk_version"] == "^3.0"
    assert manifest["test_placement"] == "plugin_only"
    permissions = {item["permission"] for item in manifest["permissions"]}
    assert {
        "network.access",
        "plugin.api",
        "plugin.secret.read",
        "plugin.secret.write",
        "audit.define",
        "audit.write",
    } <= permissions
    assert "database.read" not in permissions
    assert "database.write" not in permissions
    assert "database_access" not in manifest
    assert "cache_keys" not in manifest
    assert len(manifest["database_models"]) == 19

    egress = manifest["network"]["egress"]
    assert egress == [
        {
            "name": "gitea_api",
            "schemes": ["http"],
            "hosts": ["gitea", "localhost", "127.0.0.1"],
            "ports": [3000, 33000],
            "methods": ["GET", "POST", "PATCH", "PUT", "DELETE"],
            "timeout_seconds": 15,
            "max_response_bytes": 1048576,
            "allow_private_network": True,
            "purpose": {
                "zh-CN": "访问 Compose backend 内的 Gitea 管理 API（生产 gitea:3000；本地开发 127.0.0.1:33000）",
                "en": "Access the Compose-backend Gitea API in production or the exact loopback development endpoint",
            },
        },
        {
            "name": "gitea_oauth_token",
            "schemes": ["http"],
            "hosts": ["gitea"],
            "ports": [3000],
            "methods": ["POST"],
            "timeout_seconds": 15,
            "max_response_bytes": 65536,
            "allow_private_network": True,
            "purpose": {
                "zh-CN": "仅访问 Gitea OAuth access-token 端点",
                "en": "Access only the Gitea OAuth access-token endpoint",
            },
        },
    ]


def test_backend_passes_plugin_sandbox_code_scan():
    """验证 backend 代码通过插件沙箱静态扫描。"""
    from src.apps.plugin.core.sandbox import PluginSandbox
    from src.apps.plugin.permissions import get_manifest_permission_names

    manifest = yaml.safe_load((PLUGIN_ROOT / "plugin.yaml").read_text(encoding="utf-8"))
    permissions = get_manifest_permission_names(manifest)

    assert PluginSandbox().validate_plugin_code(str(PLUGIN_ROOT), permissions) == []


def test_model_definitions_cover_stable_mappings_outbox_and_replay_ledger():
    """验证模型定义覆盖稳定映射、outbox 与重放台账及其关键约束。"""
    from backend.model_definitions import DATABASE_MODELS_BY_NAME

    assert {
        "GiteaUserMapping",
        "GiteaObjectMapping",
        "GiteaTeamMapping",
        "GiteaRepositoryBinding",
        "GiteaDesiredMembership",
        "GiteaMembershipOutbox",
        "GiteaWebhookDelivery",
        "GiteaCredentialGrant",
        "GiteaOAuthUserGrant",
        "GiteaOAuthAuthorizationState",
        "GiteaSsoTicketNonce",
        "GiteaSsoAssertion",
        "GiteaSsoRevocationWatermark",
        "GiteaProviderBootstrap",
    } <= set(DATABASE_MODELS_BY_NAME)

    outbox = DATABASE_MODELS_BY_NAME["GiteaMembershipOutbox"]
    assert outbox["fields"]["username"]["max_length"] == 40
    assert outbox["fields"]["membership_version"]["type"] == "bigint"

    desired = DATABASE_MODELS_BY_NAME["GiteaDesiredMembership"]
    assert ["project_id", "user_id"] in desired["unique_together"]

    delivery = DATABASE_MODELS_BY_NAME["GiteaWebhookDelivery"]
    assert delivery["fields"]["delivery_id"]["unique"] is True
    assert delivery["fields"]["payload_sha256"]["max_length"] == 64
    assert "timestamp" not in delivery["fields"]

    object_mapping = DATABASE_MODELS_BY_NAME["GiteaObjectMapping"]
    assert object_mapping["fields"]["owner_plugin_id"]["index"] is True
    assert ["object_type", "local_object_id"] in object_mapping["unique_together"]
    assert ["object_type", "gitea_object_id"] in object_mapping["unique_together"]

    repository = DATABASE_MODELS_BY_NAME["GiteaRepositoryBinding"]
    assert repository["fields"]["owner_plugin_id"]["index"] is True
    assert {
        "fields": ["owner_plugin_id", "project_id"],
        "name": "scm_repo_owner_project_idx",
    } in repository["indexes"]

    oauth_grant = DATABASE_MODELS_BY_NAME["GiteaOAuthUserGrant"]
    assert oauth_grant["fields"]["user_id"]["unique"] is True
    assert oauth_grant["fields"]["refresh_secret_ref"]["max_length"] == 500
    assert oauth_grant["fields"]["version"]["type"] == "bigint"
    assert "refresh_token" not in oauth_grant["fields"]

    oauth_state = DATABASE_MODELS_BY_NAME["GiteaOAuthAuthorizationState"]
    assert oauth_state["fields"]["state_hash"]["unique"] is True
    assert oauth_state["fields"]["code_verifier_secret_ref"]["max_length"] == 500
    assert "state" not in oauth_state["fields"]
    assert "code_verifier" not in oauth_state["fields"]

    bootstrap = DATABASE_MODELS_BY_NAME["GiteaProviderBootstrap"]
    assert bootstrap["fields"]["provider_key"]["unique"] is True
    assert bootstrap["fields"]["provider_key"]["default"] == "default"
    assert bootstrap["fields"]["idempotency_key"]["unique"] is True
    assert bootstrap["fields"]["bootstrap_password_secret_ref"]["blank"] is True
    assert bootstrap["fields"]["bootstrap_token_id"]["null"] is True
    assert bootstrap["fields"]["bootstrap_token_name"]["max_length"] == 100
    assert bootstrap["fields"]["service_token_id"]["null"] is True
    assert bootstrap["fields"]["service_token_secret_ref"]["max_length"] == 500
    assert "bootstrap_token" not in bootstrap["fields"]
    assert "service_token" not in bootstrap["fields"]

def test_plugin_api_contract_records_public_operations():
    """验证 plugin API 契约记录公开操作与入站路由。"""
    contract = json.loads(
        (PLUGIN_ROOT / "contracts/plugin-api/scm-gitea.schema.json").read_text(
            encoding="utf-8"
        )
    )

    assert contract["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert set(contract["operations"]) == {
        "scm.repository.create",
        "scm.repository.get",
        "scm.repository.list",
        "scm.repository.archive",
        "scm.credential.issue",
        "scm.credential.revoke",
    }
    assert contract["inbound_routes"][0] == {
        "path": "webhooks/repository",
        "method": "POST",
        "authentication": "signed_webhook",
        "max_body_bytes": 1048576,
    }
    assert {item["path"] for item in contract["inbound_routes"]} == {
        "webhooks/repository",
        "sso-ticket",
        "sso/rotate-secret",
        "sso/exchange",
        "sso/auth",
        "sso/logout",
        "oauth/application",
        "oauth/authorize",
        "oauth/callback",
        "provider/bootstrap",
    }


def test_manifest_declares_bounded_signed_repository_webhook_route():
    """验证清单声明有界的签名仓库 Webhook 路由及各路由权限。"""
    manifest = yaml.safe_load((PLUGIN_ROOT / "plugin.yaml").read_text(encoding="utf-8"))
    from backend import hooks
    from src.plugin_sdk.hook_registry import HookRegistry

    hook_manifest = HookRegistry.to_manifest_dict(HookRegistry.collect(hooks))
    route = next(item for item in hook_manifest["api_routes"] if item["path"] == "webhooks/repository")

    assert route["methods"] == ["POST"]
    assert route["authentication"] == "signed_webhook"
    assert route["max_body_bytes"] == 1024 * 1024
    assert callable(route["webhook_verifier"])
    assert "required_permission" not in route
    permissions = {item["permission"] for item in manifest["permissions"]}
    assert "api.route" in permissions
    assert "api.route.signed_webhook" in permissions
    assert "frontend.page" in permissions

    routes = {item["path"]: item for item in hook_manifest["api_routes"]}
    assert routes["sso-ticket"]["required_permission"] == "authenticated"
    assert routes["sso/rotate-secret"]["required_permission"] == "plugin.scm-gitea.admin"
    assert routes["sso/exchange"]["required_permission"] == "allowAny"
    assert routes["sso/auth"]["required_permission"] == "allowAny"
    assert routes["sso/logout"]["required_permission"] == "allowAny"

    pages = {
        item["name"]: item
        for item in hook_manifest["frontend"]
        if item["type"] == "page"
    }
    launcher = pages["GiteaLauncher"]
    assert launcher["entry"] == "GiteaLauncher.vue"
    assert launcher["route"] == "/plugins/scm-gitea"
    assert not launcher.get("menu_title")
    assert not launcher.get("menu_title_key")
    assert launcher["required_permission"] == "authenticated"


def test_manifest_declares_user_services_for_sso():
    """验证清单为 SSO 声明用户服务及其用途。"""
    manifest = yaml.safe_load((PLUGIN_ROOT / "plugin.yaml").read_text(encoding="utf-8"))

    assert manifest["system_services"]["users"] == [
        {
            "operation": "summaries.read",
            "purpose": {
                "zh-CN": "为 Gitea SSO 生成当前用户的稳定摘要",
                "en": "Resolve the current user's stable summary for Gitea SSO",
            },
        },
        {
            "operation": "account_status.read",
            "purpose": {
                "zh-CN": "在网关子请求及后台成员同步中核对目标账号状态",
                "en": "Validate target account status for gateway subrequests and background membership synchronization",
            },
        },
    ]


def test_owner_binding_migration_is_generated_and_chained():
    """验证归属绑定迁移已生成且依赖链完整。"""
    migration_path = (
        PLUGIN_ROOT
        / "backend/plugin_migrations/0003_auto_20260712_220117.py"
    )
    spec = importlib.util.spec_from_file_location("scm_gitea_migration_0003", migration_path)
    migration = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(migration)

    assert migration.DEPENDENCIES == ["0002_auto_20260712_210203"]
    assert migration.OPERATIONS == [
        {"operation": "add_field", "model": "GiteaObjectMapping", "field": "owner_plugin_id"},
        {"operation": "add_field", "model": "GiteaRepositoryBinding", "field": "owner_plugin_id"},
        {"operation": "alter_indexes", "model": "GiteaRepositoryBinding"},
    ]

    sso_path = PLUGIN_ROOT / "backend/plugin_migrations/0004_auto_20260712_221850.py"
    sso_spec = importlib.util.spec_from_file_location("scm_gitea_migration_0004", sso_path)
    sso_migration = importlib.util.module_from_spec(sso_spec)
    assert sso_spec.loader is not None
    sso_spec.loader.exec_module(sso_migration)
    assert sso_migration.DEPENDENCIES == ["0003_auto_20260712_220117"]
    assert sso_migration.OPERATIONS == [
        {"operation": "create_model", "model": "GiteaSsoAssertion"},
        {"operation": "create_model", "model": "GiteaSsoTicketNonce"},
    ]
