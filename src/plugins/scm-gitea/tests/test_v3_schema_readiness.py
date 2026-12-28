"""scm-gitea 插件 V3 schema 就绪测试：模型定义、迁移字段与约束替换。"""

from __future__ import annotations

import ast
import copy
import uuid
from pathlib import Path

import pytest


def _assignment_value(path: Path, name: str):
    """从迁移文件中按变量名提取字面量赋值。"""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in tree.body:
        if not isinstance(node, ast.Assign):
            continue
        if any(isinstance(target, ast.Name) and target.id == name for target in node.targets):
            return ast.literal_eval(node.value)
    raise AssertionError(f"迁移文件缺少 {name}")


def test_scm_persisted_models_all_support_v3_idempotency_and_optimistic_concurrency():
    """验证所有持久化模型支持 V3 幂等键与乐观并发版本。"""
    from backend.model_definitions import DATABASE_MODELS_BY_NAME

    expected = {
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
    }

    assert set(DATABASE_MODELS_BY_NAME) >= expected
    for model_name in expected:
        fields = DATABASE_MODELS_BY_NAME[model_name]["fields"]
        assert fields["version"]["type"] in {"int", "bigint"}
        assert fields["idempotency_key"]["type"] == "str"
        assert fields["idempotency_key"].get("unique") is True


def test_scm_v3_schema_readiness_migration_exactly_persists_the_new_fields():
    """验证 V3 schema 就绪迁移精确持久化新增字段。"""
    from src.apps.plugin.core.migrations import (
        _safe_model_state,
        build_model_migration_operations,
        latest_model_state,
    )
    from backend.model_definitions import DATABASE_MODELS

    plugin_dir = Path(__file__).resolve().parents[1]
    migration_dir = plugin_dir / "backend" / "plugin_migrations"
    migrations = sorted(migration_dir.glob("0009_auto_*.py"))
    assert len(migrations) == 1

    migration = migrations[0]
    previous_migration = sorted(migration_dir.glob("0008_auto_*.py"))
    assert len(previous_migration) == 1
    assert _assignment_value(migration, "DEPENDENCIES") == [previous_migration[0].stem]

    expected_fields = {
        ("GiteaCredentialGrant", "idempotency_key"),
        ("GiteaCredentialGrant", "version"),
        ("GiteaDesiredMembership", "idempotency_key"),
        ("GiteaDesiredMembership", "version"),
        ("GiteaMembershipOutbox", "version"),
        ("GiteaOAuthAuthorizationState", "idempotency_key"),
        ("GiteaOAuthAuthorizationState", "version"),
        ("GiteaOAuthUserGrant", "idempotency_key"),
        ("GiteaObjectMapping", "idempotency_key"),
        ("GiteaProviderBootstrap", "version"),
        ("GiteaRepositoryBinding", "idempotency_key"),
        ("GiteaRepositoryBinding", "version"),
        ("GiteaSsoAssertion", "idempotency_key"),
        ("GiteaSsoAssertion", "version"),
        ("GiteaSsoTicketNonce", "idempotency_key"),
        ("GiteaSsoTicketNonce", "version"),
        ("GiteaTeamMapping", "idempotency_key"),
        ("GiteaTeamMapping", "version"),
        ("GiteaUserMapping", "idempotency_key"),
        ("GiteaUserMapping", "version"),
        ("GiteaWebhookDelivery", "idempotency_key"),
        ("GiteaWebhookDelivery", "version"),
    }
    operations = _assignment_value(migration, "OPERATIONS")
    assert {
        (operation["model"], operation["field"])
        for operation in operations
        if operation["operation"] == "add_field"
    } == expected_fields
    assert len(operations) == len(expected_fields)
    assert build_model_migration_operations(
        latest_model_state(plugin_dir),
        _safe_model_state(DATABASE_MODELS),
    ) == []
    removed_storage_models = _assignment_value(next(migration_dir.glob("0019_auto_*.py")), "OPERATIONS")
    assert {item["operation"] for item in removed_storage_models} == {"delete_model"}
    assert {item["model"] for item in removed_storage_models} == {
        "GiteaStorageScan",
        "GiteaStorageUsageFact",
        "GiteaProjectStorageState",
        "GiteaStorageGovernanceTask",
    }


def test_deploy_key_consumer_migration_declares_constraint_replacement():
    """验证部署密钥消费者迁移声明约束替换。"""
    plugin_dir = Path(__file__).resolve().parents[1]
    migration = plugin_dir / "backend" / "plugin_migrations" / "0018_auto_20260729_150244.py"
    operations = _assignment_value(migration, "OPERATIONS")

    assert {
        (item["operation"], item["model"])
        for item in operations
    } >= {
        ("add_field", "GiteaDeployKeyBinding"),
        ("alter_constraints", "GiteaDeployKeyBinding"),
    }


@pytest.mark.django_db(transaction=True)
def test_deploy_key_consumer_schema_replaces_legacy_repository_unique_constraint():
    """验证部署密钥消费者 schema 替换遗留的仓库唯一约束。"""
    from django.db import connection

    from src.apps.plugin.core.database import (
        _create_dynamic_model,
        ensure_model_table,
        normalize_database_models,
    )

    plugin_dir = Path(__file__).resolve().parents[1]
    migration_dir = plugin_dir / "backend" / "plugin_migrations"
    previous_state = _assignment_value(
        migration_dir / "0017_auto_20260728_212258.py",
        "PLUGIN_MODEL_STATE",
    )
    current_state = _assignment_value(
        migration_dir / "0018_auto_20260729_150244.py",
        "PLUGIN_MODEL_STATE",
    )
    previous = copy.deepcopy(next(
        item for item in previous_state if item["name"] == "GiteaDeployKeyBinding"
    ))
    current = copy.deepcopy(next(
        item for item in current_state if item["name"] == "GiteaDeployKeyBinding"
    ))
    previous["name"] = "HistoricalGiteaDeployKeyBinding"
    current["name"] = "CurrentGiteaDeployKeyBinding"
    previous["indexes"] = []
    current["indexes"] = []
    probe_plugin_id = f"scm_schema_{uuid.uuid4().hex[:8]}"
    historical_model = _create_dynamic_model(
        probe_plugin_id,
        normalize_database_models([previous])[0],
    )
    migrated_model = None
    repository_id = uuid.uuid4()
    common = {
        "owner_plugin_id": "training-workspace",
        "project_id": uuid.uuid4(),
        "code_repository_id": repository_id,
        "organization_name": "sm-p-schema",
        "repository_name": "schema-probe",
    }

    try:
        ensure_model_table(historical_model)
        historical_model.objects.create(**common, gitea_repository_id=900)
        migrated_model = _create_dynamic_model(
            probe_plugin_id,
            normalize_database_models([current])[0],
        )

        ensure_model_table(migrated_model)
        migrated_model.objects.create(
            **common,
            consumer_resource_id=uuid.uuid4(),
            purpose="interactive_git",
            gitea_repository_id=901,
        )
        migrated_model.objects.create(
            **common,
            consumer_resource_id=uuid.uuid4(),
            purpose="training_snapshot",
            gitea_repository_id=902,
        )

        assert migrated_model.objects.filter(
            code_repository_id=repository_id
        ).count() == 3
    finally:
        model = migrated_model or historical_model
        with connection.schema_editor() as schema_editor:
            schema_editor.delete_model(model)
