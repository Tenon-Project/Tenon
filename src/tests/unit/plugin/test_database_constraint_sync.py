"""数据库唯一约束同步的存在性判定测试。"""
from django.db import models

from src.apps.plugin.core.database import _constraint_is_present


def test_unique_constraint_sync_accepts_postgres_truncated_constraint_name():
    """PostgreSQL 截断后的约束名仍能与声明约束匹配。"""
    constraint = models.UniqueConstraint(
        fields=("name", "version"),
        name="plugin_workspace_fixture_runtime_template_release_version_unique_1",
    )
    existing_constraints = {
        "plugin_workspace_fixture_runtime_template_release_version_uni": {
            "columns": ["name", "version"],
            "unique": True,
            "index": False,
        }
    }

    assert _constraint_is_present(existing_constraints, constraint) is True


def test_unique_constraint_sync_does_not_match_different_column_order_or_partial_constraint():
    """列顺序不同或带条件的约束不得误判为已存在。"""
    existing_constraints = {
        "truncated": {
            "columns": ["version", "name"],
            "unique": True,
            "index": False,
        }
    }
    unconditioned = models.UniqueConstraint(
        fields=("name", "version"),
        name="a_very_long_unconditioned_unique_constraint_name",
    )
    conditional = models.UniqueConstraint(
        fields=("version", "name"),
        condition=models.Q(active=True),
        name="a_very_long_conditional_unique_constraint_name",
    )

    assert _constraint_is_present(existing_constraints, unconditioned) is False
    assert _constraint_is_present(existing_constraints, conditional) is False


def test_unique_constraint_sync_rejects_same_name_with_stale_columns():
    """同名但列集合已过期的约束不得视为已同步。"""
    constraint = models.UniqueConstraint(
        fields=("owner_plugin_id", "repository_id", "consumer_id", "purpose"),
        name="plugin_scm_deploy_key_uniq_1",
    )
    existing_constraints = {
        "plugin_scm_deploy_key_uniq_1": {
            "columns": ["repository_id"],
            "unique": True,
            "index": False,
        }
    }

    assert _constraint_is_present(existing_constraints, constraint) is False
