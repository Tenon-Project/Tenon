from django.db import models

from src.apps.plugin.core.database import _constraint_is_present


def test_unique_constraint_sync_accepts_postgres_truncated_constraint_name():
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
