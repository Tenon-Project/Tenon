import ast
import shutil
import uuid
from pathlib import Path

from django.apps import apps
from django.db import connection

from src.apps.plugin.core.database import _create_dynamic_model, ensure_model_table
from src.apps.plugin.core.migrations import generate_plugin_model_migration, latest_model_state


def _snapshot_state(path):
    return next(
        ast.literal_eval(node.value) for node in ast.parse(path.read_text()).body
        if isinstance(node, ast.Assign) and node.targets[0].id == "PLUGIN_MODEL_STATE"
    )


def assert_named_migration_rollback(plugin_path, manifest_models, fields_by_model, last_number, tmp_path):
    plugin = plugin_path.name
    migration_path = plugin_path / "backend" / "plugin_migrations"
    previous = next(migration_path.glob(f"{last_number:04}_*.py"))
    snapshot = max(migration_path.glob("[0-9][0-9][0-9][0-9]_*.py"))
    state = latest_model_state(plugin_path)
    assert state == _snapshot_state(snapshot)
    by_name = {model["name"]: model for model in state}
    previous_state = _snapshot_state(previous)
    previous_by_name = {model["name"]: model for model in previous_state}
    manifest_by_name = {model["name"]: model for model in manifest_models}
    for model_name, names in fields_by_model.items():
        fields = {name: by_name[model_name]["fields"][name] for name in names}
        assert fields == {name: previous_by_name[model_name]["fields"][name] for name in names}
        assert fields == {name: manifest_by_name[model_name]["fields"][name] for name in names}
        assert all(field.get("retain_db_default") is True for field in fields.values())
        probe_id = f"rollback-{uuid.uuid4().hex[:8]}"
        base = {"marker": {"type": "str", "max_length": 32}}
        old = _create_dynamic_model(probe_id, {"name": "Probe", "table": "probe", "fields": base})
        table = connection.ops.quote_name(old._meta.db_table)
        try:
            ensure_model_table(old)
            old.objects.create(marker="before-upgrade")
            apps.all_models[old._meta.app_label].pop(old._meta.model_name, None)
            apps.clear_cache()
            upgraded = _create_dynamic_model(probe_id, {
                "name": "Probe", "table": "probe", "fields": {**base, **fields},
            })
            ensure_model_table(upgraded)
            ensure_model_table(upgraded)
            with connection.cursor() as cursor:
                cursor.execute(f"INSERT INTO {table} (marker) VALUES (%s)", ["after-rollback"])
            assert upgraded.objects.count() == 2
            for row in upgraded.objects.all():
                assert all(getattr(row, name) == field["default"] for name, field in fields.items())
        finally:
            with connection.cursor() as cursor:
                cursor.execute(f"DROP TABLE IF EXISTS {table}")
            apps.all_models[old._meta.app_label].pop(old._meta.model_name, None)
            apps.clear_cache()
    copied = tmp_path / "backend" / "plugin_migrations"
    copied.mkdir(parents=True)
    shutil.copy2(previous, copied / previous.name)
    assert generate_plugin_model_migration(plugin, tmp_path, previous_state) == ""
    state = [*previous_state, {"name": "MigrationProbe", "table": "migration_probe", "fields": {"name": {"type": "str"}}}]
    generated = Path(generate_plugin_model_migration(plugin, tmp_path, state))
    assert generated.name.startswith(f"{last_number + 1:04}_auto_")
    assert f"DEPENDENCIES = {[previous.stem]!r}" in generated.read_text()
