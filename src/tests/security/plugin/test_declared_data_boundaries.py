from __future__ import annotations

from pathlib import Path

import pytest
import yaml


REPOSITORY_ROOT = Path(__file__).resolve().parents[3]
FORBIDDEN_SURFACES = (
    "src.plugin_sdk.database.transaction",
    "src.plugin_sdk.database.expressions",
    "src.plugin_sdk.database.functions",
    "src.plugin_sdk.database.registry",
    ".objects.",
    "get_database(",
    "context.models",
    "db_query_sql(",
    "db_execute_sql(",
)


def _declared_data_plugin_ids() -> tuple[str, ...]:
    plugin_ids: list[str] = []
    for manifest_path in sorted((REPOSITORY_ROOT / "plugins").rglob("plugin.yaml")):
        manifest = yaml.safe_load(manifest_path.read_text(encoding="utf-8")) or {}
        if not isinstance(manifest, dict):
            continue
        if manifest.get("test_placement") != "plugin_only":
            continue
        hooks_path = manifest_path.parent / "backend" / "hooks.py"
        hooks_source = (
            hooks_path.read_text(encoding="utf-8")
            if hooks_path.is_file()
            else ""
        )
        if not manifest.get("database_models") and "@model(" not in hooks_source:
            continue
        plugin_ids.append(str(manifest.get("id") or manifest_path.parent.name))
    return tuple(plugin_ids)


def _legacy_hits(plugin_id: str) -> tuple[str, ...]:
    backend_root = REPOSITORY_ROOT / "plugins" / plugin_id / "backend"
    hits: list[str] = []
    for path in sorted(backend_root.rglob("*.py")):
        source = path.read_text(encoding="utf-8")
        for surface in FORBIDDEN_SURFACES:
            if surface in source:
                hits.append(f"{path.relative_to(REPOSITORY_ROOT)}: {surface}")
    return tuple(hits)


@pytest.mark.parametrize("plugin_id", _declared_data_plugin_ids())
def test_declared_data_backends_have_no_orm_escape_hatch(plugin_id: str):
    assert _legacy_hits(plugin_id) == ()
