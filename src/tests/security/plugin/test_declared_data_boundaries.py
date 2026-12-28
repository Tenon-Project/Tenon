"""声明数据后端的插件不得存在 ORM 逃生舱。

扫描声明 test_placement: plugin_only 且拥有数据模型的插件，
确认其 backend 源码中没有直接访问 ORM、数据库注册表或裸 SQL 的通道。
"""
from __future__ import annotations

from pathlib import Path

import pytest
import yaml


REPOSITORY_ROOT = Path(__file__).resolve().parents[3]
# 禁止出现在插件后端源码中的数据访问面。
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
    """收集声明数据模型且测试随插件归档的插件 id。

    Returns:
        按清单路径排序的插件 id 元组。
    """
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
        # 既没有清单声明也没有 @model 注册的插件不参与本检查。
        if not manifest.get("database_models") and "@model(" not in hooks_source:
            continue
        plugin_ids.append(str(manifest.get("id") or manifest_path.parent.name))
    return tuple(plugin_ids)


def _legacy_hits(plugin_id: str) -> tuple[str, ...]:
    """扫描插件后端源码中命中的禁止数据访问面。

    Args:
        plugin_id: 待检查的插件 id。

    Returns:
        命中项元组，每项形如「相对路径: 命中的访问面」。
    """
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
    """声明数据后端的插件不得残留任何 ORM 或裸 SQL 通道。"""
    assert _legacy_hits(plugin_id) == ()
