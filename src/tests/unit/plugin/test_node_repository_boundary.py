"""伴生节点仓只承载通用插件运行时的边界测试。"""
from __future__ import annotations

from pathlib import Path

from src.apps.plugin.core.boundary_policy import find_committed_node_plugin_source_violations


def test_committed_node_plugin_sources_are_rejected(tmp_path: Path) -> None:
    """具体节点插件源码必须归属 Panel 插件包，不能提交到节点仓。"""
    violations = find_committed_node_plugin_source_violations(
        tmp_path,
        tracked_files=(
            "plugins/sample-runtime/plugin.json",
            "plugins/sample-runtime/handler.py",
            "plugins/.gitkeep",
        ),
    )

    assert {item.path for item in violations} == {
        "plugins/sample-runtime/plugin.json",
        "plugins/sample-runtime/handler.py",
    }


def test_runtime_marker_files_are_allowed(tmp_path: Path) -> None:
    """节点仓可以保留空运行时目录标记，但不能保留插件实现。"""
    assert find_committed_node_plugin_source_violations(
        tmp_path,
        tracked_files=("plugins/.gitkeep",),
    ) == ()
