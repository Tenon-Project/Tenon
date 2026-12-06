"""插件文档目录发布边界的通用契约测试。"""

from __future__ import annotations

from pathlib import Path

from src.apps.plugin.core.boundary_policy import find_plugin_help_documentation_violations


def _write_plugin(root: Path, *, extra_file: tuple[str, str] | None = None) -> None:
    """创建不含任何具体业务领域的示例插件文档目录。"""

    plugin_dir = root / "plugins" / "sample-docs"
    docs_dir = plugin_dir / "docs" / "help"
    docs_dir.mkdir(parents=True)
    (plugin_dir / "plugin.yaml").write_text(
        """id: sample-docs
docs:
  directory: docs/help
  group:
    id: sample-docs
    title: Sample Docs
""",
        encoding="utf-8",
    )
    (docs_dir / "README.md").write_text("# Sample\n\nSafe documentation.\n", encoding="utf-8")
    if extra_file is not None:
        relative_path, content = extra_file
        target = docs_dir / relative_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")


def test_boundary_scans_declared_docs_for_every_plugin_directory(tmp_path: Path) -> None:
    """边界检查不能只扫描数据库中当前启用的插件。"""

    _write_plugin(tmp_path, extra_file=("custom.js", "alert(1)"))

    violations = find_plugin_help_documentation_violations(tmp_path)

    assert len(violations) == 1
    assert violations[0].plugin_id == "sample-docs"
    assert violations[0].path == "plugins/sample-docs/plugin.yaml"
    assert "禁止自定义脚本" in violations[0].token


def test_boundary_accepts_safe_markdown_directory(tmp_path: Path) -> None:
    """符合契约的 Markdown 目录不应产生发布阻断项。"""

    _write_plugin(tmp_path)

    assert find_plugin_help_documentation_violations(tmp_path) == ()
