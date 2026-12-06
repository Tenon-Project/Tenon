"""插件 Markdown 帮助目录的安全边界测试。"""

from __future__ import annotations

from pathlib import Path

import pytest

from src.apps.core.help.docs_directory import DocsDirectoryConfig, load_docs_directory


def _config(root: Path) -> DocsDirectoryConfig:
    """构造中性示例插件的文档扫描配置。"""

    return DocsDirectoryConfig(
        owner_kind="plugin",
        owner_id="sample-docs",
        group_id="sample-docs",
        root_dir=root,
        group_titles={"default": "Sample Docs"},
    )


@pytest.mark.parametrize("markdown", [
    "# Docs\n\n![x](/absolute/image.png)\n",
    "# Docs\n\n![x](https://tracker.example/image.png)\n",
    "# Docs\n\n![x](//tracker.example/image.png)\n",
    "# Docs\n\n<a onclick=\"alert(1)\">x</a>\n",
    "# Docs\n\n[run](javascript:alert(1))\n",
])
def test_active_or_uncontrolled_content_is_rejected(tmp_path: Path, markdown: str) -> None:
    """文档不能发起隐式网络请求或注入活动内容。"""

    docs = tmp_path / "docs"
    docs.mkdir()
    (docs / "README.md").write_text(markdown, encoding="utf-8")

    with pytest.raises(ValueError):
        load_docs_directory(_config(docs))


def test_symlinked_asset_is_rejected(tmp_path: Path) -> None:
    """资源符号链接不能把读取范围扩展到文档目录外。"""

    docs = tmp_path / "docs"
    docs.mkdir()
    outside = tmp_path / "outside.png"
    outside.write_bytes(b"png")
    (docs / "linked.png").symlink_to(outside)
    (docs / "README.md").write_text("# Docs\n\n![x](linked.png)\n", encoding="utf-8")

    with pytest.raises(ValueError, match="符号链接"):
        load_docs_directory(_config(docs))
