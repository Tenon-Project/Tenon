"""系统与插件 Markdown 文档目录安全测试。"""

from __future__ import annotations

from pathlib import Path

import pytest

from src.apps.core.help.docs_directory import DocsDirectoryConfig, load_docs_directory
from src.apps.core.help.contracts import HelpDocumentSpec, HelpGroupSpec
from src.apps.core.help.registry import HelpRegistry
from src.apps.plugin.core.loader import PluginLoader
from src.apps.plugin.core.help_manifest import normalize_plugin_docs_definitions


def _write_docs(root: Path) -> Path:
    """创建包含 Docsify 导航和图片引用的最小文档目录。"""

    docs = root / "docs"
    locale = docs / "zh-CN"
    (locale / "images").mkdir(parents=True)
    (locale / "_sidebar.md").write_text("- [开始](README.md)\n", encoding="utf-8")
    (locale / "images" / "chart.png").write_bytes(b"\x89PNG\r\n\x1a\n")
    (locale / "README.md").write_text(
        """---
id: sample-start
title: 示例文档
summary: 示例摘要
required_permissions: [plugin.sample.read]
actions:
  - id: open-sample
    kind: navigate
    label: 打开示例
    route: /plugins/sample
---

# 示例文档

这里说明如何开始。

![图表](images/chart.png)
""",
        encoding="utf-8",
    )
    return docs


def test_docs_directory_builds_group_navigation_and_rewrites_assets(tmp_path: Path) -> None:
    """目录扫描应生成分组、导航、权限和受控资源 URL。"""

    docs = _write_docs(tmp_path)
    groups, documents = load_docs_directory(DocsDirectoryConfig(
        owner_kind="plugin",
        owner_id="sample",
        group_id="sample-docs",
        root_dir=docs,
        group_titles={"zh-CN": "示例插件"},
        required_permissions=("plugin.sample.read",),
    ))

    assert groups[0].title == "示例插件"
    assert groups[0].home_document_id == "sample-start"
    assert documents[0].navigation_order == 1
    assert documents[0].asset_paths == ("zh-CN/images/chart.png",)
    assert "/api/help/assets/plugin/sample/zh-CN/images/chart.png" in documents[0].content
    assert documents[0].required_permissions == ("plugin.sample.read",)


def test_docs_directory_ignores_macos_appledouble_companion_files(tmp_path: Path) -> None:
    """macOS 生成的 ``._*`` 伴随文件不是文档，不得中断整次目录加载。

    从 macOS 挂载卷或 tar 打包到 Linux 部署时，每个文件都会多出一份
    AppleDouble 伴随文件；其内容为二进制资源叉，不是 UTF-8 Markdown。
    """

    docs = _write_docs(tmp_path)
    (docs / "zh-CN" / "._README.md").write_bytes(b"\x00\x05\x16\x07\x00\x02\x00\x00")
    (docs / ".DS_Store").write_bytes(b"\x00\x00\x00\x01Bud1\x00")

    groups, documents = load_docs_directory(DocsDirectoryConfig(
        owner_kind="plugin",
        owner_id="sample",
        group_id="sample-docs",
        root_dir=docs,
        group_titles={"zh-CN": "示例插件"},
        required_permissions=("plugin.sample.read",),
    ))

    assert groups[0].home_document_id == "sample-start"
    assert [document.source_path for document in documents] == ["zh-CN/README.md"]


def test_docs_directory_ignores_macos_metadata_directories(tmp_path: Path) -> None:
    """``.AppleDouble`` 等元数据目录内的文件名正常，只能按路径组件识别。

    只看文件名会漏判：``.AppleDouble/README.md`` 的名字完全合法，但内容是
    资源叉而非文档。
    """

    docs = _write_docs(tmp_path)
    apple_double = docs / "zh-CN" / ".AppleDouble"
    apple_double.mkdir()
    (apple_double / "README.md").write_bytes(b"\x00\x05\x16\x07\x00\x02")
    trashes = docs / ".Trashes"
    trashes.mkdir()
    (trashes / "leftover.md").write_text("# 回收站\n", encoding="utf-8")

    groups, documents = load_docs_directory(DocsDirectoryConfig(
        owner_kind="plugin",
        owner_id="sample",
        group_id="sample-docs",
        root_dir=docs,
        group_titles={"zh-CN": "示例插件"},
        required_permissions=("plugin.sample.read",),
    ))

    assert groups[0].home_document_id == "sample-start"
    assert [document.source_path for document in documents] == ["zh-CN/README.md"]


def test_docs_directory_still_rejects_custom_scripts(tmp_path: Path) -> None:
    """忽略元数据不等于放宽脚本禁令，文档目录里的脚本仍必须被拒绝。"""

    docs = _write_docs(tmp_path)
    (docs / "zh-CN" / "evil.js").write_text("alert(1)", encoding="utf-8")

    with pytest.raises(ValueError, match="禁止自定义脚本"):
        load_docs_directory(DocsDirectoryConfig(
            owner_kind="plugin",
            owner_id="sample",
            group_id="sample-docs",
            root_dir=docs,
            group_titles={"zh-CN": "示例插件"},
        ))


def test_help_registry_filters_documents_actions_and_assets_by_permission(tmp_path: Path) -> None:
    """无权限用户不能搜索文档、读取动作或访问文档资源。"""

    groups, documents = load_docs_directory(DocsDirectoryConfig(
        owner_kind="plugin",
        owner_id="sample",
        group_id="sample-docs",
        root_dir=_write_docs(tmp_path),
        group_titles={"zh-CN": "示例插件"},
        required_permissions=("plugin.sample.read",),
    ))
    registry = HelpRegistry()
    registry.register_bundle("plugin", "sample", groups, documents)

    assert registry.search("如何开始", permissions=()) == ()
    results = registry.search("如何开始", permissions=("plugin.sample.read",))
    assert results[0].document.document_id == "sample-start"
    assert results[0].actions[0].kind == "navigate"
    assert registry.can_access_asset(
        "plugin",
        "sample",
        "zh-CN/images/chart.png",
        permissions=("plugin.sample.read",),
    ) is True
    assert registry.can_access_asset("plugin", "sample", "zh-CN/images/chart.png", permissions=()) is False


def test_help_registry_unregisters_owner_documents_groups_and_assets(tmp_path: Path) -> None:
    """插件禁用或卸载后不能继续读取分组、文档或资源。"""

    groups, documents = load_docs_directory(DocsDirectoryConfig(
        owner_kind="plugin",
        owner_id="sample",
        group_id="sample-docs",
        root_dir=_write_docs(tmp_path),
        group_titles={"zh-CN": "示例插件"},
        required_permissions=("plugin.sample.read",),
    ))
    registry = HelpRegistry()
    registry.register_bundle("plugin", "sample", groups, documents)

    registry.unregister_owner("plugin", "sample")

    assert registry.has_owner("plugin", "sample") is False
    assert registry.list_groups(permissions=("plugin.sample.read",)) == ()
    assert registry.list_documents(permissions=("plugin.sample.read",)) == ()
    assert registry.can_access_asset(
        "plugin",
        "sample",
        "zh-CN/images/chart.png",
        permissions=("plugin.sample.read",),
    ) is False


def test_help_search_returns_only_best_language_variant() -> None:
    """同一文档的多语言版本不能在一次搜索中重复展示。"""

    registry = HelpRegistry()
    groups = (
        HelpGroupSpec("sample", "plugin", "sample", "zh-CN", "示例"),
        HelpGroupSpec("sample", "plugin", "sample", "en-US", "Sample"),
    )
    documents = (
        HelpDocumentSpec(
            "start", "sample", "plugin", "sample", "zh-CN",
            "Sample 中文", "Sample 摘要", "Sample content 中文",
        ),
        HelpDocumentSpec(
            "start", "sample", "plugin", "sample", "en-US",
            "Sample Guide", "Sample summary", "Sample content in English",
        ),
    )
    registry.register_bundle("plugin", "sample", groups, documents)

    results = registry.search("Sample", language="en-US")

    assert len(results) == 1
    assert results[0].document.language == "en-US"


def test_docs_directory_rejects_path_traversal(tmp_path: Path) -> None:
    """Markdown 相对资源不得越过已声明文档根目录。"""

    docs = tmp_path / "docs"
    docs.mkdir()
    (tmp_path / "outside.png").write_bytes(b"png")
    (docs / "README.md").write_text("# 越界\n\n![x](../outside.png)\n", encoding="utf-8")

    with pytest.raises(ValueError, match="越过文档目录"):
        load_docs_directory(DocsDirectoryConfig(
            owner_kind="plugin",
            owner_id="sample",
            group_id="sample",
            root_dir=docs,
            group_titles={"default": "Sample"},
        ))


def test_docs_directory_rejects_custom_javascript_and_active_html(tmp_path: Path) -> None:
    """插件作者不能通过文档目录注入脚本或活动 HTML。"""

    docs = tmp_path / "docs"
    docs.mkdir()
    (docs / "README.md").write_text("# 文档\n", encoding="utf-8")
    (docs / "custom.js").write_text("alert(1)", encoding="utf-8")
    config = DocsDirectoryConfig(
        owner_kind="plugin",
        owner_id="sample",
        group_id="sample",
        root_dir=docs,
        group_titles={"default": "Sample"},
    )
    with pytest.raises(ValueError, match="禁止自定义脚本"):
        load_docs_directory(config)

    (docs / "custom.js").unlink()
    (docs / "README.md").write_text("# 文档\n\n<script>alert(1)</script>\n", encoding="utf-8")
    with pytest.raises(ValueError, match="活动 HTML"):
        load_docs_directory(config)


@pytest.mark.parametrize("destination", [
    "/api/help/assets/plugin/sample/image.png",
    "https://tracker.example/image.png",
    "//tracker.example/image.png",
])
def test_docs_directory_rejects_non_relative_images(tmp_path: Path, destination: str) -> None:
    """插件图片必须来自文档目录内资源，不能绕过受控资源端点。"""

    docs = tmp_path / "docs"
    docs.mkdir()
    (docs / "README.md").write_text(f"# 文档\n\n![x]({destination})\n", encoding="utf-8")

    with pytest.raises(ValueError, match="Markdown"):
        load_docs_directory(DocsDirectoryConfig(
            owner_kind="plugin",
            owner_id="sample",
            group_id="sample",
            root_dir=docs,
            group_titles={"default": "Sample"},
        ))


def test_plugin_manifest_only_accepts_one_docs_directory_and_group_metadata() -> None:
    """插件清单不允许声明脚本、组件或多个帮助目录。"""

    normalized = normalize_plugin_docs_definitions("sample", {
        "directory": "docs/help",
        "group": {"title": {"zh-CN": "示例"}, "icon": "mdi-book", "order": 20},
    })
    assert normalized["directory"] == "docs/help"

    with pytest.raises(ValueError, match="未知字段"):
        normalize_plugin_docs_definitions("sample", {
            "directory": "docs/help",
            "scripts": ["docs.js"],
        })


def test_legacy_help_field_does_not_activate_document_registration() -> None:
    """历史 ``help`` 字段与新的 ``docs`` 目录契约必须完全隔离。"""

    manifest = {
        "id": "sample-plugin",
        "name": "Sample Plugin",
        "version": "1.0.0",
        "api_version": 2,
        "sdk_version": "^3.0",
        "help": {},
    }

    PluginLoader()._validate_manifest(manifest)
    PluginLoader()._validate_manifest(manifest)

    assert manifest["help"] == {}
    assert manifest["docs"] == {}
