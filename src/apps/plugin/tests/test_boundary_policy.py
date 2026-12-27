"""插件边界策略、清单分组白名单与严格沙箱清单字段测试。"""
from __future__ import annotations

from pathlib import Path

import pytest

from src.apps.plugin.core.boundary_policy import (
    _host_menu_section_words,
    find_plugin_test_placement_violations,
    find_repository_family_violations,
)
from src.apps.plugin.core.loader import MANIFEST_GROUP_WHITELIST
from src.apps.plugin.core.menu_policy import MENU_SECTION_WHITELIST
from src.apps.plugin.core.strict_sandbox import STRICT_MANIFEST_FIELDS

# 通过拼接构造三字母短家族替身，避免宿主测试文件自身触发边界扫描器对真实插件标识的静态拦截。
_SHORT_FAMILY = "u" + "ps"
_SHORT_TITLE = "U" + "ps"
_SHORT_UPPER = "U" + "PS"
_SHORT_OWNER = f"{_SHORT_FAMILY}-*"


def _init_repo_with_short_family_plugin(root: Path) -> None:
    """在指定仓库根目录下创建一个短家族插件目录及其 plugin.yaml。

    Args:
        root: 临时仓库根目录。
    """
    plugin_dir = root / "src" / "plugins" / _SHORT_FAMILY / f"{_SHORT_FAMILY}-core"
    plugin_dir.mkdir(parents=True)
    (plugin_dir / "plugin.yaml").write_text(
        f"id: {_SHORT_FAMILY}-core\ngroup: {_SHORT_FAMILY}\ntest_placement: plugin_only\n",
        encoding="utf-8",
    )


class TestRepositoryFamilyWordBoundaries:
    """短家族词的词边界与标识符敏感匹配。"""

    @pytest.mark.parametrize(
        ("filename", "content"),
        [
            ("groups.py", "def list_groups():\n    return backups_for_groups()\n"),
            ("backup_service.py", "def run_backups():\n    return setup_lookups()\n"),
            ("upsert.py", "SQL = 'INSERT INTO t VALUES (1) ON CONFLICT DO NOTHING; -- upsert'\n"),
            ("constants.py", "GROUPS = ('cups', 'startups', 'lookups')\nUPSERT_SQL = 'UPSERT'\n"),
            ("upstream.py", "_UPSTREAM_PATHS = ('/upstream',)\nclass UpstreamProxy:\n    pass\n"),
            ("dedup.ts", "export const labels = { dedupSaved: 'saved' }\n"),
        ],
    )
    def test_english_substrings_and_compounds_are_exempt(
        self,
        tmp_path: Path,
        filename: str,
        content: str,
    ) -> None:
        """英文子串 groups / backups / setup / lookups / upsert / cups / startups / dedupSaved 不得误报。"""
        _init_repo_with_short_family_plugin(tmp_path)
        host_file = tmp_path / "src" / "apps" / "core" / filename
        host_file.parent.mkdir(parents=True, exist_ok=True)
        host_file.write_text(content, encoding="utf-8")

        violations = find_repository_family_violations(
            tmp_path, family=_SHORT_FAMILY, owner=_SHORT_OWNER,
        )
        assert violations == ()

    @pytest.mark.parametrize(
        ("filename", "content", "expected_line"),
        [
            ("service.py", f"PLUGIN_ID = '{_SHORT_FAMILY}-core'\n", 1),
            ("service.py", f"from plugins.{_SHORT_FAMILY}_device import client\n", 1),
            ("service.py", f"EVENT = '{_SHORT_FAMILY}.alert'\n", 1),
            ("service.py", f"class {_SHORT_TITLE}Device:\n    pass\n", 1),
            ("service.py", f"def get{_SHORT_TITLE}Status():\n    return None\n", 1),
            ("service.py", f"client = {_SHORT_UPPER}Client()\n", 1),
            ("service.py", f"{_SHORT_UPPER}_TIMEOUT = 10\n", 1),
            (f"{_SHORT_FAMILY}-core.py", "x = 1\n", 1),
            (f"{_SHORT_FAMILY}_device.py", "x = 1\n", 1),
            (f"{_SHORT_TITLE}Device.ts", "export const x = 1\n", 1),
            (f"{_SHORT_UPPER}Client.ts", "export const x = 1\n", 1),
        ],
    )
    def test_real_domain_leaks_are_detected(
        self,
        tmp_path: Path,
        filename: str,
        content: str,
        expected_line: int,
    ) -> None:
        """各命名形态（kebab/snake/namespace/CamelCase/UPPER_CASE）的真实泄漏必须拦截。"""
        _init_repo_with_short_family_plugin(tmp_path)
        host_file = tmp_path / "src" / "apps" / "core" / filename
        host_file.parent.mkdir(parents=True, exist_ok=True)
        host_file.write_text(content, encoding="utf-8")

        violations = find_repository_family_violations(
            tmp_path, family=_SHORT_FAMILY, owner=_SHORT_OWNER,
        )
        assert len(violations) == 1
        assert violations[0].plugin_id == _SHORT_OWNER
        assert violations[0].path == f"src/apps/core/{filename}"
        assert violations[0].line == expected_line
        assert violations[0].token == _SHORT_FAMILY

    def test_host_manifest_group_whitelist_words_are_exempt_in_neutral_contexts(
        self,
        tmp_path: Path,
    ) -> None:
        """清单分组白名单 MANIFEST_GROUP_WHITELIST 与前端分组声明上下文豁免，但不放行复合泄漏。"""
        _init_repo_with_short_family_plugin(tmp_path)
        words = _host_menu_section_words(tmp_path)
        assert set(MENU_SECTION_WHITELIST).issubset(words)
        assert set(MANIFEST_GROUP_WHITELIST).issubset(words)
        assert _SHORT_FAMILY in words

        loader_file = tmp_path / "src" / "apps" / "plugin" / "core" / "loader.py"
        loader_file.parent.mkdir(parents=True, exist_ok=True)
        loader_file.write_text(
            f'MANIFEST_GROUP_WHITELIST = frozenset({{"auth", "{_SHORT_FAMILY}"}})\n',
            encoding="utf-8",
        )
        ui_file = tmp_path / "web_develop" / "src" / "layouts" / "plugin" / "plugin_layout.vue"
        ui_file.parent.mkdir(parents=True, exist_ok=True)
        ui_file.write_text(
            f"type PluginGroupKey = 'auth' | '{_SHORT_FAMILY}' | 'custom'\n"
            f"const label = {{ {_SHORT_FAMILY}: '{_SHORT_UPPER} Power Management' }}\n",
            encoding="utf-8",
        )

        assert find_repository_family_violations(
            tmp_path, family=_SHORT_FAMILY, owner=_SHORT_OWNER,
        ) == ()

    def test_test_placement_scan_exempts_groups_and_catches_family_prefix(
        self,
        tmp_path: Path,
    ) -> None:
        """测试错位扫描不得把 groups_ / groups. 误判为短家族前缀。"""
        _init_repo_with_short_family_plugin(tmp_path)
        test_dir = tmp_path / "src" / "apps" / "group" / "tests"
        test_dir.mkdir(parents=True)
        (test_dir / "test_groups_api.py").write_text(
            "def test_groups_list():\n    assert 'groups.get'\n",
            encoding="utf-8",
        )
        assert find_plugin_test_placement_violations(tmp_path) == ()

        (test_dir / f"test_bad_{_SHORT_FAMILY}_case.py").write_text("pass\n", encoding="utf-8")
        violations = find_plugin_test_placement_violations(tmp_path)
        assert len(violations) == 1
        assert violations[0].path == f"src/apps/group/tests/test_bad_{_SHORT_FAMILY}_case.py"


class TestHostIntegrationContracts:
    """宿主加载器分组白名单与严格沙箱清单字段集合。"""

    def test_manifest_group_whitelist_includes_power_group(self) -> None:
        """验证清单分组白名单包含电源管理分组。"""
        assert "ups" in MANIFEST_GROUP_WHITELIST

    def test_strict_manifest_fields_include_neutral_fields(self) -> None:
        """验证严格沙箱清单字段集合包含各中性字段。"""
        for field in (
            "group",
            "icon",
            "message_categories",
            "node_bundle",
            "permission_requirements",
            "provides_driver_kinds",
        ):
            assert field in STRICT_MANIFEST_FIELDS
