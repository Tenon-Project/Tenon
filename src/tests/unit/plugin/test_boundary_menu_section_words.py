"""宿主菜单分组词在边界扫描中的豁免行为测试。

宿主菜单契约（MENU_SECTION_WHITELIST）定义的分组词可能与某个插件领域家族
词形重合。这里用 demo 家族词作替身锁定两类行为：独立出现的分组词
（menu_section 赋值、i18n key 末段）不构成反向依赖；而与字母数字、下划线、
连字符或点相连的复合引用仍被拦截，防止豁免被用于掩盖真实插件泄漏。
"""
from __future__ import annotations

import re
from pathlib import Path

from src.apps.plugin.core.boundary_policy import (
    _host_menu_section_words,
    _line_matches_only_neutral_words,
)
from src.apps.plugin.core.menu_policy import MENU_SECTION_WHITELIST


def _pattern(word: str) -> re.Pattern[str]:
    """构造忽略大小写的词面匹配正则。"""
    return re.compile(re.escape(word), re.IGNORECASE)


class TestHostMenuSectionWords:
    """宿主中性词汇加载。"""

    def test_whitelist_words_loaded(self, tmp_path: Path) -> None:
        """白名单中的分组词进入中性词汇集合。"""
        words = _host_menu_section_words(tmp_path)
        assert set(MENU_SECTION_WHITELIST).issubset(words)


class TestLineMatchesOnlyNeutralWords:
    """独立分组词豁免的正反向用例（用 demo 家族词替身验证规则本身）。"""

    PATTERN = _pattern('demo')
    WORDS = frozenset({'main', 'demo', 'operations', 'system', 'other'})

    def test_section_value_declaration_exempt(self) -> None:
        """menu_section 独立赋值属于宿主契约，豁免。"""
        line = 'menu_section="demo",'
        assert _line_matches_only_neutral_words(line, self.PATTERN, self.WORDS)

    def test_i18n_key_suffix_exempt(self) -> None:
        """i18n key 以分组词结尾属于宿主契约，豁免。"""
        line = 'demo: { title: () => t("navigation.sections.demo"), order: 20 },'
        assert _line_matches_only_neutral_words(line, self.PATTERN, self.WORDS)

    def test_section_comparison_exempt(self) -> None:
        """section 值比较属于宿主契约，豁免。"""
        line = "if (menu.section || inferSection(menuId) ) return 'demo'"
        assert _line_matches_only_neutral_words(line, self.PATTERN, self.WORDS)

    def test_plugin_id_reference_not_exempt(self) -> None:
        """连字符/下划线插件 id 复合引用必须被拦截。"""
        line = 'from plugins.demo_family.backend import hooks'
        assert not _line_matches_only_neutral_words(line, self.PATTERN, self.WORDS)

    def test_permission_key_not_exempt(self) -> None:
        """插件权限前缀（demo.scheduler.read）必须被拦截。"""
        line = "required_permission='demo.scheduler.read'"
        assert not _line_matches_only_neutral_words(line, self.PATTERN, self.WORDS)

    def test_identifier_not_exempt(self) -> None:
        """驼峰/下划线标识符（DemoList、demo_index）必须被拦截。"""
        assert not _line_matches_only_neutral_words(
            "const demoIndex = text.indexOf('示例')",
            self.PATTERN, self.WORDS,
        )

    def test_mixed_line_not_exempt(self) -> None:
        """同一行同时出现独立分组词与复合引用时，整行必须被拦截。"""
        line = 'menu_section="demo"  # 见 plugins/demo-family/backend/hooks.py'
        assert not _line_matches_only_neutral_words(line, self.PATTERN, self.WORDS)

    def test_empty_neutral_words_disabled(self) -> None:
        """中性词汇为空时豁免完全关闭，任何命中都不放行。"""
        assert not _line_matches_only_neutral_words(
            'menu_section="demo"', self.PATTERN, frozenset(),
        )
