"""插件沙箱导入合规性运行时测试。

通过激活插件沙箱导入守卫并模拟插件上下文，
实际导入各插件模块，验证所有导入操作均符合沙箱策略，
防止出现 "插件无权直接导入: django.db.models" 等运行时错误。

静态源码扫描无法发现函数体内部的局部 import，必须通过运行时测试覆盖。
本测试自动扫描 plugins/ 目录下所有插件的 backend 模块，无需手动维护列表。
"""
from __future__ import annotations

import importlib
import pkgutil
from pathlib import Path
from unittest import TestCase

from src.apps.plugin.core.venv_manager import plugin_venv_manager
from src.apps.plugin.core.sandbox import (
    enter_plugin_context,
    exit_plugin_context,
    install_import_guard,
    trusted_internal_imports,
    uninstall_import_guard,
)
from src.apps.plugin.core.loader import PluginLoader


class PluginSandboxImportTests(TestCase):
    """插件沙箱导入合规性运行时测试。

    自动发现 plugins/ 目录下所有插件的 backend 模块，
    在沙箱上下文中实际导入，验证无违规导入。
    """

    @classmethod
    def setUpClass(cls) -> None:
        """安装导入守卫并激活插件上下文。"""
        install_import_guard()
        cls._token = enter_plugin_context(
            plugin_id="sandbox-test",
            permissions=["package.import"],
        )

    @classmethod
    def tearDownClass(cls) -> None:
        """重置插件上下文并卸载导入守卫。"""
        exit_plugin_context(cls._token)
        uninstall_import_guard()

    def _import_module_safely(self, module_name: str) -> None:
        """在沙箱上下文中导入指定模块。

        使用 ``trusted_internal_imports()`` 模拟生产环境加载插件的方式，
        允许模块顶层的 ``django.utils`` 等安全导入通过，
        但会拦截 ``django.db.models`` 等被禁止的导入。

        Args:
            module_name: 要导入的模块完整路径。

        Raises:
            AssertionError: 如果导入失败。
        """
        try:
            with trusted_internal_imports():
                importlib.import_module(module_name)
        except ImportError as exc:
            self.fail(f"模块 {module_name} 导入失败: {exc}")

    def _discover_plugin_modules(self, plugin_package: str) -> list[str]:
        """自动发现指定插件包下的所有 Python 模块。

        Args:
            plugin_package: 插件包名，如 ``plugins.sample-plugin.backend``。

        Returns:
            模块名列表。
        """
        modules: list[str] = []
        try:
            pkg = importlib.import_module(plugin_package)
        except ImportError:
            return modules

        pkg_path = getattr(pkg, '__path__', None)
        if not pkg_path:
            return modules

        prefix = plugin_package + '.'
        for _, module_name, is_pkg in pkgutil.iter_modules(pkg_path, prefix):
            if is_pkg:
                modules.extend(self._discover_plugin_modules(module_name))
            else:
                modules.append(module_name)

        return modules

    def _get_all_plugin_dirs(self) -> list[tuple[str, str]]:
        """双根发现全部插件目录（内置根 src/plugins 含分组嵌套 + 外置根 plugins）。

        Returns:
            (插件 ID, 插件目录绝对路径) 列表，按插件 ID 排序。
        """
        repository_root = Path(__file__).resolve().parents[3]
        plugin_dirs: list[tuple[str, str]] = []
        for plugins_dir in (repository_root / "src" / "plugins", repository_root / "plugins"):
            for plugin_dir in PluginLoader().discover_plugin_dirs(str(plugins_dir)):
                plugin_dirs.append((Path(plugin_dir).name, plugin_dir))
        return sorted(set(plugin_dirs))

    def test_all_plugins_modules_importable_under_sandbox(self) -> None:
        """自动发现所有插件并验证沙箱导入合规性。

        扫描 plugins/ 目录下所有含 backend/ 的插件，
        递归发现每个插件的全部 Python 模块，
        在沙箱上下文中实际导入，确保无违规导入。
        新增插件自动纳入检查，无需手动维护列表。
        """
        plugin_dirs = self._get_all_plugin_dirs()
        if not plugin_dirs:
            self.skipTest("未发现任何插件，跳过自动扫描测试")

        failures: list[str] = []
        for plugin_id, plugin_dir in plugin_dirs:
            plugin_venv_manager.add_to_path(plugin_id, plugin_dir)
            try:
                package_name = f"plugins.{plugin_id}.backend"
                modules = self._discover_plugin_modules(package_name)
                for module_name in sorted(modules):
                    with self.subTest(plugin=plugin_id, module=module_name):
                        try:
                            self._import_module_safely(module_name)
                        except AssertionError as exc:
                            failures.append(f"[{plugin_id}] {exc}")
            finally:
                plugin_venv_manager.remove_from_path(plugin_id, plugin_dir)

        if failures:
            self.fail(
                "以下模块在沙箱导入时失败（可能包含被拦截的导入）:\n"
                + "\n".join(f"  - {f}" for f in failures)
            )

    def test_sdk_expressions_module_is_removed(self) -> None:
        """SDK v3 不得恢复旧表达式兼容模块。"""
        with self.assertRaises(ModuleNotFoundError):
            importlib.import_module("src.plugin_sdk.database.expressions")

    def test_sdk_functions_module_is_removed(self) -> None:
        """SDK v3 不得恢复旧数据库函数兼容模块。"""
        with self.assertRaises(ModuleNotFoundError):
            importlib.import_module("src.plugin_sdk.database.functions")
