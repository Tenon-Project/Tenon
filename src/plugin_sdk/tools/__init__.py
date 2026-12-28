"""Tenon 插件开发者工具。

本包内的模块刻意不导入 Django 宿主代码，
以便也能在独立插件仓库内运行。
"""

from src.plugin_sdk.tools.manifest import (
    ManifestIssue,
    ManifestReport,
    validate_manifest_file,
    validate_plugin_directory,
)
from src.plugin_sdk.tools.packager import PackageResult, package_plugin
from src.plugin_sdk.tools.scaffold import ScaffoldResult, scaffold_plugin
from src.plugin_sdk.tools.devtools import (
    analyze_plugin,
    build_dev_report,
    debug_plugin,
    doctor_plugin,
    install_local_plugin,
    profile_plugin,
    release_plugin,
    run_hmr_dev_server,
    run_test,
    typegen_plugin,
    validate_contracts,
    watch_dev_plugin,
)

__all__ = [
    "ManifestIssue",
    "ManifestReport",
    "PackageResult",
    "ScaffoldResult",
    "analyze_plugin",
    "build_dev_report",
    "debug_plugin",
    "doctor_plugin",
    "install_local_plugin",
    "package_plugin",
    "profile_plugin",
    "release_plugin",
    "run_hmr_dev_server",
    "run_test",
    "scaffold_plugin",
    "typegen_plugin",
    "validate_manifest_file",
    "validate_contracts",
    "validate_plugin_directory",
    "watch_dev_plugin",
]
