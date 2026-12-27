#!/usr/bin/env python3
"""对所有真实插件执行与加载器一致的沙箱静态扫描。

沙箱违规只在插件加载或启用时暴露，缺少独立闸门时会出现“测试全绿、生产启用
即失败”的事故（如 2026-11-21 Docker Runner 插件因内嵌容器脚本被兜底扫描误判）。
本脚本把同一扫描前移到 CI / 发布边界，作为插件边界检查的发布阻断项。

用法::

    python3 scripts/check_plugin_sandbox.py                     # 扫描内置根 src/plugins 与外置根 plugins
    python3 scripts/check_plugin_sandbox.py --plugins-root p1   # 显式仅扫描单一插件根
    python3 scripts/check_plugin_sandbox.py --json              # 输出 JSON 结果

退出码：0 = 全部通过；1 = 存在会被加载器拒绝的违规告警；2 = 插件目录缺失。
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
if str(REPOSITORY_ROOT) not in sys.path:
    sys.path.insert(0, str(REPOSITORY_ROOT))

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "Tenon.settings")


def _iter_plugin_dirs(plugins_root: Path) -> list[Path]:
    """嵌套感知地枚举单个插件根下的全部插件目录。

    与加载器 ``PluginLoader.discover_plugin_dirs`` 同语义：同时支持平铺插件
    （``<root>/<plugin-id>/plugin.yaml``）与一层分组目录内的插件
    （``<root>/<group>/<plugin-id>/plugin.yaml``），跳过名称含点号的目录。

    Args:
        plugins_root: 包含插件或插件分组文件夹的根目录。

    Returns:
        按路径排序的已发现插件目录列表。
    """
    if not plugins_root.is_dir():
        return []
    plugin_dirs: list[Path] = []
    for child in sorted(plugins_root.iterdir()):
        if not child.is_dir() or "." in child.name:
            continue
        if (child / "plugin.yaml").is_file():
            plugin_dirs.append(child)
            continue
        # 一层分组目录：组内再扫一层。
        for sub_child in sorted(child.iterdir()):
            if (
                sub_child.is_dir()
                and "." not in sub_child.name
                and (sub_child / "plugin.yaml").is_file()
            ):
                plugin_dirs.append(sub_child)
    return plugin_dirs


def _scan_plugins(plugins_root: Path) -> dict[str, Any]:
    """用与加载器相同的沙箱路径扫描单个插件根下的全部插件。

    使用 manifest 声明权限（对应 ``load_plugin`` 的 ``permissions_override=None``）。
    生产 ``PluginManager`` 会先通过 ``_assert_permissions_approved`` 拦截未审批插件；
    此处不剔除未审批权限，以免误判合法使用 ``runtime.async``/``asyncio`` 的插件。

    Args:
        plugins_root: 待扫描的插件根目录。

    Returns:
        结构化的扫描汇总字典。
    """
    import django

    os.environ.setdefault("SKIP_READY_DB_ACCESS", "1")
    django.setup()

    import yaml

    from src.apps.plugin.core.loader import manifest_disables_sandbox
    from src.apps.plugin.core.sandbox import PluginSandbox
    from src.apps.plugin.permissions import get_manifest_permission_names

    plugin_dirs = _iter_plugin_dirs(plugins_root)

    sandbox = PluginSandbox()
    violations: list[dict[str, Any]] = []
    skipped: list[str] = []
    for plugin_dir in plugin_dirs:
        manifest = yaml.safe_load((plugin_dir / "plugin.yaml").read_text(encoding="utf-8")) or {}
        if manifest_disables_sandbox(manifest):
            # 与加载器语义一致：manifest 声明禁用沙箱时跳过静态扫描。
            skipped.append(plugin_dir.name)
            continue

        # 按 manifest 声明权限扫描（与加载器同源），避免误报合法使用 runtime.async 的插件。
        permissions = get_manifest_permission_names(manifest)
        warnings = sandbox.validate_plugin_code(str(plugin_dir), permissions)
        if warnings:
            violations.append({"plugin": plugin_dir.name, "warnings": warnings})

    return {
        "plugins_root": str(plugins_root),
        "scanned": len(plugin_dirs) - len(skipped),
        "skipped_no_sandbox": skipped,
        "violations": violations,
        "passed": len(plugin_dirs) > len(skipped) and not violations,
    }


_DEFAULT_PLUGINS_ROOTS = (
    REPOSITORY_ROOT / "src" / "plugins",
    REPOSITORY_ROOT / "plugins",
)


def _merge_scan_results(
    scan_roots: list[Path],
    results: list[dict[str, Any]],
) -> dict[str, Any]:
    """合并多个插件根的扫描结果，输出结构与单根扫描保持一致。

    Args:
        scan_roots: 参与扫描的插件根目录列表。
        results: ``_scan_plugins`` 返回的各根目录结果字典列表。

    Returns:
        与单根结果结构一致的汇总字典。
    """
    violations = [item for result in results for item in result["violations"]]
    return {
        "plugins_root": ", ".join(str(root) for root in scan_roots),
        "scanned": sum(result["scanned"] for result in results),
        "skipped_no_sandbox": [
            name for result in results for name in result["skipped_no_sandbox"]
        ],
        "violations": violations,
        "passed": any(result["scanned"] > 0 for result in results) and not violations,
    }


def main() -> int:
    """运行插件沙箱静态扫描 CLI 并返回适合 CI 的退出码。

    Returns:
        通过返回 ``0``，存在违规返回 ``1``，目标根目录缺失返回 ``2``。
    """
    parser = argparse.ArgumentParser(description="扫描全部真实插件的沙箱违规代码")
    parser.add_argument(
        "--plugins-root",
        type=Path,
        default=None,
        help=(
            "插件根目录（默认依次扫描内置根 <仓库根>/src/plugins 与外置根 "
            "<仓库根>/plugins 并合并结果；显式指定时只扫描该根）"
        ),
    )
    parser.add_argument("--json", action="store_true", help="输出 JSON 结果")
    arguments = parser.parse_args()

    if arguments.plugins_root is not None:
        # 显式指定根目录：保持旧行为，仅扫描该目录。
        if not arguments.plugins_root.is_dir():
            print(f"插件目录不存在: {arguments.plugins_root}", file=sys.stderr)
            return 2
        scan_roots = [arguments.plugins_root]
    else:
        # 默认双根：内置根优先，外置根不存在时自动跳过；两者均缺失才报错。
        scan_roots = [root for root in _DEFAULT_PLUGINS_ROOTS if root.is_dir()]
        if not scan_roots:
            print(
                "插件目录不存在: " + ", ".join(str(root) for root in _DEFAULT_PLUGINS_ROOTS),
                file=sys.stderr,
            )
            return 2

    result = _merge_scan_results(
        scan_roots,
        [_scan_plugins(root) for root in scan_roots],
    )
    if arguments.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print(f"插件沙箱扫描: {result['scanned']} 个插件"
              + (f"（跳过禁用沙箱 {len(result['skipped_no_sandbox'])} 个）" if result["skipped_no_sandbox"] else ""))
        for violation in result["violations"]:
            print(f"[FAIL] {violation['plugin']}:")
            for warning in violation["warnings"]:
                print(f"    {warning}")
        print("PASS" if result["passed"] else "FAIL")
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
