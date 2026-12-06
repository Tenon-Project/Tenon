#!/usr/bin/env python3
"""对所有真实插件执行与加载器一致的沙箱静态扫描。

沙箱违规只在插件加载 / 启用时暴露，测试与发布链路没有独立闸门时，
「测试全绿、生产启用即失败」的问题无法在交付前拦截（2026-11-21
Docker Runner 插件因内嵌容器脚本被兜底扫描误判的事故）。本脚本把
同一扫描前移到 CI / 发布边界，作为插件边界检查的补充发布阻断项。

用法::

    python3 scripts/check_plugin_sandbox.py                     # 默认扫描内置根 src/plugins 与外置根 plugins 并合并
    python3 scripts/check_plugin_sandbox.py --plugins-root p1   # 显式指定单一插件根（只扫该根）
    python3 scripts/check_plugin_sandbox.py --json              # JSON 输出

退出码：0 = 全部通过；1 = 存在会被加载器拒绝的告警；2 = 插件目录缺失。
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

    与加载器 ``PluginLoader.discover_plugin_dirs`` 同语义：同时支持根下
    平铺插件（``根/<plugin-id>/plugin.yaml``）与一层分组目录内的插件
    （``根/<group>/<plugin-id>/plugin.yaml``）；判定依据是目录直接含
    ``plugin.yaml``，带点号的隐藏 / 缓存目录一律跳过。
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
        # 一层分组目录：组内再扫一层
        for sub_child in sorted(child.iterdir()):
            if (
                sub_child.is_dir()
                and "." not in sub_child.name
                and (sub_child / "plugin.yaml").is_file()
            ):
                plugin_dirs.append(sub_child)
    return plugin_dirs


def _scan_plugins(plugins_root: Path) -> dict[str, Any]:
    """用与加载器相同的路径扫描单个插件根下的全部插件，返回结构化结果。

    扫描权限集取 manifest 声明值（即 ``load_plugin`` 在
    ``permissions_override=None`` 时的默认取法）。生产 ``PluginManager``
    总显式传 ``permissions_override``，并在沙箱扫描之前先由
    ``_assert_permissions_approved`` 拦截未审批插件，因此未审批权限不会
    走到扫描；这里不重复那层判定，也不改用「剔除未审批」的严格集复核——
    那会把已审批并合法使用 ``runtime.async``/``asyncio`` 的插件误判为违规。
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
            # 与加载器语义一致：声明禁用沙箱的插件不做静态扫描。
            skipped.append(plugin_dir.name)
            continue

        # 扫描用 manifest 声明权限（与加载器收到的集合同源）；未审批权限
        # 只作提示，不参与扫描判定，避免对合法使用 runtime.async 的插件误报。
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
    """合并多插件根的扫描结果，输出结构与单根扫描保持一致。"""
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
    """执行沙箱静态扫描并返回适合 CI 使用的退出码。"""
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
        # 显式指定：保持旧行为，只扫描该根。
        if not arguments.plugins_root.is_dir():
            print(f"插件目录不存在: {arguments.plugins_root}", file=sys.stderr)
            return 2
        scan_roots = [arguments.plugins_root]
    else:
        # 默认双根：内置根优先；外置根尚未创建（无外置插件）时自动跳过，
        # 两个根都不存在才按目录缺失处理。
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
