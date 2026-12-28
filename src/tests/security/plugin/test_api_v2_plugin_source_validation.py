"""校验 API v2 插件源码与 SDK 清单契约保持一致。

扫描内置插件根下所有声明 `api_version: 2` 的插件目录，
逐个调用 SDK 的目录校验器，确认源码与清单声明没有偏差。
"""
from __future__ import annotations

from pathlib import Path

import pytest

from src.plugin_sdk.tools.manifest import validate_plugin_directory


PLUGIN_ROOT = Path(__file__).resolve().parents[3] / "plugins"


def _api_v2_plugin_directories() -> tuple[Path, ...]:
    """收集内置插件根下声明为 API v2 的插件目录。

    Returns:
        按路径排序的插件目录元组，每个目录均包含 plugin.yaml。
    """
    directories = []
    # 仅读取清单文本判断 api_version，避免加载插件代码。
    for manifest_path in sorted(PLUGIN_ROOT.glob("*/plugin.yaml")):
        if "api_version: 2" in manifest_path.read_text(encoding="utf-8"):
            directories.append(manifest_path.parent)
    return tuple(directories)


@pytest.mark.parametrize(
    "plugin_dir",
    _api_v2_plugin_directories(),
    ids=lambda path: path.name,
)
def test_api_v2_plugin_source_matches_declared_sdk_contract(plugin_dir: Path):
    """API v2 插件源码必须通过 SDK 清单校验，不允许存在契约偏差。"""
    report = validate_plugin_directory(plugin_dir)

    # 校验失败时输出全部问题明细，便于定位具体插件。
    assert report.valid, [issue.to_dict() for issue in report.issues]
