from __future__ import annotations

from pathlib import Path

import pytest

from src.plugin_sdk.tools.manifest import validate_plugin_directory


PLUGIN_ROOT = Path(__file__).resolve().parents[3] / "plugins"


def _api_v2_plugin_directories() -> tuple[Path, ...]:
    directories = []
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
    report = validate_plugin_directory(plugin_dir)

    assert report.valid, [issue.to_dict() for issue in report.issues]
