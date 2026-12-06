"""安全矩阵生成器的结构校验边界测试。"""
from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from scripts.generate_security_matrix import collect_plugin_security_matrix


def _manifest_root(tmp_path: Path, contribution: dict[str, object]) -> Path:
    """构造只含一个插件清单的最小仓库根目录。"""
    plugin_dir = tmp_path / "plugins" / "probe-plugin"
    plugin_dir.mkdir(parents=True)
    (plugin_dir / "plugin.yaml").write_text(
        yaml.safe_dump({"id": "probe-plugin", "security_matrix": [contribution]}),
        encoding="utf-8",
    )
    return tmp_path


def test_empty_required_permissions_is_a_valid_declaration(tmp_path: Path) -> None:
    """显式声明空权限列表表示无需额外权限，不得判定为缺少字段。"""
    root = _manifest_root(tmp_path, {
        "id": "probe.no_extra_permissions",
        "area": "probe",
        "surface": "authenticated acceptance without extra plugin permissions",
        "required_permissions": [],
        "must_cover": ["边界一"],
    })

    records = collect_plugin_security_matrix(root)

    assert len(records) == 1
    assert records[0]["required_permissions"] == []


def test_missing_required_permissions_key_is_rejected(tmp_path: Path) -> None:
    """真正缺少 required_permissions 键仍必须拒绝。"""
    root = _manifest_root(tmp_path, {
        "id": "probe.missing_permissions",
        "area": "probe",
        "surface": "probe surface",
        "must_cover": ["边界一"],
    })

    with pytest.raises(ValueError, match="required_permissions"):
        collect_plugin_security_matrix(root)


def test_empty_must_cover_is_rejected(tmp_path: Path) -> None:
    """覆盖项为空说明未声明验证边界，必须拒绝。"""
    root = _manifest_root(tmp_path, {
        "id": "probe.empty_cover",
        "area": "probe",
        "surface": "probe surface",
        "required_permissions": ["database.read"],
        "must_cover": [],
    })

    with pytest.raises(ValueError, match="must_cover"):
        collect_plugin_security_matrix(root)


def test_blank_identifier_is_rejected(tmp_path: Path) -> None:
    """空白标识符不能作为矩阵条目的稳定 id。"""
    root = _manifest_root(tmp_path, {
        "id": "   ",
        "area": "probe",
        "surface": "probe surface",
        "required_permissions": [],
        "must_cover": ["边界一"],
    })

    with pytest.raises(ValueError, match="id"):
        collect_plugin_security_matrix(root)
