"""节点安装器制品版本解析测试：与发布发现使用相同的自然排序。"""
from __future__ import annotations

import pytest

from src.apps.node_manager.services.node_installer import artifacts


@pytest.fixture
def artifact_tree(settings, tmp_path, monkeypatch):
    """构造多版本多架构的制品目录树。"""
    settings.BASE_DIR = tmp_path
    monkeypatch.delenv("TENON_NODE_INSTALLER_VERSION", raising=False)
    root = tmp_path / "data" / "node_artifacts"
    for version in ("1.0.9", "1.0.10", "1.0.11", "1.0.12"):
        for arch in ("x86_64", "aarch64"):
            directory = root / version / "linux" / arch
            directory.mkdir(parents=True)
            (directory / "node-source.tar.gz").write_bytes(version.encode())
    return root


def test_default_install_resolves_naturally_latest_release(artifact_tree):
    """默认安装解析出自然排序的最新版本。"""
    assert artifacts.resolve_install_artifact_version() == "1.0.12"
    assert artifacts.latest_available_agent_version() == "1.0.12"
    assert [entry["version"] for entry in artifacts.list_available_agent_releases()] == [
        "1.0.12", "1.0.11", "1.0.10", "1.0.9",
    ]


def test_explicit_old_release_and_configured_fallback_remain_available(artifact_tree, monkeypatch):
    """显式旧版本与配置回退版本仍可用，缺失版本报错。"""
    assert artifacts.resolve_install_artifact_version("1.0.9") == "1.0.9"
    assert artifacts.local_artifact_path("1.0.9", "linux", "aarch64", "node-source.tar.gz").read_bytes() == b"1.0.9"
    monkeypatch.setenv("TENON_NODE_INSTALLER_VERSION", "1.0.10")
    assert artifacts.resolve_install_artifact_version() == "1.0.10"
    assert artifacts.resolve_install_artifact_version("1.0.9") == "1.0.9"
    with pytest.raises(FileNotFoundError):
        artifacts.resolve_install_artifact_version("1.0.99")
