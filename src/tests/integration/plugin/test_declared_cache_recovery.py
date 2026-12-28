"""插件缓存命名空间声明契约测试：恢复证据存在性与声明边界校验。"""
from __future__ import annotations

import ast
from pathlib import Path

import pytest
import yaml


ROOT = Path(__file__).resolve().parents[3]

def _cache_manifests() -> list[tuple[Path, dict]]:
    """扫描外置插件根，返回声明了 cache_namespaces 的 (路径, manifest) 列表。"""
    result = []
    for path in sorted((ROOT / "plugins").rglob("plugin.yaml")):
        manifest = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        if manifest.get("cache_namespaces"):
            result.append((path, manifest))
    return result


@pytest.mark.parametrize(("manifest_path", "manifest"), _cache_manifests())
def test_every_cache_namespace_has_executable_recovery(manifest_path: Path, manifest: dict):
    """每个声明的缓存命名空间必须在插件本地测试中有恢复证据。"""
    test_paths = sorted((manifest_path.parent / "tests").rglob("test_*.py"))
    assert test_paths, f"{manifest_path}: 缺少插件本地恢复测试"
    for namespace in manifest["cache_namespaces"]:
        recovery = namespace.get("recovery")
        evidence = []
        for evidence_path in test_paths:
            source = evidence_path.read_text(encoding="utf-8")
            if recovery not in source:
                continue
            tree = ast.parse(source, filename=str(evidence_path))
            if any(
                isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test_")
                for node in ast.walk(tree)
            ):
                evidence.append(evidence_path)
        assert evidence, f"{manifest_path}: {namespace.get('name')} 缺少插件本地恢复测试证据"


@pytest.mark.parametrize(("manifest_path", "manifest"), _cache_manifests())
def test_cache_namespace_recovery_contract_is_bounded(manifest_path: Path, manifest: dict):
    """缓存命名空间声明必须有操作集、类型化键字段与有界 TTL/大小。"""
    for namespace in manifest["cache_namespaces"]:
        label = f"{manifest_path}:{namespace.get('name')}"
        assert namespace.get("operations"), f"{label} 缺少 operations"
        assert namespace.get("key_fields"), f"{label} 缺少 typed key_fields"
        assert 0 < namespace.get("default_ttl_seconds", 0) <= namespace.get("max_ttl_seconds", 0), label
        assert namespace.get("max_value_bytes", 0) > 0, label
        assert namespace.get("loss_tolerance") in {"acceptable", "recoverable"}, label
        assert isinstance(namespace.get("recovery"), str) and namespace["recovery"].strip(), label


def test_challenge_namespaces_are_sensitive():
    """challenge 命名空间必须全部声明为 sensitive。"""
    challenges = [
        namespace
        for _, manifest in _cache_manifests()
        for namespace in manifest["cache_namespaces"]
        if namespace.get("name") == "challenge"
    ]
    assert challenges
    assert all(namespace.get("sensitive") is True for namespace in challenges)
