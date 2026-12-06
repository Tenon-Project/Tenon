from __future__ import annotations

import importlib
from pathlib import Path

import pytest
import yaml


LEGACY_MODULES = (
    "pluginsdk",
    "pluginsdk.cache",
    "pluginsdk.database",
    "src.plugin_sdk.cache",
    "src.plugin_sdk.database.expressions",
    "src.plugin_sdk.database.functions",
    "src.plugin_sdk.database.registry",
    "src.plugin_sdk.database.transaction",
    "src.plugin_sdk.services.approval",
    "src.plugin_sdk.system.approval_review",
)


def test_legacy_data_surfaces_are_absent() -> None:
    import src.plugin_sdk as sdk
    from src.apps.plugin.base import BasePlugin
    from src.plugin_sdk.context import PluginContext

    assert sdk.__version__ == "4.0.0"
    for owner in (sdk.PluginService, BasePlugin, PluginContext):
        for name in (
            "approval", "approval_review",
            "db_model", "get_database", "db_query", "db_create", "db_update",
            "db_delete", "db_query_sql", "db_execute_sql", "cache_get",
            "cache_set", "cache_add", "cache_delete",
        ):
            assert name not in vars(owner)
    for module in LEGACY_MODULES:
        # 固定字符串来自测试常量，仅用于断言旧模块已不存在。
        with pytest.raises(ModuleNotFoundError):
            importlib.import_module(module)  # nosemgrep
    assert "FakeDatabase" not in vars(sdk)
    assert "FakeDatabaseTable" not in vars(sdk)


def test_plugin_context_does_not_bind_raw_models_or_database() -> None:
    from src.plugin_sdk.context import PluginContext

    # 最小网关替身：SdkPluginContext 需要 plugin_dir 属性。
    context = PluginContext("sample", type("Gateway", (), {"plugin_dir": ""})())

    assert "models" not in vars(context)
    assert "database" not in vars(context)


def test_every_builtin_plugin_uses_only_api_v2_sdk_v3() -> None:
    repository_root = Path(__file__).resolve().parents[4]
    manifests = sorted((repository_root / "src" / "plugins").rglob("plugin.yaml"))
    assert manifests
    for path in manifests:
        manifest = yaml.safe_load(path.read_text(encoding="utf-8"))
        assert manifest.get("api_version") == 2, path
        assert manifest.get("sdk_version") in {"^3.0", "^4.0"}, path
        assert "database_access" not in manifest, path
        assert "cache_keys" not in manifest, path
