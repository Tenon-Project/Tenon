"""安装修复插件不得越过声明式 node_install SDK 边界。"""
from src.tests.plugin_modules import plugin_paths_for
from pathlib import Path

import yaml


PLUGIN_ROOT = plugin_paths_for(__file__).root


def test_install_repair_hook_has_no_host_or_credential_imports():
    source = "\n".join(
        (PLUGIN_ROOT / "backend" / filename).read_text(encoding="utf-8")
        for filename in ("__init__.py", "hooks.py")
    )

    for forbidden in (
        "src.apps.node_manager",
        "src.apps.core.audit",
        "credential_store",
        "SshExecutor",
        "read_plain_credential",
        "django.",
        "Node.objects",
    ):
        assert forbidden not in source


def test_manifest_uses_only_declared_node_install_operations():
    manifest = yaml.safe_load((PLUGIN_ROOT / "plugin.yaml").read_text(encoding="utf-8"))

    assert manifest["api_version"] == 2
    assert manifest["sdk_version"] == "^3.0"
    assert "database_access" not in manifest
    assert {item["operation"] for item in manifest["system_services"]["node_install"]} == {
        "repair_context.read",
        "repair_command.execute",
        "repair_session.attach",
    }
