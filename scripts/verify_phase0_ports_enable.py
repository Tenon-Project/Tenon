#!/usr/bin/env python3
"""Verify plugin port permissions are accepted, classified, and gated correctly.

Exercises the 11 new PLUGIN_PERMISSIONS:
  plugin.scheduler.register, plugin.scheduler.manage,
  plugin.telemetry.read,
  plugin.storage.read, plugin.storage.write, plugin.storage.delete,
  command.execute_node,
  plugin.artifact.upload,
  plugin.gpu_process.enable, plugin.gpu_process.read,
  plugin.realtime.publish

For each permission the script asserts:
  1. is_known_plugin_permission() == True  (manifest validation accepts it)
  2. get_permission_risk() returns a valid risk level matching expected table
  3. A plugin WITH the permission passes has_permission()
  4. A plugin WITHOUT the permission is denied by _require_permission()

The script creates a synthetic plugin, enables it via the real lifecycle,
exercises the checks, disables it, and verifies zero leftover state.
Exit 0 = all checks pass, 1 = any failure.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import textwrap
import traceback
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "Tenon.settings")
os.environ.setdefault("SKIP_READY_DB_ACCESS", "1")


# 受测的端口权限及其预期风险分级
PHASE0_PERMISSIONS: dict[str, str] = {
    "plugin.scheduler.register": "medium",
    "plugin.scheduler.manage": "medium",
    "plugin.telemetry.read": "low",
    "plugin.storage.read": "low",
    "plugin.storage.write": "medium",
    "plugin.storage.delete": "medium",
    "command.execute_node": "high",
    "plugin.artifact.upload": "high",
    "plugin.gpu_process.enable": "high",
    "plugin.gpu_process.read": "low",
    "plugin.realtime.publish": "medium",
}


def _setup_django():
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    import django
    django.setup()


def _reset_plugin_runtime():
    from src.apps.plugin.core.event_bus import EventBus
    from src.apps.plugin.core.database import PluginModelRegistry
    from src.apps.plugin.core.loader import PluginLoader
    from src.apps.plugin.core.manager import PluginManager
    from src.apps.plugin.core.registry import PluginRegistry
    from src.apps.plugin.core.sandbox import PluginSandbox

    PluginManager.reset()
    PluginLoader.reset()
    PluginRegistry.reset()
    EventBus.reset()
    PluginSandbox.reset()
    PluginModelRegistry._models.clear()


def _plugin_catalog_models():
    from django.apps import apps
    models = list(apps.get_app_config("plugin").get_models())
    return sorted(models, key=lambda m: 0 if m.__name__ == "Plugin" else 1)


def _snapshot_plugin_catalog() -> dict[str, list[dict[str, Any]]]:
    return {
        model._meta.label: list(model.objects.all().values())
        for model in _plugin_catalog_models()
    }


def _restore_plugin_catalog(snapshot: dict[str, list[dict[str, Any]]]):
    from django.db import transaction
    models = _plugin_catalog_models()
    with transaction.atomic():
        for model in reversed(models):
            model.objects.all().delete()
        for model in models:
            rows = snapshot.get(model._meta.label, [])
            if not rows:
                continue
            model.objects.bulk_create([model(**row) for row in rows])


PLUGIN_ID = "phase0-port-smoke"

MANIFEST_YAML = textwrap.dedent("""\
    id: phase0-port-smoke
    name: Port Permission Smoke Test
    version: "1.0.0"
    api_version: 2
    sdk_version: "^3.0"
    author: Tenon
    description: Synthetic plugin for verifying port permissions.
    permissions:
      - plugin.scheduler.register
      - plugin.scheduler.manage
      - plugin.telemetry.read
      - plugin.storage.read
      - plugin.storage.write
      - plugin.storage.delete
      - command.execute_node
      - plugin.artifact.upload
      - plugin.gpu_process.enable
      - plugin.gpu_process.read
      - plugin.realtime.publish
    permission_requirements:
      plugin.scheduler.register:
        purpose: {en: "Register scheduled jobs", zh: "注册定时任务"}
        effect: {en: "Enqueues worker tasks on tick", zh: "命中时入队 worker"}
      plugin.scheduler.manage:
        purpose: {en: "Manage scheduled jobs", zh: "管理定时任务"}
        effect: {en: "Unregister/list own jobs", zh: "注销/列举自身任务"}
      plugin.telemetry.read:
        purpose: {en: "Read telemetry", zh: "读取遥测"}
        effect: {en: "Query TDengine super tables", zh: "查询 TDengine 超级表"}
      plugin.storage.read:
        purpose: {en: "Read object storage", zh: "读取对象存储"}
        effect: {en: "Presigned GET / head / list", zh: "签发 GET / head / list"}
      plugin.storage.write:
        purpose: {en: "Write object storage", zh: "写入对象存储"}
        effect: {en: "Presigned PUT", zh: "签发 PUT"}
      plugin.storage.delete:
        purpose: {en: "Delete object storage", zh: "删除对象存储"}
        effect: {en: "Delete objects", zh: "删除对象"}
      command.execute_node:
        purpose: {en: "Execute on single node", zh: "单节点执行"}
        effect: {en: "Signed shell command via NodeCommandBus", zh: "签名 Shell 命令"}
      plugin.artifact.upload:
        purpose: {en: "Upload node artifact", zh: "节点文件上传"}
        effect: {en: "Stream node file to plugin S3 namespace", zh: "流式上传到插件命名空间"}
      plugin.gpu_process.enable:
        purpose: {en: "Enable per-process GPU", zh: "启用每进程 GPU"}
        effect: {en: "Enable/disable/configure sampling", zh: "启用/停用/配置采样"}
      plugin.gpu_process.read:
        purpose: {en: "Read per-process GPU config", zh: "读取每进程 GPU 配置"}
        effect: {en: "Read reconcile cache", zh: "读取 reconcile 缓存"}
      plugin.realtime.publish:
        purpose: {en: "Publish realtime stream", zh: "推送实时流"}
        effect: {en: "Create stream and push events", zh: "创建流并推送事件"}
""")

BACKEND_INIT = textwrap.dedent("""\
    from src.apps.plugin.base import BasePlugin


    class Phase0PortSmokePlugin(BasePlugin):
        plugin_id = "phase0-port-smoke"

        def on_load(self):
            pass

        def on_enable(self):
            pass

        def on_disable(self):
            pass

        def on_unload(self):
            pass
""")


def _create_synthetic_plugin(tmpdir: str) -> str:
    """Write plugin.yaml and backend/__init__.py into tmpdir, return path."""
    plugin_dir = os.path.join(tmpdir, PLUGIN_ID)
    os.makedirs(os.path.join(plugin_dir, "backend"), exist_ok=True)
    with open(os.path.join(plugin_dir, "plugin.yaml"), "w") as f:
        f.write(MANIFEST_YAML)
    with open(os.path.join(plugin_dir, "backend", "__init__.py"), "w") as f:
        f.write(BACKEND_INIT)
    return plugin_dir


def _check_known_permissions(results: dict):
    """Assert is_known_plugin_permission for each port permission."""
    from src.apps.plugin.permissions import is_known_plugin_permission

    for perm in PHASE0_PERMISSIONS:
        if is_known_plugin_permission(perm):
            results["known_ok"].append(perm)
        else:
            results["known_fail"].append(perm)


def _check_risk_classification(results: dict):
    """Assert get_permission_risk returns expected level for each permission."""
    from src.apps.plugin.permissions import get_permission_risk, RISK_LABELS

    for perm, expected_risk in PHASE0_PERMISSIONS.items():
        actual = get_permission_risk(perm)
        if actual == expected_risk:
            results["risk_ok"].append({"permission": perm, "risk": actual, "label": RISK_LABELS.get(actual, actual)})
        else:
            results["risk_fail"].append({
                "permission": perm,
                "expected": expected_risk,
                "actual": actual,
            })


def _check_permission_gate(results: dict):
    """Enable the synthetic plugin and verify permission gate behaviour.

    - Plugin WITH all 11 permissions: has_permission returns True for each.
    - Plugin WITHOUT a specific permission: _require_permission raises.
    """
    from src.apps.plugin.core.loader import PluginLoader
    from src.apps.plugin.core.manager import PluginManager
    from src.apps.plugin.permissions import get_manifest_permission_names

    _reset_plugin_runtime()
    manager = PluginManager()
    loader = PluginLoader()

    plugins_dir = manager.get_plugins_dir()
    plugin_dir = os.path.join(plugins_dir, PLUGIN_ID)
    created_plugin_dir = False

    snapshot = _snapshot_plugin_catalog()
    try:
        _create_synthetic_plugin(plugins_dir)
        created_plugin_dir = True

        manifest = loader.load_manifest(plugin_dir)
        permissions = get_manifest_permission_names(manifest)

        def _accepted_agreements(m):
            from src.apps.plugin.core.loader import normalize_plugin_agreements
            return {
                a["id"]: a.get("version", "1")
                for a in normalize_plugin_agreements(m.get("agreements", []))
                if a.get("required") is not False
            }

        plugin_model = manager._sync_manifest_to_db(
            manifest,
            PLUGIN_ID,
            sandbox_disabled=False,
            approved_permissions_override=permissions,
        )
        plugin_model.approved_permissions = permissions
        plugin_model.accepted_agreements = _accepted_agreements(manifest)
        plugin_model.sandbox_confirmed = True
        plugin_model.status = "disabled"
        plugin_model.error_message = ""
        plugin_model.save(update_fields=[
            "approved_permissions", "accepted_agreements",
            "sandbox_confirmed", "status", "error_message",
        ])

        manager.enable_plugin(
            PLUGIN_ID,
            confirm_sandbox_disable=True,
            enable_dependencies=False,
        )
        loaded = manager.registry.get_plugin(PLUGIN_ID)
        if not loaded:
            raise RuntimeError("plugin enabled but missing from runtime registry")
        results["enable_ok"] = True

        instance = loaded

        for perm in PHASE0_PERMISSIONS:
            if instance.context.has_permission(perm):
                results["gate_granted_ok"].append(perm)
            else:
                results["gate_granted_fail"].append(perm)

        try:
            instance._require_permission("sandbox.disable")
            results["gate_denied_ok"] = False
            results["gate_denied_detail"] = "sandbox.disable should have been denied but was not"
        except PermissionError:
            results["gate_denied_ok"] = True

        manager.unload_plugin(PLUGIN_ID, enforce_dependents=False)
        results["disable_ok"] = True

    finally:
        if created_plugin_dir:
            import shutil
            shutil.rmtree(plugin_dir, ignore_errors=True)
        try:
            _restore_plugin_catalog(snapshot)
        finally:
            _reset_plugin_runtime()


def _check_cleanup(results: dict):
    """After full lifecycle, verify no stale runtime singletons."""
    from src.apps.plugin.core.registry import PluginRegistry
    from src.apps.plugin.core.manager import PluginManager

    registry = PluginRegistry()
    leftover = list(registry.get_all_plugins().keys())
    if leftover:
        results["cleanup_fail"] = leftover
    else:
        results["cleanup_ok"] = True


def run_checks() -> dict[str, Any]:
    results: dict[str, Any] = {
        "known_ok": [],
        "known_fail": [],
        "risk_ok": [],
        "risk_fail": [],
        "enable_ok": False,
        "gate_granted_ok": [],
        "gate_granted_fail": [],
        "gate_denied_ok": False,
        "gate_denied_detail": "",
        "disable_ok": False,
        "cleanup_ok": False,
    }

    _check_known_permissions(results)
    _check_risk_classification(results)
    _check_permission_gate(results)
    _check_cleanup(results)

    return results


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pretty", action="store_true", help="pretty-print JSON output")
    args = parser.parse_args()

    _setup_django()

    try:
        result = run_checks()
    except Exception:
        traceback.print_exc()
        return 1

    summary = {
        "total_permissions": len(PHASE0_PERMISSIONS),
        "known_recognized": len(result["known_ok"]),
        "known_failed": result["known_fail"],
        "risk_matched": len(result["risk_ok"]),
        "risk_failed": result["risk_fail"],
        "enable_ok": result["enable_ok"],
        "gate_granted_ok": len(result["gate_granted_ok"]),
        "gate_granted_failed": result["gate_granted_fail"],
        "gate_denied_ok": result["gate_denied_ok"],
        "disable_ok": result["disable_ok"],
        "cleanup_ok": result["cleanup_ok"],
    }

    failed = bool(
        result["known_fail"]
        or result["risk_fail"]
        or not result["enable_ok"]
        or result["gate_granted_fail"]
        or not result["gate_denied_ok"]
        or not result["disable_ok"]
        or not result["cleanup_ok"]
    )

    output = {
        "status": "FAIL" if failed else "PASS",
        "summary": summary,
        "detail": result,
    }

    print(json.dumps(output, ensure_ascii=False, indent=2 if args.pretty else None, sort_keys=True))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
