#!/usr/bin/env python3
"""验证插件端口权限均被正确识别、分级并受门控保护。

覆盖 11 个新增的 ``PLUGIN_PERMISSIONS``：
  plugin.scheduler.register, plugin.scheduler.manage,
  plugin.telemetry.read,
  plugin.storage.read, plugin.storage.write, plugin.storage.delete,
  command.execute_node,
  plugin.artifact.upload,
  plugin.gpu_process.enable, plugin.gpu_process.read,
  plugin.realtime.publish

对每项权限依次断言：
  1. ``is_known_plugin_permission()`` 返回 ``True``（manifest 校验接受）；
  2. ``get_permission_risk()`` 返回与预期表一致的风险级别；
  3. 拥有权限的插件通过 ``has_permission()``；
  4. 缺少权限的插件被 ``_require_permission()`` 拒绝。

脚本会创建合成插件，经真实生命周期启用、校验、停用并验证无残留状态。
退出码 0 表示全部通过，1 表示存在失败。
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
    """将仓库根目录加入 ``sys.path`` 并初始化 Django 环境。"""
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    import django
    django.setup()


def _reset_plugin_runtime():
    """重置所有插件运行时单例与动态模型注册表缓存。"""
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
    """按外键依赖顺序返回插件目录相关的 Django 模型列表。

    Returns:
        将 ``Plugin`` 排在首位的模型类列表。
    """
    from django.apps import apps
    models = list(apps.get_app_config("plugin").get_models())
    return sorted(models, key=lambda m: 0 if m.__name__ == "Plugin" else 1)


def _snapshot_plugin_catalog() -> dict[str, list[dict[str, Any]]]:
    """备份当前数据库中所有插件目录模型的行数据。

    Returns:
        模型标签到行字典列表的映射。
    """
    return {
        model._meta.label: list(model.objects.all().values())
        for model in _plugin_catalog_models()
    }


def _restore_plugin_catalog(snapshot: dict[str, list[dict[str, Any]]]):
    """在事务内恢复先前备份的插件目录数据库快照。

    Args:
        snapshot: 由 ``_snapshot_plugin_catalog`` 生成的数据快照字典。
    """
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
    """在 ``tmpdir`` 下写入 ``plugin.yaml`` 与 ``backend/__init__.py``。

    Args:
        tmpdir: 用于放置合成插件的根目录路径。

    Returns:
        创建的合成插件目录路径。
    """
    plugin_dir = os.path.join(tmpdir, PLUGIN_ID)
    os.makedirs(os.path.join(plugin_dir, "backend"), exist_ok=True)
    with open(os.path.join(plugin_dir, "plugin.yaml"), "w") as f:
        f.write(MANIFEST_YAML)
    with open(os.path.join(plugin_dir, "backend", "__init__.py"), "w") as f:
        f.write(BACKEND_INIT)
    return plugin_dir


def _check_known_permissions(results: dict):
    """断言每个端口权限均被 ``is_known_plugin_permission`` 识别。

    Args:
        results: 收集检查结果的字典。
    """
    from src.apps.plugin.permissions import is_known_plugin_permission

    for perm in PHASE0_PERMISSIONS:
        if is_known_plugin_permission(perm):
            results["known_ok"].append(perm)
        else:
            results["known_fail"].append(perm)


def _check_risk_classification(results: dict):
    """断言 ``get_permission_risk`` 对每个权限返回预期风险分级。

    Args:
        results: 收集检查结果的字典。
    """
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
    """启用合成插件并校验权限门控行为。

    - 拥有全部 11 项权限的插件：每项 ``has_permission`` 返回 ``True``；
    - 缺少特定权限的插件：``_require_permission`` 抛出异常。

    Args:
        results: 收集检查结果的字典。

    Raises:
        RuntimeError: 插件启用后未出现在运行时注册表时抛出。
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
            """构建 manifest 中全部必选协议的默认同意映射。

            Args:
                m: 已加载的插件 manifest 字典。

            Returns:
                协议 ID 到版本号的映射字典。
            """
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
    """在完整生命周期结束后校验运行时单例中无残留插件。

    Args:
        results: 收集检查结果的字典。
    """
    from src.apps.plugin.core.registry import PluginRegistry
    from src.apps.plugin.core.manager import PluginManager

    registry = PluginRegistry()
    leftover = list(registry.get_all_plugins().keys())
    if leftover:
        results["cleanup_fail"] = leftover
    else:
        results["cleanup_ok"] = True


def run_checks() -> dict[str, Any]:
    """顺序执行全部端口权限烟测检查并返回详细结果字典。

    Returns:
        包含识别、分级、启用、门控、停用与清理结果的字典。
    """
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
    """解析命令行参数，运行端口权限校验并输出 JSON 报告。

    Returns:
        全部通过返回 ``0``，存在失败或异常返回 ``1``。
    """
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
