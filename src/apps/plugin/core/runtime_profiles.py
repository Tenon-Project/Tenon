from __future__ import annotations

import json
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Iterable


MANIFEST_ONLY = "manifest_only"
IN_PROCESS_RESTRICTED = "in_process_restricted"
WORKER_ISOLATED = "worker_isolated"
CONTAINER_ISOLATED = "container_isolated"
TRUSTED_BUILTIN = "trusted_builtin"


# 注册表随内置插件根交付：src/apps/plugin/core/runtime_profiles.py → src/plugins/
_TRUSTED_PROFILE_REGISTRY = Path(__file__).resolve().parents[3] / 'plugins' / '_builtin_runtime_profiles.json'


@lru_cache(maxsize=1)
def trusted_builtin_plugin_ids() -> frozenset[str]:
    """从随发行包交付的受控策略注册表读取可信内置插件标识。"""
    try:
        payload = json.loads(_TRUSTED_PROFILE_REGISTRY.read_text(encoding='utf-8'))
    except (OSError, json.JSONDecodeError):
        return frozenset()
    values = payload.get('trusted_builtin_plugin_ids') if isinstance(payload, dict) else ()
    if not isinstance(values, list):
        return frozenset()
    return frozenset(
        str(item).strip()
        for item in values
        if isinstance(item, str) and str(item).strip()
    )

WORKER_REQUIRED_PERMISSIONS = frozenset({
    "network.access",
    "package.import",
    "package.install",
    "package.manage",
    "database.write",
    "file.path",
    "node.command",
    "runtime.async",
})

CONTAINER_REQUIRED_PERMISSIONS = frozenset({
    "sandbox.disable",
})

BACKEND_EXECUTION_FIELDS = frozenset({
    "events",
    "node_actions",
    "api_routes",
    "plugin_apis",
    "plugin_hooks",
    "cluster_actions",
})


@dataclass(frozen=True)
class RuntimeProfile:
    name: str
    reason: str = ""

    @property
    def requires_worker(self) -> bool:
        return self.name in {WORKER_ISOLATED, CONTAINER_ISOLATED}


def _matches_permission(declared: str, requested: str) -> bool:
    if declared == requested:
        return True
    if declared == "*":
        return True
    if declared.endswith(".*") and requested.startswith(declared[:-1]):
        return True
    if requested == "file.path" and declared.startswith("file.path:"):
        return True
    return False


def _has_any_permission(permissions: Iterable[str], requested: Iterable[str]) -> str:
    for declared in permissions or []:
        declared = str(declared or "").strip()
        if not declared:
            continue
        for item in requested:
            if _matches_permission(declared, item):
                return declared
    return ""


def select_runtime_profile(plugin_id: str, manifest: dict, permissions: Iterable[str]) -> RuntimeProfile:
    plugin_id = str(plugin_id or "").strip()
    permission_set = frozenset(str(item or "").strip() for item in permissions or [] if str(item or "").strip())

    if plugin_id in trusted_builtin_plugin_ids():
        return RuntimeProfile(TRUSTED_BUILTIN, "内置可信插件")

    container_permission = _has_any_permission(permission_set, CONTAINER_REQUIRED_PERMISSIONS)
    if container_permission:
        return RuntimeProfile(CONTAINER_ISOLATED, f"声明高危权限 {container_permission}")

    worker_permission = _has_any_permission(permission_set, WORKER_REQUIRED_PERMISSIONS)
    if worker_permission:
        return RuntimeProfile(WORKER_ISOLATED, f"声明高风险运行时能力 {worker_permission}")

    has_backend_work = any(bool(manifest.get(field)) for field in BACKEND_EXECUTION_FIELDS)
    if has_backend_work:
        return RuntimeProfile(IN_PROCESS_RESTRICTED, "声明 Hook/API/节点动作等后端处理器")

    return RuntimeProfile(MANIFEST_ONLY, "仅声明 manifest 元数据和前端/配置项")
