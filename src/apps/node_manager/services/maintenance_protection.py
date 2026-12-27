"""维护资源保护裁决，不依赖资源名称字符串。"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

from django.db.models import Q

from src.apps.node_manager.models import MaintenanceProtectionRule


@dataclass(frozen=True)
class ProtectionDecision:
    """本地保护规则的裁决结果。"""

    protected: bool
    reason: str = ""
    rule_id: int | None = None


@dataclass(frozen=True)
class PluginProtectionDecision:
    """插件保护 Hook 对单个候选资源的裁决结果。"""

    protected: bool
    reason: str = ""


def is_protected(node_uuid: str, resource_type: str, resource_id: str, labels: dict[str, str]) -> ProtectionDecision:
    """按启用的维护保护规则判断资源是否受保护。"""
    rules = MaintenanceProtectionRule.objects.filter(
        enabled=True, resource_type=resource_type,
    ).filter(Q(scope="global") | Q(scope="node", node_id=node_uuid))
    for rule in rules:
        selector = rule.selector if isinstance(rule.selector, dict) else {}
        required_labels = selector.get("labels")
        if isinstance(required_labels, dict) and all(str(labels.get(str(key))) == str(value) for key, value in required_labels.items()):
            return ProtectionDecision(True, "policy", rule.pk)
        ids = selector.get("resource_ids")
        if isinstance(ids, list) and resource_id in {str(item) for item in ids}:
            return ProtectionDecision(True, "policy", rule.pk)
    return ProtectionDecision(False)


def plugin_protected_resources(
    node_uuid: str,
    resources: Iterable[tuple[str, str, dict[str, str]]],
) -> dict[tuple[str, str], PluginProtectionDecision]:
    """请求声明过保护 Hook 的插件，畸形或失败响应一律保守保护本次候选资源。"""
    from src.apps.node_manager.services.maintenance_hooks import (
        MaintenanceProtectionResource,
        MaintenanceProtectionResourcesPayload,
    )

    candidates = tuple(resources)
    if not candidates:
        return {}
    candidate_keys = {(resource_type, resource_id) for resource_type, resource_id, _labels in candidates}
    payload = MaintenanceProtectionResourcesPayload(
        node_uuid=node_uuid,
        resources=tuple(
            MaintenanceProtectionResource(
                resource_type=resource_type,
                resource_id=resource_id,
                labels=dict(labels),
            )
            for resource_type, resource_id, labels in candidates
        ),
    ).to_data()
    try:
        from src.apps.plugin.core.registry import PluginRegistry
        registry = PluginRegistry()
        plugins = tuple(sorted(
            plugin_id for plugin_id, hooks in registry.get_all_plugin_hooks().items()
            if "node.maintenance.protection.resources" in hooks
        ))
    except Exception:
        return {}
    decisions: dict[tuple[str, str], PluginProtectionDecision] = {}
    for plugin_id in plugins:
        try:
            raw = registry.trigger_plugin_hook("system", plugin_id, "node.maintenance.protection.resources", payload)
            if not isinstance(raw, dict) or raw.get("ok", True) is not True:
                raise ValueError("plugin_protection_response_invalid")
            items = raw.get("protected_resources", [])
            if not isinstance(items, list) or len(items) > len(candidates):
                raise ValueError("plugin_protection_response_invalid")
            for item in items:
                if not isinstance(item, dict) or set(item) - {"resource_type", "resource_id", "reason"}:
                    raise ValueError("plugin_protection_response_invalid")
                resource_type, resource_id = item.get("resource_type"), item.get("resource_id")
                if not isinstance(resource_type, str) or not isinstance(resource_id, str) or (resource_type, resource_id) not in candidate_keys:
                    raise ValueError("plugin_protection_response_invalid")
                reason = item.get("reason", "plugin")
                if not isinstance(reason, str) or len(reason) > 128:
                    raise ValueError("plugin_protection_response_invalid")
                decisions[(resource_type, resource_id)] = PluginProtectionDecision(True, f"plugin:{plugin_id}:{reason or 'protected'}")
        except Exception:
            for key in candidate_keys:
                decisions.setdefault(key, PluginProtectionDecision(True, f"plugin:{plugin_id}:unavailable"))
    return decisions
