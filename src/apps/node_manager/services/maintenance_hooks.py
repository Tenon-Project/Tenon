"""维护模式到领域插件的类型化 Hook 边界。"""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from typing import Any

from django.db import transaction
from django.utils import timezone

from src.apps.node_manager.models import MaintenanceHookRun, NodeMaintenanceWindow


HOOK_NAMES = frozenset({
    "node.maintenance.precheck", "node.maintenance.drain.request", "node.maintenance.drain.status",
    "node.maintenance.protection.resources", "node.maintenance.health.check", "node.maintenance.entered",
    "node.maintenance.exiting", "node.maintenance.exited",
})


@dataclass(frozen=True)
class MaintenanceHookPayload:
    window_id: str
    node_uuid: str
    reason: str
    task_strategy: str
    phase: str

    def to_data(self) -> dict[str, str]:
        return asdict(self)


@dataclass(frozen=True)
class MaintenanceHookOutcome:
    plugin_id: str
    hook_name: str
    ok: bool
    result: dict[str, object]


@dataclass(frozen=True)
class MaintenanceProtectionResource:
    resource_type: str
    resource_id: str
    labels: dict[str, str]

    def to_data(self) -> dict[str, object]:
        return {
            "resource_type": self.resource_type,
            "resource_id": self.resource_id,
            "labels": dict(self.labels),
        }


@dataclass(frozen=True)
class MaintenanceProtectionResourcesPayload:
    node_uuid: str
    resources: tuple[MaintenanceProtectionResource, ...]

    def to_data(self) -> dict[str, object]:
        return {
            "node_uuid": self.node_uuid,
            "resources": [resource.to_data() for resource in self.resources],
        }


def _summary(value: object) -> dict[str, object]:
    if not isinstance(value, dict):
        return {"value_type": type(value).__name__}
    encoded = json.dumps(value, ensure_ascii=True, separators=(",", ":"))
    if len(encoded) > 16384:
        return {"truncated": True, "size": len(encoded)}
    return value


class MaintenanceHookService:
    @staticmethod
    def _targets(hook_name: str) -> tuple[str, ...]:
        if hook_name not in HOOK_NAMES:
            raise ValueError("未知维护 Hook")
        from src.apps.plugin.core.registry import PluginRegistry
        registered = PluginRegistry().get_all_plugin_hooks()
        return tuple(sorted(plugin_id for plugin_id, hooks in registered.items() if hook_name in hooks))

    @classmethod
    def execute(cls, *, window_id: str, hook_name: str) -> tuple[MaintenanceHookOutcome, ...]:
        window = NodeMaintenanceWindow.objects.select_related("node").get(window_id=window_id)
        payload = MaintenanceHookPayload(
            window_id=str(window.window_id), node_uuid=str(window.node_id), reason=window.reason,
            task_strategy=window.task_strategy, phase=hook_name.rsplit(".", 1)[-1],
        )
        targets = cls._targets(hook_name)
        outcomes: list[MaintenanceHookOutcome] = []
        for plugin_id in targets:
            with transaction.atomic():
                latest_attempt = MaintenanceHookRun.objects.filter(
                    window=window, plugin_id=plugin_id, hook_name=hook_name,
                ).order_by("-attempt").values_list("attempt", flat=True).first() or 0
                record = MaintenanceHookRun.objects.create(
                    window=window, plugin_id=plugin_id, hook_name=hook_name, attempt=latest_attempt + 1,
                    request_summary=payload.to_data(),
                )
            try:
                from src.apps.plugin.core.registry import PluginRegistry
                raw = PluginRegistry().trigger_plugin_hook("system", plugin_id, hook_name, payload.to_data())
                result = _summary(raw)
                ok = bool(result.get("ok", True))
                error_message = "" if ok else str(result.get("error") or "插件拒绝维护 Hook")[:1024]
            except Exception as exc:
                result, ok, error_message = {}, False, str(exc)[:1024]
            MaintenanceHookRun.objects.filter(hook_run_id=record.hook_run_id).update(
                status=MaintenanceHookRun.Status.SUCCEEDED if ok else MaintenanceHookRun.Status.FAILED,
                result_summary=result, error_message=error_message, completed_at=timezone.now(),
            )
            outcomes.append(MaintenanceHookOutcome(plugin_id, hook_name, ok, result))
        return tuple(outcomes)
