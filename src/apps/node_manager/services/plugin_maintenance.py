import hashlib

from django.db import transaction

from src.apps.node_manager.models import NodeMaintenanceWindow
from src.apps.node_manager.services.maintenance_mode import NodeMaintenanceModeService
from src.apps.plugin.models import Plugin


def owner_prefix(plugin_id: str) -> str:
    return "plugin:" + hashlib.sha256(plugin_id.encode()).hexdigest()[:32] + ":"


def cleanup_disabled_plugin_leases() -> int:
    owners = {owner_prefix(name): (name, status) for name, status in Plugin.objects.values_list("name", "status")}
    active = {prefix for prefix, (_name, status) in owners.items() if status == "enabled"}
    windows = NodeMaintenanceWindow.objects.filter(requested_by=None, idempotency_key__startswith="plugin:").exclude(status__in=("completed", "cancelled")).order_by("window_id")
    changed = 0
    for candidate in windows.iterator(chunk_size=100):
        parts = candidate.idempotency_key.split(":")
        if len(parts) != 3 or len(parts[1]) != 32 or "plugin:" + parts[1] + ":" in active:
            continue
        with transaction.atomic():
            owner = owners.get("plugin:" + parts[1] + ":")
            plugin = Plugin.objects.select_for_update().filter(name=owner[0]).first() if owner else None
            if plugin is not None and plugin.status == "enabled":
                continue
            window = NodeMaintenanceWindow.objects.select_for_update().get(pk=candidate.pk)
            if window.status in {"completed", "cancelled"}:
                continue
            window.status = "exiting"
            window.save(update_fields=["status"])
            transaction.on_commit(lambda key=str(window.window_id): NodeMaintenanceModeService.process_exit(key))
        changed += 1
        if changed >= 10:
            break
    return changed
