from __future__ import annotations

from asgiref.sync import sync_to_async

from src.util.logger import Log


async def _record_upgrade_event(consumer, data: dict, action_status: str) -> None:
    if not isinstance(data, dict):
        return
    request_id = str(data.get("request_id") or "").strip()
    if not request_id:
        return
    node_uuid = str(consumer._node_client__node_uuid or "")
    if not node_uuid:
        return
    from src.apps.node_manager.services.agent_upgrade import AgentUpgradeService
    await sync_to_async(AgentUpgradeService.handle_node_event, thread_sensitive=True)(node_uuid, data, action_status)


@Log.catch
async def upgrade_started(consumer, data: dict) -> None:
    await _record_upgrade_event(consumer, data, "started")


@Log.catch
async def upgrade_progress(consumer, data: dict) -> None:
    await _record_upgrade_event(consumer, data, "progress")


@Log.catch
async def upgrade_completed(consumer, data: dict) -> None:
    await _record_upgrade_event(consumer, data, "completed")


@Log.catch
async def upgrade_failed(consumer, data: dict) -> None:
    await _record_upgrade_event(consumer, data, "failed")
