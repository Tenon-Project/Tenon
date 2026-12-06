from __future__ import annotations

from src.apps.node_manager.node_client import runtime
from src.apps.node_manager.protocol import REMOTE_DESKTOP_CLOSE, REMOTE_DESKTOP_ERROR, REMOTE_DESKTOP_PREPARE, REMOTE_DESKTOP_READY
from src.util.logger import Log


@Log.catch
async def remote_desktop_prepare(consumer, event):
    await consumer.send_action(REMOTE_DESKTOP_PREPARE, event.get("payload") or {})


@Log.catch
async def remote_desktop_close(consumer, event):
    await consumer.send_action(REMOTE_DESKTOP_CLOSE, event.get("payload") or {})


@Log.catch
async def remote_desktop_ready(consumer, payload=None):
    await runtime.send_control_group(consumer, "remote_desktop_ready", payload or {})


@Log.catch
async def remote_desktop_error(consumer, payload=None):
    await runtime.send_control_group(consumer, "remote_desktop_error", payload or {})


REMOTE_DESKTOP_ACTIONS = {
    REMOTE_DESKTOP_READY: remote_desktop_ready,
    REMOTE_DESKTOP_ERROR: remote_desktop_error,
}
