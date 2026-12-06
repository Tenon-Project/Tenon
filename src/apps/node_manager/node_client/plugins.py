from __future__ import annotations

import re
from typing import Protocol

from asgiref.sync import sync_to_async

from src.apps.node_manager.protocol import (
    PLUGIN_SYNC,
    PLUGIN_SYNC_RESULT,
    PLUGIN_RUNTIME_LOG,
    PLUGIN_UNINSTALL,
    PLUGIN_UNINSTALL_RESULT,
)
from src.util.logger import Log


_PLUGIN_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_PLUGIN_LOG_EVENT_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_PLUGIN_LOG_LEVELS = frozenset({"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"})


class _NodePluginRuntimeState(Protocol):
    """声明插件运行时同步所需的节点状态。"""

    safe_flags: dict[str, object]


class _PluginRuntimeConsumer(Protocol):
    """声明插件运行时同步所需的节点 Consumer 字段。"""

    _node_client__node_uuid: str
    _node_client__node: _NodePluginRuntimeState

    async def send_action(self, action: str, payload: dict[str, object]) -> None:
        """向节点发送一个已注册动作。"""


async def sync_plugin_runtime_state(consumer: _PluginRuntimeConsumer) -> None:
    """仅在节点启用插件运行时时同步禁用和待卸载插件。"""
    from src.apps.plugin.core.manager import plugin_manager
    if not bool(consumer._node_client__node.safe_flags.get('load_plugins', False)):
        Log.debug(
            f"节点 {consumer._node_client__node_uuid} 未启用插件运行时，跳过插件状态同步"
        )
        return
    try:
        node_uuid = str(consumer._node_client__node_uuid)
        await sync_to_async(plugin_manager.sync_enabled_node_plugins_for_node, thread_sensitive=True)(node_uuid)
        await sync_to_async(plugin_manager.sync_disabled_plugins_for_node, thread_sensitive=True)(node_uuid)
        await sync_to_async(plugin_manager.check_pending_uninstalls_for_node, thread_sensitive=True)(node_uuid)
    except Exception as exc:
        Log.warning(f"同步节点插件运行时状态时出错: {exc}")


@Log.catch
async def plugin_sync(
    consumer: _PluginRuntimeConsumer,
    event: dict[str, object],
) -> None:
    """把 Panel 生成的 bundle payload 通过签名动作下发到节点。"""
    fields = (
        "plugin_id",
        "version",
        "bundle_url",
        "sha256",
        "size_bytes",
        "archive_format",
        "sync_request_id",
        "signature_schema",
        "signature_scheme",
        "signing_key_id",
        "bundle_signature",
        "signature_issued_at",
        "signature_expires_at",
    )
    payload = {field: event.get(field) for field in fields}
    if not all(payload.get(field) not in (None, "") for field in fields):
        Log.warning("收到节点插件同步命令但 payload 不完整")
        return
    await consumer.send_action(PLUGIN_SYNC, payload)


@Log.catch
async def plugin_sync_result(
    consumer: _PluginRuntimeConsumer,
    payload: dict[str, object] | None = None,
) -> None:
    """把节点插件同步 ACK 交回通用插件管理器。"""
    payload = payload if isinstance(payload, dict) else {}
    plugin_id = str(payload.get("plugin_id") or "")
    if not plugin_id:
        Log.warning("节点返回插件同步结果但缺少 plugin_id")
        return
    from src.apps.plugin.core.manager import plugin_manager
    await sync_to_async(plugin_manager.handle_node_plugin_sync_result, thread_sensitive=True)(
        plugin_id=plugin_id,
        node_uuid=str(consumer._node_client__node_uuid),
        version=str(payload.get("version") or ""),
        ok=bool(payload.get("ok")),
        changed=bool(payload.get("changed")),
        error=str(payload.get("error") or ""),
        request_id=str(payload.get("sync_request_id") or ""),
    )


@Log.catch
async def plugin_runtime_log(
    consumer: _PluginRuntimeConsumer,
    payload: dict[str, object] | None = None,
) -> None:
    """接收节点隔离工作进程的脱敏、限流运行日志。"""
    data = payload if isinstance(payload, dict) else {}
    allowed_fields = {"plugin_id", "level", "event", "message", "sequence", "timestamp"}
    if set(data) - allowed_fields:
        Log.warning("节点插件运行日志包含未知字段")
        return
    plugin_id = str(data.get("plugin_id") or "").strip()
    level = str(data.get("level") or "INFO").upper()
    event = str(data.get("event") or "runtime").strip()
    message = str(data.get("message") or "")
    sequence = data.get("sequence")
    timestamp = data.get("timestamp")
    if (
        not _PLUGIN_ID_RE.fullmatch(plugin_id)
        or level not in _PLUGIN_LOG_LEVELS
        or not _PLUGIN_LOG_EVENT_RE.fullmatch(event)
        or len(message) > 4096
        or isinstance(sequence, bool)
        or not isinstance(sequence, int)
        or sequence < 1
        or isinstance(timestamp, bool)
        or not isinstance(timestamp, (int, float))
    ):
        Log.warning("节点插件运行日志格式非法")
        return
    node_uuid = str(consumer._node_client__node_uuid)
    log_message = f"节点 {node_uuid} 插件 {plugin_id} [{event}] {message}"
    log_method = {
        "DEBUG": Log.debug,
        "INFO": Log.info,
        "WARNING": Log.warning,
        "ERROR": Log.error,
        "CRITICAL": Log.critical,
    }[level]
    log_method(log_message)


@Log.catch
async def plugin_uninstall(consumer, event):
    plugin_id = event.get("plugin_id")
    if not plugin_id:
        Log.warning("收到插件卸载命令但缺少 plugin_id")
        return
    Log.info(f"收到插件卸载命令，插件: {plugin_id}，正在通知节点端卸载...")
    await consumer.send_action(PLUGIN_UNINSTALL, {
        "plugin_id": plugin_id,
        "uninstall_request_id": event.get("uninstall_request_id"),
        "remove_files": event.get("remove_files", True),
        "remove_venv": event.get("remove_venv", True),
    })


@Log.catch
async def plugin_uninstall_result(consumer, payload=None):
    payload = payload if isinstance(payload, dict) else {}
    plugin_id = payload.get("plugin_id")
    if not plugin_id:
        Log.warning("节点返回插件卸载结果但缺少 plugin_id")
        return
    from src.apps.plugin.core.manager import plugin_manager
    await sync_to_async(plugin_manager.handle_uninstall_result, thread_sensitive=True)(
        plugin_id=plugin_id,
        node_uuid=str(consumer._node_client__node_uuid),
        ok=bool(payload.get("ok")),
        error=str(payload.get("error") or ""),
        request_id=payload.get("uninstall_request_id"),
    )


PLUGIN_ACTIONS = {
    PLUGIN_SYNC_RESULT: plugin_sync_result,
    PLUGIN_RUNTIME_LOG: plugin_runtime_log,
    PLUGIN_UNINSTALL_RESULT: plugin_uninstall_result,
}
