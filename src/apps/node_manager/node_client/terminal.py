from __future__ import annotations

import os
import uuid

from src.apps.core.contracts.node_commands import NodeChannelMessage
from src.apps.core.realtime.node_command_bus import default_node_command_bus
from src.apps.node_manager.protocol import (
    TERMINAL_CLOSE_SESSION,
    TERMINAL_CREATE_SESSION,
    TERMINAL_INPUT,
    TERMINAL_LOGIN_FAILED,
    TERMINAL_NOT_ENABLED,
    TERMINAL_OUTPUT,
    TERMINAL_RESIZE,
)
from src.util.dictUtils import get_key_by_value
from src.util.logger import Log


MAX_TERMINAL_SESSIONS_PER_NODE = 64


def _discard_pending_for_sender(consumer, sender: str) -> int:
    pending = consumer._node_client__init_tty_queue
    removed = 0
    for index, pending_sender in list(pending.items()):
        if pending_sender == sender:
            pending.pop(index, None)
            removed += 1
    return removed


async def _notify_terminal_login_failed(consumer, sender: str) -> None:
    if not sender:
        return
    await default_node_command_bus.send_channel_event(
        sender,
        NodeChannelMessage(
            node_uuid=str(consumer._node_client__node_uuid),
            event_type="terminal_login_failed",
            payload={},
            payload_key="inline",
        ),
    )


def _stream_session_id(consumer) -> str:
    try:
        candidate_scope = consumer.scope
    except AttributeError:
        candidate_scope = {}
    scope = candidate_scope if isinstance(candidate_scope, dict) else {}
    route = scope.get("url_route")
    kwargs = route.get("kwargs") if isinstance(route, dict) else {}
    if not isinstance(kwargs, dict):
        return ""
    return str(kwargs.get("session_id") or "")


@Log.catch
async def connect_terminal(consumer, event):
    index = str(uuid.uuid1())
    sender = str(event.get("sender") or "")
    if not sender:
        Log.warning("终端连接请求缺少 sender channel")
        return

    pending = consumer._node_client__init_tty_queue
    sessions = consumer._node_client__tty_uuid
    if sender in sessions:
        Log.warning(f"{sender} 已拥有终端会话，拒绝重复创建")
        await _notify_terminal_login_failed(consumer, sender)
        return
    _discard_pending_for_sender(consumer, sender)
    if len(pending) + len(sessions) >= MAX_TERMINAL_SESSIONS_PER_NODE:
        if pending:
            evicted_index = next(iter(pending))
            evicted_sender = pending.pop(evicted_index)
            Log.warning(f"节点终端待创建会话已达上限，淘汰最旧请求 index={evicted_index}")
            await _notify_terminal_login_failed(consumer, evicted_sender)
        else:
            Log.warning("节点终端活动会话已达上限，拒绝新会话")
            await _notify_terminal_login_failed(consumer, sender)
            return
    pending[index] = sender
    await consumer.send_action(TERMINAL_CREATE_SESSION, {
        "index": index,
        "host": event.get("host"),
        "port": event.get("port"),
        "username": event.get("username"),
        "password_encrypted": event.get("password_encrypted"),
    })


@Log.catch
async def close_terminal(consumer, event):
    sender = event["sender"]
    cancelled_pending = _discard_pending_for_sender(consumer, sender)
    if sender in consumer._node_client__tty_uuid:
        await consumer.send_action(TERMINAL_CLOSE_SESSION, {
            "uuid": consumer._node_client__tty_uuid[sender],
        })
        sid = consumer._node_client__tty_uuid.pop(sender)
        fd = consumer._node_client__terminal_record_fd.pop(sid, None)
        if fd:
            fd.close()
        # 终端会话关闭事件：pop 成功即会话已终结（载荷不含认证信息）。
        try:
            from src.apps.core.events.host_publish import host_publish_plugin_event

            host_publish_plugin_event("terminal.session_closed", {
                "node_uuid": str(consumer._node_client__node_uuid),
                "session_id": str(sid),
                "sender": sender,
            })
        except Exception as exc:
            Log.warning(f"terminal.session_closed 发布失败 session={sid}: {exc}")
    elif cancelled_pending:
        Log.debug(f"已取消 {sender} 的待创建终端会话")
    else:
        Log.debug(f"{sender} does not own a terminal session")


@Log.catch
async def terminal_resize(consumer, event):
    sender = event["sender"]
    if sender in consumer._node_client__tty_uuid:
        await consumer.send_action(TERMINAL_RESIZE, {
            "uuid": consumer._node_client__tty_uuid[sender],
            "cols": event["cols"],
            "rows": event["rows"],
        })
    else:
        Log.warning(f"{sender} does not own a terminal session")


@Log.catch
async def input_command(consumer, event):
    sender = event["sender"]
    if sender in consumer._node_client__tty_uuid:
        await consumer.send_action(TERMINAL_INPUT, {
            "command": event["command"],
            "uuid": consumer._node_client__tty_uuid[sender],
        })
    else:
        Log.warning(f"{sender} does not own a terminal session")


@Log.catch
async def create_terminal_session(consumer, payload=None):
    data = payload or {}
    index = str(data.get("index") or data.get("server_session_id") or "")
    sid = str(data.get("uuid") or data.get("session_id") or "")
    sender = consumer._node_client__init_tty_queue.pop(index, None)
    if not sender or not sid:
        Log.warning(f"终端会话返回缺少 sender 或 session_id: index={index}, sid={sid}")
        if sid:
            # 被上限淘汰或重复投递的创建结果必须主动回收节点会话。
            await consumer.send_action(TERMINAL_CLOSE_SESSION, {"uuid": sid})
        return
    try:
        # 节点回传的会话 ID 会参与本地录制文件名；仅接收规范 UUID，避免
        # ``../``、绝对路径、NUL 或超长值逃出录制目录。
        sid = str(uuid.UUID(sid))
    except (AttributeError, TypeError, ValueError):
        Log.warning("终端会话返回了非法 session_id，拒绝创建录制文件")
        await _notify_terminal_login_failed(consumer, sender)
        return
    if len(consumer._node_client__tty_uuid) >= MAX_TERMINAL_SESSIONS_PER_NODE:
        Log.warning(f"节点终端活动会话已达上限，回收新会话 session={sid}")
        await consumer.send_action(TERMINAL_CLOSE_SESSION, {"uuid": sid})
        await _notify_terminal_login_failed(consumer, sender)
        return
    consumer._node_client__tty_uuid[sender] = sid
    # 终端会话创建事件：录制会话成功落映射后广播（载荷不含认证信息）。
    try:
        from src.apps.core.events.host_publish import host_publish_plugin_event

        host_publish_plugin_event("terminal.session_created", {
            "node_uuid": str(consumer._node_client__node_uuid),
            "session_id": sid,
            "sender": sender,
        })
    except Exception as exc:
        Log.warning(f"terminal.session_created 发布失败 session={sid}: {exc}")
    os.makedirs(consumer._node_client__node_terminal_record_dir, exist_ok=True)
    record_path = os.path.join(consumer._node_client__node_terminal_record_dir, f"{sid}.cast")
    record_dir = os.path.realpath(consumer._node_client__node_terminal_record_dir)
    if os.path.commonpath((record_dir, os.path.realpath(record_path))) != record_dir:
        consumer._node_client__tty_uuid.pop(sender, None)
        Log.warning("终端录制路径越界，拒绝创建会话")
        await _notify_terminal_login_failed(consumer, sender)
        return
    try:
        consumer._node_client__terminal_record_fd[sid] = open(record_path, "a", encoding="utf-8")
    except Exception as exc:
        Log.warning(f"打开终端录制文件失败 session={sid}: {exc}")
    await terminal_ready(consumer, sid)


@Log.catch
async def handle_terminal_login_failed(consumer, payload=None):
    data = payload or {}
    index = str(data.get("index") or data.get("server_session_id") or "")
    sender = consumer._node_client__init_tty_queue.pop(index, None)
    if sender:
        await default_node_command_bus.send_channel_event(
            sender,
            NodeChannelMessage(
                node_uuid=str(consumer._node_client__node_uuid),
                event_type="terminal_login_failed",
                payload={},
                payload_key="inline",
            ),
        )


@Log.catch
async def terminal_ready(consumer, sid):
    channel = get_key_by_value(consumer._node_client__tty_uuid, sid, True)
    if channel:
        await default_node_command_bus.send_channel_event(
            channel,
            NodeChannelMessage(
                node_uuid=str(consumer._node_client__node_uuid),
                event_type="terminal_ready",
                payload={},
                extra=(("session_id", sid),),
            ),
        )


@Log.catch
async def terminal_not_enabled(consumer, payload=None):
    data = payload or {}
    index = str(data.get("index") or data.get("server_session_id") or "")
    sender = consumer._node_client__init_tty_queue.pop(index, None)
    if sender:
        await default_node_command_bus.send_channel_event(
            sender,
            NodeChannelMessage(
                node_uuid=str(consumer._node_client__node_uuid),
                event_type="terminal_login_failed",
                payload={},
                payload_key="inline",
            ),
        )


@Log.catch
async def handle_terminal_output(consumer, payload=None):
    data = payload or {}
    sid = str(data.get("uuid") or data.get("session_id") or data.get("server_session_id") or "")
    output = data.get("output", data.get("data", ""))
    if not sid:
        return
    expected_sid = _stream_session_id(consumer)
    if expected_sid and sid != expected_sid:
        Log.warning(
            f"终端流会话不匹配，拒绝输出 expected={expected_sid}, received={sid}"
        )
        return
    fd = consumer._node_client__terminal_record_fd.get(sid)
    if fd:
        try:
            fd.write(output)
            fd.flush()
        except Exception as exc:
            Log.warning(f"终端录制写入失败 session={sid}: {exc}")
    channel = get_key_by_value(consumer._node_client__tty_uuid, sid, True)
    if channel:
        await default_node_command_bus.send_channel_event(
            channel,
            NodeChannelMessage(
                node_uuid=str(consumer._node_client__node_uuid),
                event_type="terminal_output",
                payload={"output": output},
                payload_key="inline",
            ),
        )


async def close_terminal_resources(consumer):
    for fd in list(consumer._node_client__terminal_record_fd.values()):
        try:
            fd.close()
        except Exception as exc:
            Log.warning(f"关闭终端录制资源失败: {exc}")
    consumer._node_client__terminal_record_fd.clear()
    consumer._node_client__tty_uuid.clear()
    consumer._node_client__init_tty_queue.clear()


TERMINAL_ACTIONS = {
    TERMINAL_LOGIN_FAILED: handle_terminal_login_failed,
    TERMINAL_NOT_ENABLED: terminal_not_enabled,
    TERMINAL_OUTPUT: handle_terminal_output,
}
