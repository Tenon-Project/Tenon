from __future__ import annotations

import base64
import hashlib
import json
import time
from dataclasses import dataclass
from typing import Any

from asgiref.sync import sync_to_async
from cryptography.fernet import Fernet

from src.apps.core.contracts.node_commands import NodeChannelMessage, NodeCommandResult
from src.apps.core.realtime.node_command_bus import default_node_command_bus
from src.apps.node_manager.models import Node_TerminalRecord
from src.apps.node_manager.protocol import (
    TERMINAL_CLOSE,
    TERMINAL_INPUT,
    TERMINAL_LOGIN,
    TERMINAL_LOGIN_FAILED,
    TERMINAL_OUTPUT,
    TERMINAL_READY,
    TERMINAL_RESIZE,
)
from src.apps.node_manager.utils.nodeEventUtil import createEvent, createPhase, stopEvent
from src.apps.node_manager.utils.nodeUtil import get_node_token_secret
from src.apps.performance.enforcer import BackpressureEnforcer
from src.util.logger import Log
from src.util.permissions import PERM_TERMINAL, PERM_TERMINAL_PIVOT
from src.util.rsaUtils import decrypt_password


class TerminalCredentialError(RuntimeError):
    pass


@dataclass(frozen=True)
class TerminalCredentialService:
    ttl_seconds: int

    def password_from_payload(self, payload: Any) -> str:
        data = payload if isinstance(payload, dict) else {}
        encrypted_password = data.get("encrypted_password")
        if encrypted_password:
            try:
                return decrypt_password(encrypted_password)
            except Exception as exc:
                Log.warning(f"终端SSH密码解密失败: {exc}")
                raise TerminalCredentialError("终端SSH密码解密失败") from exc
        if "password" in data:
            raise TerminalCredentialError("终端SSH密码必须使用 encrypted_password 传输")
        return ""

    def encrypt_for_node(self, node, password: str | None) -> str:
        if password in (None, ""):
            return ""
        node_token = get_node_token_secret(node)
        if not node_token:
            raise TerminalCredentialError("无法获取节点密钥，拒绝转发终端密码")
        key = base64.urlsafe_b64encode(hashlib.sha256(node_token.encode("utf-8")).digest())
        issued_at = int(time.time())
        token_payload = {
            "password": str(password),
            "issued_at": issued_at,
            "expires_at": issued_at + self.ttl_seconds,
        }
        return Fernet(key).encrypt(
            json.dumps(token_payload, separators=(",", ":")).encode("utf-8")
        ).decode("utf-8")


TERMINAL_CREDENTIAL_TTL_SECONDS = 30
terminal_credential_service = TerminalCredentialService(ttl_seconds=TERMINAL_CREDENTIAL_TTL_SECONDS)


async def send_fire_and_forget_to_node(
        consumer,
        event_type: str,
        data: dict,
) -> NodeCommandResult:
    """派发无需节点响应的控制消息，并在入队后立即释放背压许可。"""
    node_uuid = str(consumer._node_control__node_uuid)
    try:
        result = await default_node_command_bus.send_channel_message(
            NodeChannelMessage(
                node_uuid=node_uuid,
                event_type=event_type,
                payload=dict(data),
                payload_key="inline",
            )
        )
    except BaseException:
        # send_channel_message 的外部异常只会发生在获取许可之后；这些消息没有
        # 响应桥可以回收许可，因此异常路径也必须在此释放。
        await sync_to_async(
            BackpressureEnforcer.decrement_pending,
            thread_sensitive=False,
        )(node_uuid)
        raise
    if result.status != "failed":
        await sync_to_async(
            BackpressureEnforcer.decrement_pending,
            thread_sensitive=False,
        )(node_uuid)
    return result


async def _send_dispatch_failure(
        consumer,
        event_type: str,
        result: NodeCommandResult | None = None,
) -> None:
    code = (
        result.message
        if result is not None and result.message
        else "TERMINAL_DISPATCH_FAILED"
    )
    if event_type == "connect_terminal":
        await consumer.send_action(TERMINAL_LOGIN_FAILED)
        return
    await consumer.send_action("terminal:error", {
        "code": code,
        "operation": event_type,
    })


async def _dispatch_terminal_command(consumer, event_type: str, data: dict) -> bool:
    try:
        result = await consumer.send_group_to_client(event_type, data)
    except Exception as exc:
        Log.warning(f"终端命令派发失败 operation={event_type}: {exc}")
        await _send_dispatch_failure(consumer, event_type)
        return False
    if isinstance(result, NodeCommandResult) and result.status in {"failed", "timeout"}:
        Log.warning(
            f"终端命令派发被拒绝 operation={event_type}, code={result.message or result.status}"
        )
        await _send_dispatch_failure(consumer, event_type, result)
        return False
    return True


async def _finish_terminal_event(consumer, phase: str | None = None) -> None:
    """尽力结束审计事件，并始终清理当前 consumer 的终端状态。"""
    event = consumer._node_control__terminal_connect_event
    if event is not None and phase:
        try:
            await createPhase(event, phase)
        except Exception as exc:
            Log.warning(f"记录终端审计阶段失败: {exc}")
    if event is not None:
        try:
            await stopEvent(event)
        except Exception as exc:
            Log.warning(f"结束终端审计事件失败: {exc}")
    consumer._node_control__connect_terminal_flag = False
    consumer._node_control__terminal_connect_event = None


async def terminal_output(consumer, event):
    await consumer.send_action(TERMINAL_OUTPUT, event["output"])


async def terminal_ready(consumer, event):
    if (
        not consumer._node_control__connect_terminal_flag
        or consumer._node_control__terminal_connect_event is None
    ):
        Log.debug("忽略已关闭终端的迟到 ready 事件")
        return
    await createPhase(consumer._node_control__terminal_connect_event, "终端就绪")
    await Node_TerminalRecord.objects.acreate(
        user=consumer._node_control__user,
        user_ip_address=consumer._node_control__clientIP,
        node=consumer._node_control__node,
        session_id=event["session_id"],
    )
    await consumer.send_action(TERMINAL_READY)


async def terminal_login_failed(consumer, event):
    await _finish_terminal_event(consumer, "终端SSH登录失败")
    await consumer.send_action(TERMINAL_LOGIN_FAILED)


async def terminal_input(consumer, command):
    if not consumer._node_control__connect_terminal_flag:
        raise RuntimeError("Terminal not connected")
    if not await consumer.has_permission(PERM_TERMINAL):
        raise PermissionError("当前无终端权限")
    await _dispatch_terminal_command(consumer, "input_command", {
        "command": command,
        "sender": consumer.channel_name,
    })


async def terminal_login(consumer, payload: dict) -> None:
    """处理终端登录请求 — 校验权限、生成节点加密凭据并下发 SSH 目标。

    默认 SSH 目标为节点自身（127.0.0.1）。任意目标地址需 ``terminal.pivot``
    权限，并通过 SSRF 校验阻断私网/保留 IP，避免节点被用作 SSH 跳板。

    :param consumer: 节点控制 consumer 实例
    :param payload: 浏览器提交的终端登录载荷，可含 host/port/username/encrypted_password
    :raises RuntimeError: 终端已连接
    :raises PermissionError: 缺少终端权限或跳板权限，或 SSH 目标被 SSRF 策略拦截
    """
    if consumer._node_control__connect_terminal_flag:
        raise RuntimeError("Terminal is already connected")
    if not await consumer.has_permission(PERM_TERMINAL):
        raise PermissionError("当前无终端权限")
    node_base_info = consumer._node_control__node_base_info
    password = terminal_credential_service.password_from_payload(payload)
    encrypted_password = terminal_credential_service.encrypt_for_node(consumer._node_control__node, password)

    # 默认只连节点自身；指定其他目标时必须持有 terminal.pivot 权限并通过 SSRF 校验
    raw_host = str(payload.get("host", "")).strip()
    target_port = payload.get("port", 22)
    if raw_host and raw_host not in ("127.0.0.1", "localhost", "::1"):
        if not await consumer.has_permission(PERM_TERMINAL_PIVOT):
            raise PermissionError("当前无权限通过节点 SSH 到任意主机")
        from src.apps.core.validation.network_rules import resolve_outbound_host, SSRFBlockedError
        try:
            target_port = int(target_port)
            target_host = resolve_outbound_host(raw_host, target_port).address
        except SSRFBlockedError as exc:
            raise PermissionError(f"SSH 目标不安全: {exc}") from exc
        except (TypeError, ValueError) as exc:
            raise PermissionError("SSH 目标端口无效") from exc
    else:
        target_host = "127.0.0.1"

    consumer._node_control__terminal_connect_event = await createEvent(
        node=consumer._node_control__node,
        type="终端连接",
        desc=f"用户: {consumer._node_control__user.userName}({consumer._node_control__user.id})",
    )
    consumer._node_control__connect_terminal_flag = True
    try:
        if node_base_info.system != "Windows":
            await createPhase(
                consumer._node_control__terminal_connect_event,
                f"发起SSH登录，用户名: {payload.get('username')}",
            )
        dispatched = await _dispatch_terminal_command(consumer, "connect_terminal", {
            "host": target_host,
            "port": target_port,
            "username": payload.get("username"),
            "password_encrypted": encrypted_password,
            "sender": consumer.channel_name,
        })
        if not dispatched:
            await _finish_terminal_event(consumer, "终端连接派发失败")
    except Exception:
        await _finish_terminal_event(consumer, "终端连接失败")
        raise


async def terminal_resize(consumer, payload):
    if not consumer._node_control__connect_terminal_flag:
        raise RuntimeError("Terminal not connected")
    if not await consumer.has_permission(PERM_TERMINAL):
        raise PermissionError("当前无终端权限")
    await _dispatch_terminal_command(consumer, "terminal_resize", {
        "sender": consumer.channel_name,
        "cols": payload["cols"],
        "rows": payload["rows"],
    })


async def close_terminal(consumer):
    if not consumer._node_control__connect_terminal_flag:
        raise RuntimeError("Terminal not connected")
    dispatched = await _dispatch_terminal_command(consumer, "close_terminal", {
        "sender": consumer.channel_name,
    })
    phase = (
        "终端连接关闭(用户发起)"
        if dispatched
        else "终端连接关闭(派发失败)"
    )
    await _finish_terminal_event(consumer, phase)


TERMINAL_ACTIONS = {
    TERMINAL_INPUT: terminal_input,
    TERMINAL_LOGIN: terminal_login,
    TERMINAL_RESIZE: terminal_resize,
    TERMINAL_CLOSE: close_terminal,
}
