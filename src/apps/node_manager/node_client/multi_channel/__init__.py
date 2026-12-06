"""Multi-channel WebSocket consumers for node→panel connections.

节点多通道协议适配器。4 个通道（control/telemetry/terminal_stream/command_stream）
共享同一个 NodeSession，通过 NodeChannelRegistry 路由消息。

control 通道是主通道：
- 处理 node:handshake / node:heartbeat
- 建立 NodeSession + online lock
- 作为其它通道断开时的 fallback

telemetry 通道：
- 高频遥测数据（node:upload_running_data 等）
- 不建立 session，复用 control 通道的 session

terminal_stream / command_stream 通道：
- 按 session_id / task_uuid 建立独立连接
- 不建立 session，仅转发消息到对应 handler
"""
from __future__ import annotations

import asyncio
import json
import os
from types import MappingProxyType
from typing import Any

from asgiref.sync import sync_to_async
from channels.exceptions import StopConsumer
from django.apps import apps
from django.core.cache import cache
from django.utils import timezone

from src.apps.core.audit.publisher import default_audit_publisher
from src.apps.group.group_task.api import group_task
from src.apps.node_manager.models import Node, Node_BaseInfo, Node_Event
from src.apps.node_manager.node_client import commands, files, plugins, process, remote_desktop, runtime, telemetry, terminal
from src.apps.node_manager.node_client.channel_registry import (
    register_channel as _register_channel,
    unregister_channel as _unregister_channel,
    get_channel_consumer,
    get_control_consumer,
)
from src.apps.node_manager.node_client.registry import WEBSOCKET_ACTIONS as _ALL_WS_ACTIONS
from src.apps.node_manager.protocol import NODE_INIT_CONFIG
from src.apps.node_manager.services.node_session import NodeSession
from src.apps.screen.utils import screenUtil
from src.apps.setting.entity import Config
from Tenon.consumers.AsyncConsumer import AsyncBaseConsumer
from src.util.cache_keys import (
    CACHE_KEY_NODE_ONLINE,
    CACHE_PREFIX_NODE_SERVICE_ENDPOINT,
    CHANNEL_NODE_CLIENT,
)
from src.util.logger import Log
from src.util.signUtil import needs_signature, verify_signature


_NODE_SESSIONS: dict[str, NodeSession] = {}
"""node_uuid → NodeSession — 仅在 control 通道建立时创建"""


async def _mark_system_operation_node_online(node_uuid: str) -> None:
    """多通道 control 重连也必须驱动受控电源操作的完成状态机。"""
    from src.apps.node_manager.services.system_operations import NodeSystemOperationService
    await sync_to_async(NodeSystemOperationService.mark_node_online, thread_sensitive=True)(node_uuid)

SECONDARY_CHANNEL_RETRY_CLOSE_CODE = 4409
"""认证有效但 control 会话尚未就绪，次通道应独立退避重连。"""


def get_node_session(node_uuid: str) -> NodeSession | None:
    return _NODE_SESSIONS.get(node_uuid)


async def _release_stale_control(
    node_uuid: str,
    control: AsyncBaseConsumer | None,
    session: NodeSession | None,
) -> None:
    if control is not None:
        control._node_client__closing = True
        runtime.cancel_runtime_tasks(control)
        _unregister_channel(node_uuid, "control", control)
    if session is not None:
        if _NODE_SESSIONS.get(node_uuid) is session:
            _NODE_SESSIONS.pop(node_uuid, None)
        if control is not None and control._node_client__session is session:
            control._node_client__session = None
        try:
            await session.cleanup("控制连接已由恢复连接替换")
        except Exception as exc:
            Log.warning(f"旧节点会话资源清理失败: {type(exc).__name__}")


_CONTROL_ACTIONS = _ALL_WS_ACTIONS

_TELEMETRY_ACTIONS = MappingProxyType({
    act: handler
    for act, handler in _ALL_WS_ACTIONS.items()
    if act in (
        "node:upload_running_data",
        "node:refresh_info",
        "node:upload_msg",
        "node:upload_mig_inventory",
        "panel:per_proc_gpu_batch",
        "drift:probe_result",
    )
})

_TERMINAL_ACTIONS = MappingProxyType({
    act: handler
    for act, handler in _ALL_WS_ACTIONS.items()
    if act in (
        "terminal:output",
        "terminal:return_session",
        "terminal:login_failed",
        "safe:Terminal_not_enabled",
    )
})

_COMMAND_ACTIONS = MappingProxyType({
    act: handler
    for act, handler in _ALL_WS_ACTIONS.items()
    if act in (
        "execute:start",
        "execute:output",
        "execute:stdout_chunk",
        "execute:stop",
        "task:process_start",
        "task:process_output",
        "task:process_stop",
        "file_download:success",
        "file_download:failure",
        "file:deploy_bundle_progress",
        "file:deploy_bundle_complete",
        "panel:exec_shell_single_output",
        "panel:exec_shell_single_completed",
        "panel:artifact_upload_result",
    )
})


class MultiChannelNodeConsumer(AsyncBaseConsumer):
    """多通道路由 Consumer 基类。

    子类只需设置 ``channel_name`` 和 ``actions``。
    认证、消息分发、断开清理由基类统一处理。
    """

    channel_kind: str = ""
    """通道标识：control / telemetry / terminal_stream / command_stream"""

    actions: MappingProxyType = MappingProxyType({})
    """本通道受理的 action → handler 映射"""

    # 复用 node_client 的私有属性约定，使现有 handler 模块无需改动
    _node_client__auth: bool = False
    _node_client__node: Node = None
    _node_client__node_uuid: str = None
    _node_client__name: str = None
    _node_client__ip: str = None
    _node_client__loop: asyncio.AbstractEventLoop = None
    _node_client__closing: bool = False
    _node_client__session: NodeSession = None
    _node_client__node_base_info: Node_BaseInfo = None
    _node_client__config: Config = None
    _node_client__check_node_timeout_task: asyncio.Task | None = None
    _node_client__get_process_list: bool = False
    _node_client__check_get_process_list_activity_task: asyncio.Task | None = None
    _node_client__init_tty_queue: dict[str, str]
    _node_client__tty_uuid: dict[str, str]
    _node_client__terminal_record_fd: dict[str, object]
    _node_client__task: list | dict
    _node_client__file_manager_request_senders: dict[str, str]
    _node_client__docker_manager_request_senders: dict[str, dict]
    _node_client__node_terminal_record_dir: str = ""
    _node_client__alarm: bool = False
    _node_client__alarm_setting: Any = None
    _node_client__alarm_status: dict = None

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._node_client__init_tty_queue = {}
        self._node_client__tty_uuid = {}
        self._node_client__terminal_record_fd = {}
        self._node_client__task = []
        self._node_client__file_manager_request_senders = {}
        self._node_client__docker_manager_request_senders = {}
        self._node_client__closing = False
        self._node_client__session = None
        self._node_client__check_get_process_list_activity_task = None
        self._node_client__check_node_timeout_task = None

    @property
    def session(self) -> NodeSession | None:
        return self._node_client__session

    async def connect(self):
        try:
            await self._connect_impl()
        except Exception as e:
            import traceback
            Log.error(f"[{self.channel_kind}] connect 异常: {type(e).__name__}: {e}")
            Log.error(traceback.format_exc())
            await self.close(4011)

    async def _connect_impl(self):
        node_uuid = self.scope.get("node_uuid")
        node_name = self.scope.get("username")
        if not node_uuid or not node_name:
            Log.warning(f"[{self.channel_kind}] node 未认证")
            return await self.close(4001)
        if not self.scope.get("is_node"):
            Log.warning(f"[{self.channel_kind}] 非 node JWT，拒绝连接")
            return await self.close(4001)

        self._node_client__node_uuid = node_uuid
        self._node_client__name = node_name
        self._node_client__ip = self.scope["client"][0]
        self._node_client__closing = False

        node = await Node.objects.filter(uuid=node_uuid, name=node_name).afirst()
        if node is None:
            Log.warning(f"[{self.channel_kind}] Node {node_name} does not exist")
            return await self.close(4001)
        self._node_client__node = node

        save_dir_base = apps.get_app_config("node_manager").terminal_record_save_dir
        self._node_client__node_terminal_record_dir = os.path.join(save_dir_base, str(node.uuid))
        self._node_client__config = apps.get_app_config("setting").get_config()

        existing_session = get_node_session(node_uuid)
        existing_control = get_control_consumer(node_uuid)
        if self.channel_kind == "control" and (existing_session is not None or existing_control is not None):
            online_key = f"{CACHE_KEY_NODE_ONLINE}_{node_uuid}"
            if cache.get(online_key) is not None:
                await self.accept()
                return await self.close(SECONDARY_CHANNEL_RETRY_CLOSE_CODE)
            await _release_stale_control(node_uuid, existing_control, existing_session)
            existing_session = None
        if existing_session is not None:
            self._node_client__session = existing_session
            self._node_client__session.terminal.bind_consumer_state(self)
            self._node_client__node_base_info = await Node_BaseInfo.objects.aget(node=node)
        elif self.channel_kind == "control":
            # control 通道负责创建 session + online lock
            online_key = f"{CACHE_KEY_NODE_ONLINE}_{node_uuid}"
            if cache.get(online_key) is not None:
                await self.accept()
                return await self.close(SECONDARY_CHANNEL_RETRY_CLOSE_CODE)
            self._node_client__node_base_info = await Node_BaseInfo.objects.aget(node=node)
            self._node_client__node_base_info.online = True
            await self._node_client__node_base_info.asave()

            # 在 accept 前注册 session，使 telemetry 通道能立即发现
            _register_channel(node_uuid, "control", self)
            self._node_client__session = NodeSession(self, node_uuid, node_name)
            self._node_client__session.terminal.bind_consumer_state(self)
            _NODE_SESSIONS[node_uuid] = self._node_client__session

            await self.accept()
            self._node_client__auth = True
            current_online = cache.get(online_key)
            if current_online not in (None, self.channel_name):
                return await self.close(SECONDARY_CHANNEL_RETRY_CLOSE_CODE)
            cache.set(
                online_key,
                self.channel_name,
                timeout=self._node_client__config.node.timeout / 1000,
            )

            await self._node_client__session.initialize()

            await self.channel_layer.group_add(
                f"{CHANNEL_NODE_CLIENT}_{node.uuid}",
                self.channel_name,
            )
            self._node_client__task = await group_task.by_node_uuid_get_task(node_uuid=node_uuid)
            await self.send_json({
                "action": NODE_INIT_CONFIG,
                "data": {
                    "heartbeat_time": int(self._node_client__config.node.heartbeat_time),
                    "upload_data_interval": int(self._node_client__config.node_usage.upload_data_interval),
                    "task": self._node_client__task,
                    "command_policy": {
                        "disable_command_list": str(self._node_client__config.terminal_audit.disable_command_list or ""),
                        "warn_command_list": str(self._node_client__config.terminal_audit.warn_command_list or ""),
                    },
                },
            })
            await runtime.node_online(self)
            await _mark_system_operation_node_online(str(node.uuid))
            await telemetry.load_alarm_setting(self)
            self._node_client__loop = asyncio.get_running_loop()
            await sync_to_async(default_audit_publisher.write_node_session_log, thread_sensitive=True)(node.uuid, 0, self._node_client__ip)
            self._node_client__check_node_timeout_task = asyncio.create_task(runtime.check_node_timeout(self))
            from src.apps.node_manager.utils.nodeEventUtil import createEvent
            await createEvent(node, "节点已连接", "", end_directly=True)
            Log.success(f"[control] 节点：{node_name}已连接")
            screenUtil.node_go_online({
                "uuid": node_uuid,
                "ip": self._node_client__ip,
                "name": node_name,
                "baseInfo": self._node_client__node_base_info,
            })
            from src.apps.plugin.core.event_bus import EventBus
            EventBus().publish_sync("node.online", {"uuid": node_uuid, "name": node_name})
            try:
                await plugins.sync_plugin_runtime_state(self)
            except Exception as exc:
                Log.warning(f"sync_plugin_runtime_state 非致命: {type(exc).__name__}: {exc}")
        else:
            # 次通道可能在 Panel 重启后抢先于 control 重连。若在 accept 前
            # 关闭，客户端只能看到 HTTP 403，并会误判为全局认证失效，进而
            # 取消刚恢复的 control 通道。完成握手后使用应用级关闭码，使该
            # 通道独立退避重试，同时不影响节点主连接。
            Log.info(f"[{self.channel_kind}] Node {node_name} control 会话尚未就绪，次通道稍后重试")
            await self.accept()
            return await self.close(SECONDARY_CHANNEL_RETRY_CLOSE_CODE)

        if not self._node_client__auth:
            await self.accept()
            self._node_client__auth = True
            _register_channel(node_uuid, self.channel_kind, self)

    async def _mark_node_offline(self, node_uuid: str, online_key: str) -> None:
        """把节点标记为离线并通知所有下游，单步失败不影响后续步骤。

        顺序有意如此：``node.offline`` 广播最先执行，因为训练调度器等插件
        依赖它下线 GPU 设备；若排在后面，任何前序步骤抛错都会让调度器继续
        往已死节点派任务。其余步骤各自包在 try/except 里，失败只记日志。
        """

        async def _step(name: str, factory) -> None:
            try:
                await factory()
            except Exception as exc:
                Log.warning(f"节点离线清理步骤失败 step={name} error={type(exc).__name__}: {exc}")

        from src.apps.node_manager.utils.nodeEventUtil import createEvent
        from src.apps.plugin.core.event_bus import EventBus
        from src.apps.plugin.core.manager import plugin_manager

        # 广播本身也要容错：publish_sync 在线程层失败会向上抛（见
        # event_bus.publish 的线程 join 分支），裸调用会让后面每一步清理
        # 全部跳过——与本次要消除的「单步失败连坐」是同一类问题。
        await _step(
            "publish_offline",
            lambda: sync_to_async(
                EventBus().publish_sync, thread_sensitive=False,
            )("node.offline", {"uuid": node_uuid, "name": self._node_client__name}),
        )

        def _set_offline() -> None:
            self._node_client__node_base_info.online = False
            self._node_client__node_base_info.save(update_fields=["online"])

        await _step(
            "base_info_offline",
            lambda: sync_to_async(_set_offline, thread_sensitive=True)(),
        )
        for key in (
            f"node_{node_uuid}_usage_last_update_time",
            online_key,
            f"{CACHE_PREFIX_NODE_SERVICE_ENDPOINT}{node_uuid}",
        ):
            await _step(
                f"cache_delete:{key}",
                lambda key=key: sync_to_async(cache.delete, thread_sensitive=True)(key),
            )
        await _step(
            "session_log",
            lambda: sync_to_async(
                default_audit_publisher.write_node_session_log, thread_sensitive=True,
            )(node_uuid, 1, self._node_client__ip),
        )
        await _step("runtime_node_offline", lambda: runtime.node_offline(self))
        await _step(
            "create_event",
            lambda: createEvent(self._node_client__node, "节点已断开", "", end_directly=True),
        )

        def _close_open_events() -> int:
            return Node_Event.objects.filter(
                node=self._node_client__node, end_time=None,
            ).update(end_time=timezone.now())

        await _step(
            "close_events",
            lambda: sync_to_async(_close_open_events, thread_sensitive=True)(),
        )
        await _step(
            "screen_task_stop",
            lambda: sync_to_async(screenUtil.task_stop, thread_sensitive=False)(node_uuid),
        )
        await _step(
            "plugin_mark_offline",
            lambda: sync_to_async(plugin_manager.mark_uninstall_node_offline, thread_sensitive=True)(node_uuid),
        )
        await _step(
            "screen_offline",
            lambda: sync_to_async(screenUtil.node_go_offline, thread_sensitive=False)(node_uuid),
        )
        await _step(
            "screen_clear_alarm",
            lambda: sync_to_async(screenUtil.remove_alarming, thread_sensitive=False)(node_uuid),
        )

    async def disconnect(self, close_code: int) -> None:
        self._node_client__closing = True
        runtime.cancel_runtime_tasks(self)
        if not self._node_client__auth:
            raise StopConsumer
        node_uuid = self._node_client__node_uuid
        owned_channel = get_channel_consumer(node_uuid, self.channel_kind) is self
        session = self._node_client__session
        current_session = _NODE_SESSIONS.get(node_uuid)
        owns_session = owned_channel and current_session is session
        try:
            if self.channel_kind == "control":
                await self.channel_layer.group_discard(
                    f"{CHANNEL_NODE_CLIENT}_{self._node_client__node.uuid}", self.channel_name,
                )
                if owns_session:
                    online_key = f"{CACHE_KEY_NODE_ONLINE}_{self._node_client__node.uuid}"
                    online_owner = cache.get(online_key)
                    if online_owner is None or online_owner == self.channel_name:
                        # 清理步骤必须各自容错：任一步失败都不能让后面的步骤
                        # 全部跳过。历史上 CACHE_PREFIX_NODE_SERVICE_ENDPOINT
                        # 漏了 import，NameError 直接把「广播 node.offline /
                        # 结束节点事件 / 中止集群任务 / 标记插件离线」整段吞掉，
                        # 训练调度器因此收不到离线事件，仍会往死节点派任务。
                        await self._mark_node_offline(node_uuid, online_key)
            else:
                Log.info(f"[{self.channel_kind}] 节点 {self._node_client__name} 通道断开({close_code})")
        except Exception as exc:
            import traceback
            Log.warning(
                f"节点连接清理失败: {type(exc).__name__}: {exc}\n"
                f"{traceback.format_exc()}"
            )
        finally:
            try:
                if self.channel_kind == "control" and session is not None and (owns_session or session is not current_session):
                    await session.cleanup(f"节点断开({close_code})")
            except Exception as exc:
                Log.warning(f"节点会话资源清理失败: {type(exc).__name__}")
            finally:
                _unregister_channel(node_uuid, self.channel_kind, self)
                if self.channel_kind == "control":
                    if owns_session and _NODE_SESSIONS.get(node_uuid) is session:
                        _NODE_SESSIONS.pop(node_uuid)
                    self._node_client__session = None
        raise StopConsumer

    async def receive(self, text_data=None, bytes_data=None):
        if not await self.refresh_authentication():
            return
        try:
            await self._receive_impl(text_data, bytes_data)
        except Exception as e:
            import traceback
            Log.error(f"[{self.channel_kind}] receive 异常: {type(e).__name__}: {e}")
            Log.error(traceback.format_exc())
            await self.close(4011)

    async def _receive_impl(self, text_data=None, bytes_data=None):
        if self._node_client__closing or (
            self.channel_kind == "control" and get_control_consumer(self._node_client__node_uuid) is not self
        ):
            return await self.close(SECONDARY_CHANNEL_RETRY_CLOSE_CODE)
        if not text_data and bytes_data:
            return self.handle_bytes_data(bytes_data)
        if not text_data:
            Log.warning(f"[{self.channel_kind}] Text data is None")
            return
        try:
            data = json.loads(text_data)
        except Exception as e:
            return Log.error(f"[{self.channel_kind}] try load json error: {e}")
        action = data.get("action")
        payload = data.get("data")
        if not isinstance(action, str) or not action:
            Log.warning(f"[{self.channel_kind}] Invalid action: {action}")
            return await self.send(json.dumps({"action": "error:invalid_action", "data": {}}))

        try:
            if self.channel_kind == "control":
                await runtime.update_cache_timeout(self)
        except Exception as exc:
            Log.warning(f"[{self.channel_kind}] 在线状态刷新失败，将等待心跳重试: {type(exc).__name__}")

        if self.verify_incoming_signatures and needs_signature(action):
            sign_data = data.get("_sign")
            if not sign_data:
                Log.warning(f"[{self.channel_kind}] 关键动作缺少签名: {action}")
                return await self.send(json.dumps({"action": "error:signature_required", "data": {"action": action}}))
            node_token = self._node_client__get_node_token()
            if not node_token:
                Log.error(f"[{self.channel_kind}] 无法获取节点token: {action}")
                return await self.close(3000)
            nonce_scope = self._node_client__signature_nonce_scope()
            if not verify_signature(node_token, action, payload or {}, sign_data, nonce_scope=nonce_scope):
                Log.warning(f"[{self.channel_kind}] 签名验证失败: {action}")
                return await self.close(3001)

        if action in self.actions:
            if payload is not None:
                await self.actions[action](self, payload)
            else:
                await self.actions[action](self)
        elif action.startswith("plugin:"):
            await self._dispatch_plugin_action(action, payload)
        elif action == "resume":
            Log.debug(f"[{self.channel_kind}] resume 消息已忽略")
        else:
            Log.warning(f"[{self.channel_kind}] 未注册的 action: {action} node={self.scope.get('node_uuid')}")

    async def _dispatch_plugin_action(self, action: str, payload: object) -> None:
        """把节点插件的上行 action 交给插件管理器处理。

        节点插件在隔离进程中通过 ``send_to_server`` 回传状态（如 venv 的
        ``state_changed``），Panel 侧必须把这些 action 路由到插件注册的处理器；
        否则 Runner 拿不到启动结果，只能超时并判定「状态不确定」。
        """
        from src.apps.plugin.core.manager import plugin_manager

        if not isinstance(payload, dict):
            Log.warning(f"[{self.channel_kind}] 插件 action payload 非法: {action}")
            return
        try:
            await plugin_manager.handle_plugin_action(action, payload)
        except Exception as exc:
            Log.error(
                f"[{self.channel_kind}] 插件 action 处理失败: {action} "
                f"{type(exc).__name__}: {exc}"
            )

    def _node_client__get_node_token(self) -> str | None:
        try:
            node_uuid = self.scope.get("node_uuid")
            if node_uuid:
                node_token = cache.get(f"node_token_{node_uuid}")
                if node_token:
                    return node_token
                from src.apps.node_manager.utils.nodeUtil import get_node_token_secret, get_node_by_uuid
                node = get_node_by_uuid(str(node_uuid))
                if node:
                    token = get_node_token_secret(node)
                    if token:
                        Log.info(f"节点token从DB恢复成功: {node_uuid}")
                        return token
        except Exception as e:
            Log.warning(f"获取节点token失败，签名校验将降级: {type(e).__name__}: {e}")
        return None

    def _node_client__signature_nonce_scope(self) -> str:
        node_uuid = self.scope.get("node_uuid") or "unknown-node"
        return f"{self.__class__.__name__}:{node_uuid}"

    async def send_action(self, action, payload=None):
        """发送动作数据（自动签名关键动作）。

        委托到 AsyncBaseConsumer 的 send_action 实现，
        确保多通道 consumer 也能正确签名并发送 WS 消息。
        """
        from Tenon.consumers.AsyncConsumer import AsyncBaseConsumer
        return await AsyncBaseConsumer.send_action(self, action, payload)


class NodeControlConsumer(MultiChannelNodeConsumer):
    """control 通道 — 主连接，处理 handshake/heartbeat + 所有 fallback"""
    channel_kind = "control"
    actions = _CONTROL_ACTIONS


class NodeTelemetryConsumer(MultiChannelNodeConsumer):
    """telemetry 通道 — 高频遥测数据"""
    channel_kind = "telemetry"
    actions = _TELEMETRY_ACTIONS


class NodeTerminalStreamConsumer(MultiChannelNodeConsumer):
    """terminal_stream 通道 — per-session 终端输出流"""
    channel_kind = "terminal_stream"
    actions = _TERMINAL_ACTIONS


class NodeCommandStreamConsumer(MultiChannelNodeConsumer):
    """command_stream 通道 — per-task 命令输出流"""
    channel_kind = "command_stream"
    actions = _COMMAND_ACTIONS


# 复用 node_client 的 handler 绑定（使现有 handler 模块能通过 consumer._node_client__* 访问）

for _cls in (NodeControlConsumer, NodeTelemetryConsumer, NodeTerminalStreamConsumer, NodeCommandStreamConsumer):
    _cls.connect_terminal = terminal.connect_terminal
    _cls.close_terminal = terminal.close_terminal
    _cls.terminal_resize = terminal.terminal_resize
    _cls.input_command = terminal.input_command
    _cls.start_get_process_list = process.start_get_process_list
    _cls.kill_process = process.kill_process
    _cls.remote_desktop_prepare = remote_desktop.remote_desktop_prepare
    _cls.remote_desktop_close = remote_desktop.remote_desktop_close
    _cls.reload_alarm_setting = telemetry.reload_alarm_setting
    _cls.file_manager_action = files.file_manager_action
    _cls.docker_action = files.docker_action
    _cls.plugin_uninstall = plugins.plugin_uninstall
    _cls.group_task_change = commands.group_task_change
    _cls.run_shell = commands.run_shell
    _cls.download_files = commands.download_files
    _cls.send_message = runtime.send_message
    _cls.plugin_sync = plugins.plugin_sync
    _cls.collect_drift_probe = commands.collect_drift_probe
    _cls._node_client__sync_plugin_runtime_state = plugins.sync_plugin_runtime_state
    _cls._node_client__refresh_node_info = telemetry.refresh_node_info_action
    _cls._node_client__validate_running_data = staticmethod(telemetry.validate_running_data)
    _cls._node_client__save_running_data = telemetry.save_running_data
    _cls._node_client__upload_node_msg = telemetry.upload_node_msg
    _cls._node_client__load_alarm_setting = telemetry.load_alarm_setting
    _cls._node_client__clean_all_activity_alarm_events = telemetry.clean_all_activity_alarm_events
    _cls._node_client__handle_alarm_event = telemetry.handle_alarm_event
    _cls._node_client__general_send_alarm_event = telemetry.general_send_alarm_event
    _cls._node_client__network_send_alarm_event = telemetry.network_send_alarm_event
    _cls._node_client__disk_send_alarm_event = telemetry.disk_send_alarm_event
    _cls._node_client__remote_desktop_ready = remote_desktop.remote_desktop_ready
    _cls._node_client__remote_desktop_error = remote_desktop.remote_desktop_error
    _cls._node_client__plugin_uninstall_result = plugins.plugin_uninstall_result
    _cls._node_client__create_terminal_session = terminal.create_terminal_session
    _cls._node_client__handle_terminal_login_failed = terminal.handle_terminal_login_failed
    _cls._node_client__terminal_ready = terminal.terminal_ready
    _cls._node_client__terminal_not_enabled = terminal.terminal_not_enabled
    _cls._node_client__handle_terminal_output = terminal.handle_terminal_output
    _cls._node_client__close_terminal_resources = terminal.close_terminal_resources
    _cls._node_client__handle_ping = runtime.handle_ping
    _cls._node_client__handle_heartbeat = runtime.handle_heartbeat
    _cls._node_client__handle_handshake = runtime.handle_handshake
    _cls._node_client__update_node_usage_update = runtime.update_node_usage_update
    _cls._node_client__node_offline = runtime.node_offline
    _cls._node_client__node_online = runtime.node_online
    _cls._node_client__update_cache_timeout = runtime.update_cache_timeout
    _cls._node_client__process_list = runtime.process_list
    _cls._sanitize_process_list = staticmethod(runtime.sanitize_process_list)
    _cls._node_client__cleanup_request_senders = staticmethod(runtime.cleanup_request_senders)
    _cls._node_client__send_pending_overflow = runtime.send_pending_overflow
    _cls._node_client__send_control_group = runtime.send_control_group
    _cls._node_client__file_manager_result = files.file_manager_result
    _cls._node_client__docker_manager_result = files.docker_manager_result
    _cls._node_client__update_file_progress_status = files.update_file_progress_status
    _cls._node_client__abort_file_distribution = files.abort_file_distribution
    _cls._node_client__file_download_success = files.file_download_success
    _cls._node_client__file_download_failure = files.file_download_failure
    _cls._node_client__execute_start = commands.execute_start
    _cls._node_client__execute_output = commands.execute_output
    _cls._node_client__execute_stop = commands.execute_stop
    _cls._node_client__task_process_start = commands.task_process_start
    _cls._node_client__task_process_output = commands.task_process_output
    _cls._node_client__task_process_stop = commands.task_process_stop
    _cls._node_client__check_get_process_list_activity = runtime.check_get_process_list_activity
    _cls._node_client__check_node_timeout = runtime.check_node_timeout
    _cls._node_client__cancel_runtime_tasks = runtime.cancel_runtime_tasks

__all__ = (
    "NodeControlConsumer",
    "NodeTelemetryConsumer",
    "NodeTerminalStreamConsumer",
    "NodeCommandStreamConsumer",
    "get_control_consumer",
    "get_node_session",
)
