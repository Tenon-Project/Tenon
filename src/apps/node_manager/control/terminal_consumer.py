"""终端独立 WebSocket consumer。

前端在多通道模式（useDedicatedChannel）下会连接 /ws/node/terminal/<uuid>/
以获得独立的终端 WebSocket 通道。此 consumer 仅处理终端相关 action，
复用 node_control 的 terminal 处理逻辑。
"""
from __future__ import annotations

import secrets
from types import MappingProxyType
from uuid import UUID

from asgiref.sync import sync_to_async
from channels.exceptions import StopConsumer
from django.core.cache import cache

from src.apps.node_manager.control import terminal
from src.apps.node_manager.control.close_codes import WS_CLOSE_INVALID_REQUEST, WS_CLOSE_POLICY_VIOLATION
from src.apps.node_manager.control.permissions import permission_service
from src.apps.node_manager.models import Node, Node_BaseInfo
from src.apps.node_manager.utils.nodeUtil import is_node_available_for_user
from src.apps.user_manager.models import User
from src.apps.user_manager.util.userUtils import uid_aexists
from Tenon.consumers.AsyncConsumer import AsyncBaseConsumer
from src.util.cache_keys import CACHE_PREFIX_WS_SIGNING_KEY
from src.util.logger import Log


WS_SIGNING_KEY_TTL_SECONDS = 180
UNKNOWN_CHANNEL_EVENT_CLOSE_CODE = 3002

# 独立终端只接受 WebSocket 生命周期事件及由节点终端桥按发起 channel
# 单播回来的事件。新增事件必须显式登记，避免其他控制面事件意外进入终端。
TERMINAL_CHANNEL_EVENT_TYPES = frozenset({
    "websocket.connect",
    "websocket.receive",
    "websocket.disconnect",
    "terminal_output",
    "terminal_ready",
    "terminal_login_failed",
})


class terminal_control(AsyncBaseConsumer):
    """独立终端 WebSocket consumer，仅暴露终端 action。

    terminal.py 中的处理函数引用 consumer._node_control__* 私有属性，
    此 consumer 在 connect() 时设置相同的私有属性以确保兼容。
    """

    verify_incoming_signatures = True
    sign_outgoing_actions = False
    _ws_signing_key: str | None = None
    _ws_signing_token: str | None = None

    async def connect(self):
        user_id = self.scope.get("user_id")
        if not user_id:
            Log.warning("终端WS: 用户未登录")
            await self.close(WS_CLOSE_POLICY_VIOLATION)
            return
        if not await uid_aexists(user_id):
            Log.warning("终端WS: 用户不存在")
            await self.close(WS_CLOSE_POLICY_VIOLATION)
            return

        user = await User.objects.aget(id=user_id)

        node_uuid_str = self.scope["url_route"]["kwargs"].get("node_uuid", "")
        if not node_uuid_str:
            Log.debug("终端WS: 缺少 node_uuid")
            await self.close(WS_CLOSE_INVALID_REQUEST)
            return

        try:
            node_uuid = UUID(node_uuid_str)
        except (ValueError, AttributeError):
            Log.warning(f"终端WS: 无效 node_uuid={node_uuid_str}")
            await self.close(WS_CLOSE_INVALID_REQUEST)
            return

        if not await Node.objects.filter(uuid=node_uuid).aexists():
            Log.info(f"终端WS: 用户{user.userName}连接的节点{node_uuid}不存在")
            await self.close(WS_CLOSE_POLICY_VIOLATION)
            return

        node = await Node.objects.aget(uuid=node_uuid)
        if not await sync_to_async(is_node_available_for_user)(user, node, permission_code="node.terminal.connect"):
            Log.warning(f"终端WS: 用户{user.userName}无权限操作节点终端")
            await self.close(WS_CLOSE_POLICY_VIOLATION)
            return

        node_base_info = await Node_BaseInfo.objects.filter(node=node).afirst()
        if not node_base_info:
            Log.warning(f"终端WS: 节点{node_uuid}基础信息不存在")
            await self.close(WS_CLOSE_POLICY_VIOLATION)
            return

        # 设置与 node_control 兼容的私有属性（terminal.py 函数引用这些）
        self._node_control__node = node
        self._node_control__node_uuid = node_uuid
        self._node_control__user = user
        self._node_control__clientIP = self.scope.get("client", ("", 0))[0]
        self._node_control__node_base_info = node_base_info
        self._node_control__connect_terminal_flag = False
        self._node_control__terminal_connect_event = None

        # 不加入 node_control 广播组。节点终端桥会按发起方 channel_name
        # 单播 ready/output/login_failed；广播组还承载遥测、在线状态等事件，
        # 将独立终端加入该组会破坏 consumer 的协议边界。
        await self.accept()
        await self._issue_ws_signing_session()

    async def disconnect(self, close_code):
        await self._close_active_terminal()
        raise StopConsumer

    async def receive(self, *args, **kwargs):
        if not await self.refresh_authentication():
            return
        node = self._node_control__node
        user = await User.objects.filter(id=self.scope.get("user_id")).afirst()
        self._node_control__user = user
        if not node or not user:
            await self.close(4003)
            return
        if not await sync_to_async(is_node_available_for_user)(user, node, permission_code="node.terminal.connect"):
            Log.warning(f"终端WS: 用户{user.userName}终端权限变更，断开连接")
            await self.close(4003)
            return
        await self._receive_authenticated(*args, **kwargs)

    async def dispatch(self, message):
        """仅分发终端协议事件；未知跨 consumer 事件按策略关闭连接。"""
        event_type = message.get("type") if isinstance(message, dict) else None
        if event_type not in TERMINAL_CHANNEL_EVENT_TYPES:
            Log.warning(f"终端WS: 拒绝未知 channel 事件 type={event_type!r}")
            await self._close_active_terminal()
            await self.close(UNKNOWN_CHANNEL_EVENT_CLOSE_CODE)
            raise StopConsumer
        await super().dispatch(message)

    async def _close_active_terminal(self) -> None:
        """在连接退出前释放当前终端；多次调用保持幂等。"""
        try:
            terminal_connected = self._node_control__connect_terminal_flag
        except AttributeError:
            return
        if not terminal_connected:
            return
        try:
            await terminal.close_terminal(self)
        except Exception as exc:
            Log.warning(f"终端WS: 关闭节点终端会话失败: {exc}")

    async def send_group_to_client(self, event_type: str, data: dict):
        """通过统一命令总线把浏览器终端动作派发给节点。"""
        return await terminal.send_fire_and_forget_to_node(self, event_type, data)

    async def has_permission(self, permission: str | list) -> bool:
        user = self._node_control__user
        if not user:
            return False
        return await permission_service.has_permission(
            user, permission, node_uuid=self._node_control__node_uuid
        )

    async def _issue_ws_signing_session(self) -> None:
        """签发独立终端 WebSocket 使用的一次性签名密钥取回 token。"""
        self._ws_signing_token = secrets.token_urlsafe(32)
        self._ws_signing_key = secrets.token_urlsafe(48)
        cache.set(
            f"{CACHE_PREFIX_WS_SIGNING_KEY}{self._ws_signing_token}",
            {"key": self._ws_signing_key, "user_id": self._node_control__user.id},
            timeout=WS_SIGNING_KEY_TTL_SECONDS,
        )
        await self.send_action("security:signing_session", {
            "token": self._ws_signing_token,
            "algorithm": "hmac-sha256",
            "expires_in": WS_SIGNING_KEY_TTL_SECONDS,
        })

    def _get_signature_secret(self) -> str | None:
        """返回当前独立终端连接的短期签名密钥。"""
        return self._ws_signing_key

    def _signature_nonce_scope(self) -> str:
        """将 nonce 重放窗口隔离到具体终端连接。"""
        node_uuid = self._node_control__node_uuid
        return f"{self.__class__.__name__}:{node_uuid}:{self.channel_name}"

    # 复用 node_control 的 terminal handler
    terminal_output = terminal.terminal_output
    terminal_ready = terminal.terminal_ready
    terminal_login_failed = terminal.terminal_login_failed
    terminal_input = terminal.terminal_input
    terminal_login = terminal.terminal_login
    terminal_resize = terminal.terminal_resize


# 仅注册终端相关 action
terminal_control.actions = MappingProxyType({
    **terminal.TERMINAL_ACTIONS,
})
