import secrets
from types import MappingProxyType
from uuid import UUID, uuid1

from asgiref.sync import sync_to_async
from channels.exceptions import StopConsumer
from django.core.cache import cache

from src.apps.core.contracts.node_commands import NodeChannelMessage
from src.apps.core.realtime.node_command_bus import default_node_command_bus
from src.apps.node_manager.control import docker, files, overview, performance, process, remote_desktop, system_management, system_operations, terminal
from src.apps.node_manager.control.permissions import permission_service
from src.apps.node_manager.control.close_codes import WS_CLOSE_INVALID_REQUEST, WS_CLOSE_POLICY_VIOLATION
from src.apps.node_manager.control.session import NodeControlSession
from src.apps.node_manager.models import Node, Node_BaseInfo, Node_Event
from src.apps.node_manager.utils.nodeUtil import is_node_available_for_user
from src.apps.setting.entity import Config
from src.apps.user_manager.models import User
from src.apps.user_manager.util.userUtils import uid_aexists
from Tenon.consumers.AsyncConsumer import AsyncBaseConsumer
from src.util.cache_keys import CACHE_PREFIX_WS_SIGNING_KEY, CHANNEL_NODE_CONTROL
from src.util.logger import Log


REQUEST_TTL_SECONDS = 120
MAX_PENDING_REQUESTS = 256
WS_SIGNING_KEY_TTL_SECONDS = 180


class node_control(AsyncBaseConsumer):
    # 浏览器侧使用服务端为本连接签发的短期 HMAC key 对关键动作签名。
    verify_incoming_signatures = True
    # 节点控制 consumer 直面浏览器，不需要对出站消息签名（签名由 node_client consumer
    # 在与节点通信时负责）。
    sign_outgoing_actions = False

    __connect_terminal_flag: bool = False
    __node_uuid: UUID = None
    __userID: int = None
    __user: User = None
    __clientIP: str = None
    __client_UUID: str = None
    __config: Config = None
    __node: Node = None
    __node_base_info: Node_BaseInfo = None
    __terminal_connect_event: Node_Event
    __session: NodeControlSession
    __ws_signing_key: str | None = None
    __ws_signing_token: str | None = None

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.__session = self.__new_session()

    async def connect(self):
        self.__clientIP = self.scope["client"][0]
        self.__userID = self.scope.get("user_id")
        if not self.__userID:
            Log.warning("非法访问：用户未登录")
            await self.close(WS_CLOSE_POLICY_VIOLATION)
            return
        if await uid_aexists(self.__userID):
            self.__user = await User.objects.aget(id=self.__userID)
        else:
            Log.warning("非法访问：用户不存在")
            await self.close(WS_CLOSE_POLICY_VIOLATION)
            return
        if not self.scope["url_route"]["kwargs"]["node_uuid"]:
            Log.debug("参数不完整")
            await self.close(WS_CLOSE_INVALID_REQUEST)
            return
        raw_node_uuid = str(self.scope["url_route"]["kwargs"]["node_uuid"])
        try:
            self.__node_uuid = UUID(raw_node_uuid)
        except (ValueError, AttributeError, TypeError):
            Log.warning("非法访问：node_uuid 格式不正确")
            await self.close(WS_CLOSE_INVALID_REQUEST)
            return
        if not await Node.objects.filter(uuid=self.__node_uuid).aexists():
            Log.info(f"用户{self.__user.userName}尝试连接的节点{self.__node_uuid}不存在，连接已断开")
            await self.close(WS_CLOSE_POLICY_VIOLATION)
            return
        self.__node = await Node.objects.aget(uuid=self.__node_uuid)
        if not await sync_to_async(is_node_available_for_user)(self.__user, self.__node):
            Log.warning(f"用户{self.__user.userName}当前无权限操作节点，连接已断开")
            await self.close(WS_CLOSE_POLICY_VIOLATION)
            return
        await self.channel_layer.group_add(
            f"{CHANNEL_NODE_CONTROL}_{self.__node.uuid}",
            self.channel_name,
        )
        self.__client_UUID = str(uuid1())
        self.__session = self.__new_session()
        await self.accept()
        await self.__issue_ws_signing_session()
        await overview.send_initial_data(self)

    async def disconnect(self, close_code):
        self.__session.reset()
        if self.__node:
            await self.channel_layer.group_discard(
                f"{CHANNEL_NODE_CONTROL}_{self.__node.uuid}",
                self.channel_name,
            )
            if self.__connect_terminal_flag:
                await terminal.close_terminal(self)
        raise StopConsumer

    async def receive(self, *args, **kwargs):
        if not await self.refresh_authentication():
            return
        # 权限可在长连接存续期间发生变化；不要沿用 connect() 时取到的 ORM
        # User 实例，否则禁用、移除角色后仍可能继续操作节点。
        self.__user = await User.objects.filter(id=self.scope.get("user_id")).afirst()
        if self.__user is None:
            await self.close(4003)
            return
        if not await sync_to_async(is_node_available_for_user)(self.__user, self.__node):
            Log.warning(f"用户{self.__user.userName}当前无权限操作节点")
            await self.close(4003)
            return
        await self._receive_authenticated(*args, **kwargs)

    async def send_group_to_client(self, event_type: str, data: dict):
        return await terminal.send_fire_and_forget_to_node(self, event_type, data)

    async def send_to_node(
            self,
            event_type: str,
            *,
            payload: object | None = None,
            payload_key: str = "payload",
            action: str = "",
            sender_channel: str | None = None,
            request_user_id: int | None = None,
    ):
        return await default_node_command_bus.send_channel_message(
            NodeChannelMessage(
                node_uuid=str(self.__node_uuid),
                event_type=event_type,
                payload=payload or {},
                payload_key=payload_key,
                action=action,
                sender_channel=sender_channel,
                request_user_id=request_user_id,
            )
        )

    async def has_permission(self, permission: str | list) -> bool:
        return await permission_service.has_permission(self.__user, permission, node_uuid=self.__node_uuid)

    def __new_session(self) -> NodeControlSession:
        return NodeControlSession(ttl_seconds=REQUEST_TTL_SECONDS, max_pending=MAX_PENDING_REQUESTS)

    async def __issue_ws_signing_session(self) -> None:
        """签发当前浏览器控制连接使用的一次性签名密钥取回 token。"""
        self.__ws_signing_token = secrets.token_urlsafe(32)
        self.__ws_signing_key = secrets.token_urlsafe(48)
        cache.set(
            f"{CACHE_PREFIX_WS_SIGNING_KEY}{self.__ws_signing_token}",
            {"key": self.__ws_signing_key, "user_id": self.__userID},
            timeout=WS_SIGNING_KEY_TTL_SECONDS,
        )
        await self.send_action("security:signing_session", {
            "token": self.__ws_signing_token,
            "algorithm": "hmac-sha256",
            "expires_in": WS_SIGNING_KEY_TTL_SECONDS,
        })

    def _get_signature_secret(self) -> str | None:
        """返回当前浏览器控制连接的短期签名密钥。"""
        return self.__ws_signing_key

    def _signature_nonce_scope(self) -> str:
        """将 nonce 重放窗口隔离到具体节点控制连接。"""
        return f"{self.__class__.__name__}:{self.__node_uuid}:{self.channel_name}"


node_control.update_node_usage_data = overview.update_node_usage_data
node_control.node_online = overview.node_online
node_control.node_offline = overview.node_offline
node_control.terminal_output = terminal.terminal_output
node_control.terminal_ready = terminal.terminal_ready
node_control.terminal_login_failed = terminal.terminal_login_failed
node_control.terminal_input = terminal.terminal_input
node_control.terminal_login = terminal.terminal_login
node_control.terminal_resize = terminal.terminal_resize
node_control.show_process_list = process.show_process_list
node_control.file_manager_response = files.file_manager_response
node_control.docker_manager_response = docker.docker_manager_response
node_control.remote_desktop_session_created = remote_desktop.remote_desktop_session_created
node_control.remote_desktop_ready = remote_desktop.remote_desktop_ready
node_control.remote_desktop_error = remote_desktop.remote_desktop_error
node_control.remote_desktop_closed = remote_desktop.remote_desktop_closed
node_control.system_operation_status = system_operations.system_operation_status
node_control.system_management_status = system_management.system_management_status

node_control.actions = MappingProxyType({
    **terminal.TERMINAL_ACTIONS,
    "remote_desktop:create": remote_desktop.create_remote_desktop_session,
    **files.FILE_MANAGER_ACTIONS,
    "docker:request": docker.docker_manager_request,
    **process.PROCESS_ACTIONS,
    **performance.PERFORMANCE_ACTIONS,
})
