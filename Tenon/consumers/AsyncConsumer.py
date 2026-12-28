import json
from copy import deepcopy
from types import MappingProxyType

from channels.generic.websocket import AsyncWebsocketConsumer
from abc import ABC, abstractmethod

from src.apps.performance.realtime_io import RealtimeBusy, ws_lookup
from src.util.jsonEncoder import ComplexEncoder
from src.util.logger import Log
from src.util.signUtil import needs_signature, verify_signature, generate_signature


SENSITIVE_LOG_KEYS = {
    'password', 'passwd', 'pwd', 'token', 'node_token', 'client_token', 'server_token',
    'access', 'refresh', 'authorization', 'signature', '_sign', 'secret', 'secret_key',
}


def sanitize_ws_payload(value, depth: int = 0):
    """递归脱敏 WebSocket 日志载荷中的敏感字段。

    Args:
        value: 待脱敏的任意类 JSON 载荷结构。
        depth: 当前递归深度；超过 6 层时截断返回占位字符串。

    Returns:
        敏感键已替换为 ``'***'`` 的脱敏副本。
    """
    if depth > 6:
        return '<depth-limit>'
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            key_str = str(key)
            if key_str.lower() in SENSITIVE_LOG_KEYS or any(part in key_str.lower() for part in ('password', 'token', 'secret')):
                result[key] = '***'
            else:
                result[key] = sanitize_ws_payload(item, depth + 1)
        return result
    if isinstance(value, list):
        return [sanitize_ws_payload(item, depth + 1) for item in value[:50]]
    return value


class AsyncBaseConsumer(AsyncWebsocketConsumer, ABC):
    """具备认证刷新、签名校验与动作路由能力的 WebSocket Consumer 抽象基类。"""
    actions = MappingProxyType({})
    verify_incoming_signatures = True
    sign_outgoing_actions = True

    @abstractmethod
    async def connect(self):
        """处理新建 WebSocket 连接握手。"""
        pass

    @abstractmethod
    async def disconnect(self, close_code):
        """处理 WebSocket 连接断开后的清理工作。

        Args:
            close_code: WebSocket 关闭状态码。
        """
        pass

    async def receive(self, text_data=None, bytes_data=None):
        """重验连接认证并分发收到的 WebSocket 消息帧。

        Args:
            text_data: 收到的文本帧载荷，通常为 JSON 字符串。
            bytes_data: 收到的二进制帧载荷。
        """
        if not await self.refresh_authentication():
            return
        await self._receive_authenticated(text_data=text_data, bytes_data=bytes_data)

    async def refresh_authentication(self) -> bool:
        """重新校验连接凭据，拒绝使用陈旧身份或权限快照。

        Returns:
            连接仍具备授权时返回 ``True``，否则关闭连接并返回 ``False``。
        """
        from src.middleware.JWTWebSocketMiddleware import refresh_websocket_authentication

        state = await refresh_websocket_authentication(self.scope)
        if state in {'ok', 'anonymous'}:
            return True
        close_code = {
            'invalid': 4001,
            'disabled': 4003,
            'unavailable': 4013,
        }.get(state, 4001)
        Log.warning(f"WebSocket 入站身份重验失败: state={state}")
        await self.close(close_code)
        return False

    async def _receive_authenticated(self, text_data=None, bytes_data=None):
        """认证刷新通过后解析、验签并路由一条 WebSocket 消息。

        Args:
            text_data: JSON 编码的入站文本帧。
            bytes_data: 原始入站二进制帧。
        """
        if bytes_data:
            return await self.handle_bytes_data(bytes_data)
        if not text_data:
            Log.warning("Text data is None")
            return
        try:
            data = json.loads(text_data)
        except Exception as e:
            return Log.warning(
                f"[WS{self.__class__.__name__}] 消息 JSON 解析失败，已隔离: {e}"
            )
        if not isinstance(data, dict):
            Log.warning(f"[WS{self.__class__.__name__}] 消息载荷必须是 JSON 对象，已忽略")
            return await self.send(json.dumps({
                "action": "error:invalid_action",
                "data": {}
            }))
        action = data.get('action')
        payload = data.get('data', None)
        if not isinstance(action, str) or not action:
            Log.warning(f"Invalid action: {action}")
            return await self.send(json.dumps({
                "action": "error:invalid_action",
                "data": {}
            }))
        payload_str = str(sanitize_ws_payload(payload))
        Log.debug(f"action: {action}, payload: {payload_str[:200]}{'...' if len(payload_str) > 200 else ''}")

        if self.verify_incoming_signatures and needs_signature(action):
            sign_data = data.get('_sign')
            if not sign_data:
                Log.warning(f"关键动作缺少签名: {action}")
                return await self.send(json.dumps({
                    "action": "error:signature_required",
                    "data": {"action": action}
                }))
            try:
                signature_secret = await ws_lookup(self._get_signature_secret)()
            except RealtimeBusy:
                return await self.close(4013)
            if not signature_secret:
                Log.error(f"无法获取签名密钥，无法验证签名: {action}")
                return await self.close(3000)
            nonce_scope = self._signature_nonce_scope()
            try:
                verified = await ws_lookup(verify_signature)(
                    signature_secret, action, payload or {}, sign_data, nonce_scope=nonce_scope,
                )
            except RealtimeBusy:
                return await self.close(4013)
            if not verified:
                Log.warning(f"签名验证失败: {action} from {self.scope.get('client')}")
                return await self.close(3001)

        if action in self.actions:
            if payload is not None:
                await self.actions[action](self, payload)
            else:
                await self.actions[action](self)
        elif action.startswith('plugin:'):
            await self._dispatch_plugin_action(action, payload)
        else:
            Log.warning(f"未知 WebSocket action: {action} from {self.scope.get('client')}")

    async def _dispatch_plugin_action(self, action: str, payload):
        """将 ``plugin:*`` 单向上报动作转发给插件管理器。

        Args:
            action: 带命名空间的插件动作名称。
            payload: 动作载荷字典或 ``None``。
        """
        from src.apps.plugin.core.manager import plugin_manager
        try:
            # node_to_panel 插件动作属于单向上报；handler 返回值仅供宿主内部诊断，
            # 不能作为缺少 action 字段的裸 JSON 回写，避免被节点误当成新消息。
            await plugin_manager.handle_plugin_action(action, payload or {})
        except Exception as e:
            Log.warning(f"插件动作 {action} 派发失败（连接继续）: {e}")

    def __get_node_token(self) -> str | None:
        """从缓存获取当前连接节点的 token，缓存未命中时从数据库恢复。

        Returns:
            可用的节点密钥 token 字符串，不可用时返回 ``None``。
        """
        try:
            from django.core.cache import cache
            node_uuid = self.scope.get("node_uuid")
            node = self.scope.get("node")
            if not node_uuid and node is not None:
                node_uuid = node.uuid
            if node_uuid:
                node_token = cache.get(f"node_token_{node_uuid}")
                if node_token:
                    return node_token
                from src.apps.node_manager.utils.nodeUtil import get_node_token_secret
                if node is not None:
                    token = get_node_token_secret(node)
                    if token:
                        Log.info(f"节点token从实例恢复成功: {node_uuid}")
                        return token
                # 缓存未命中：尝试从数据库恢复（例如 Redis 重启场景）。
                from src.apps.node_manager.utils.nodeUtil import get_node_by_uuid
                node = get_node_by_uuid(str(node_uuid))
                if node:
                    token = get_node_token_secret(node)
                    if token:
                        Log.info(f"节点token从DB恢复成功: {node_uuid}")
                        return token
        except Exception as e:
            Log.warning(f"获取节点token失败，签名依赖将降级: {e}")
        return None

    def __signature_nonce_scope(self) -> str:
        """构建当前连接的默认防重放 nonce 隔离域。

        Returns:
            由 Consumer 类名与节点 UUID 组成的隔离域字符串。
        """
        node_uuid = self.scope.get("node_uuid") or "unknown-node"
        return f"{self.__class__.__name__}:{node_uuid}"

    def _get_signature_secret(self) -> str | None:
        """返回用于校验入站关键动作的签名密钥。

        默认使用节点 token；面向浏览器的 Consumer 可覆写该方法，改用服务端为
        当前连接签发的短期会话密钥。

        Returns:
            签名密钥字符串，不可用时返回 ``None``。
        """
        return self.__get_node_token()

    def _signature_nonce_scope(self) -> str:
        """返回入站签名校验使用的 nonce 重放隔离域。

        Returns:
            nonce 隔离域标识。
        """
        return self.__signature_nonce_scope()

    async def handle_bytes_data(self, data):
        """处理收到的二进制 WebSocket 消息帧。

        Args:
            data: 原始二进制帧字节串。
        """
        pass

    @Log.catch
    async def send_action(self, action, payload=None):
        """通过 WebSocket 发送动作信封，并对关键动作自动签名。

        Args:
            action: 动作名称字符串。
            payload: 可选的可 JSON 序列化载荷。
        """
        data = {
            "action": action,
            "data": deepcopy(payload) if isinstance(payload, (dict, list)) else payload
        }
        if self.sign_outgoing_actions and needs_signature(action):
            try:
                node_token = await ws_lookup(self.__get_node_token)()
            except RealtimeBusy:
                return await self.close(4013)
            if node_token:
                data['_sign'] = generate_signature(node_token, action, payload or {})
            else:
                Log.error(f"无法获取节点token，关键动作签名失败，拒绝发送: {action}")
                return
        await self.send(json.dumps(data, cls=ComplexEncoder))

    @Log.catch
    async def send_json(self, data: dict):
        """发送 JSON 消息字典，并对关键动作自动签名。

        Args:
            data: 包含 ``action`` 与可选 ``data`` 字段的出站消息字典。
        """
        data = deepcopy(data)
        action = data.get('action', '')
        payload = data.get('data', {})
        if self.sign_outgoing_actions and needs_signature(action):
            try:
                node_token = await ws_lookup(self.__get_node_token)()
            except RealtimeBusy:
                return await self.close(4013)
            if node_token:
                data['_sign'] = generate_signature(node_token, action, payload or {})
            else:
                Log.error(f"无法获取节点token，关键动作签名失败，拒绝发送: {action}")
                return
        await self.send(json.dumps(data, cls=ComplexEncoder))
