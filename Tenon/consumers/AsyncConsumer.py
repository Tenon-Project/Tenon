import json
from copy import deepcopy
from types import MappingProxyType

from channels.generic.websocket import AsyncWebsocketConsumer
from abc import ABC, abstractmethod

from src.util.jsonEncoder import ComplexEncoder
from src.util.logger import Log
from src.util.signUtil import needs_signature, verify_signature, generate_signature


SENSITIVE_LOG_KEYS = {
    'password', 'passwd', 'pwd', 'token', 'node_token', 'client_token', 'server_token',
    'access', 'refresh', 'authorization', 'signature', '_sign', 'secret', 'secret_key',
}


def sanitize_ws_payload(value, depth: int = 0):
    """递归脱敏 WebSocket 日志载荷，避免密码/Token 落日志。"""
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
    actions = MappingProxyType({})
    verify_incoming_signatures = True
    sign_outgoing_actions = True

    @abstractmethod
    async def connect(self):
        """
        WebSocket 连接建立时调用的异步方法。
        """
        pass

    @abstractmethod
    async def disconnect(self, close_code):
        """
        WebSocket 连接断开时调用的异步方法。
        :param close_code: 关闭代码
        """
        pass

    async def receive(self, text_data=None, bytes_data=None):
        """
        WebSocket 接收到消息时调用的异步方法。
        :param text_data: 接收到的文本数据，通常为 JSON 格式
        """
        if not await self.refresh_authentication():
            return
        await self._receive_authenticated(text_data=text_data, bytes_data=bytes_data)

    async def refresh_authentication(self) -> bool:
        """重验连接认证，拒绝使用建连时的陈旧身份和权限快照。"""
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
        """已完成连接身份刷新后，解析并路由一条 WebSocket 消息。"""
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
            signature_secret = self._get_signature_secret()
            if not signature_secret:
                Log.error(f"无法获取签名密钥，无法验证签名: {action}")
                return await self.close(3000)
            nonce_scope = self._signature_nonce_scope()
            if not verify_signature(signature_secret, action, payload or {}, sign_data, nonce_scope=nonce_scope):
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
        from src.apps.plugin.core.manager import plugin_manager
        try:
            # node_to_panel 插件 action 是单向上报；handler 返回值仅供宿主内部
            # 诊断，不能作为缺少 action 的裸 JSON 回写并被节点误当成新消息。
            await plugin_manager.handle_plugin_action(action, payload or {})
        except Exception as e:
            Log.warning(f"插件动作 {action} 派发失败（连接继续）: {e}")

    def __get_node_token(self) -> str | None:
        """获取当前连接节点的token（从缓存中获取，缓存未命中时从DB恢复）"""
        try:
            from django.core.cache import cache
            node_uuid = self.scope.get("node_uuid")
            node = self._node_client__node or self._node_control__node
            if not node_uuid:
                node_uuid = self._node_client__node_uuid or self._node_control__node_uuid
            if not node_uuid:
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
                # 缓存未命中，尝试从DB恢复（Redis重启等场景）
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
        node_uuid = (
            self.scope.get("node_uuid")
            or self._node_client__node_uuid
            or self._node_control__node_uuid
            or "unknown-node"
        )
        return f"{self.__class__.__name__}:{node_uuid}"

    def _get_signature_secret(self) -> str | None:
        """返回当前 WebSocket 连接用于校验入站关键动作的签名密钥。

        默认使用节点 token。面向浏览器的 consumer 可覆写该方法，改用服务端
        为本连接签发的短期会话密钥。
        """
        return self.__get_node_token()

    def _signature_nonce_scope(self) -> str:
        """返回入站签名 nonce 的重放隔离域。"""
        return self.__signature_nonce_scope()

    async def handle_bytes_data(self, data):
        """处理二进制数据"""
        pass

    @Log.catch
    async def send_action(self, action, payload=None):
        """发送动作数据（自动签名关键动作）"""
        data = {
            "action": action,
            "data": deepcopy(payload) if isinstance(payload, (dict, list)) else payload
        }
        if self.sign_outgoing_actions and needs_signature(action):
            node_token = self.__get_node_token()
            if node_token:
                data['_sign'] = generate_signature(node_token, action, payload or {})
            else:
                Log.error(f"无法获取节点token，关键动作签名失败，拒绝发送: {action}")
                return
        await self.send(json.dumps(data, cls=ComplexEncoder))

    @Log.catch
    async def send_json(self, data: dict):
        """发送Json数据（自动签名关键动作）"""
        data = deepcopy(data)
        action = data.get('action', '')
        payload = data.get('data', {})
        if self.sign_outgoing_actions and needs_signature(action):
            node_token = self.__get_node_token()
            if node_token:
                data['_sign'] = generate_signature(node_token, action, payload or {})
            else:
                Log.error(f"无法获取节点token，关键动作签名失败，拒绝发送: {action}")
                return
        await self.send(json.dumps(data, cls=ComplexEncoder))
