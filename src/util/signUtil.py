import hashlib
import hmac
import json
import math
import time
import secrets

from src.util.cache_keys import CACHE_KEY_HMAC_NONCE
from src.util.jsonEncoder import ComplexEncoder
from src.util.logger import Log

ALLOWED_TIME_DRIFT = 300  # 5分钟时间容差
NONCE_CACHE_PREFIX = CACHE_KEY_HMAC_NONCE

# 向后兼容：保留 CRITICAL_ACTIONS，但内部使用 ActionSpec
# 新代码应使用 apps.node_manager.protocol.needs_signature()
CRITICAL_ACTIONS = {
    "execute:run_shell",
    "download_file:add_tasks",
    "task:add",
    "task:remove",
    "task:reload",
    "terminal:create_session",
    "terminal:close_session",
    "terminal:input",
    "terminal:resize",
    "process_list:kill",
    "node:close",
    "node:init_config",
    "file_manager:list",
    "file_manager:read",
    "file_manager:write",
    "file_manager:mkdir",
    "file_manager:delete",
    "file_manager:rename",
    "file_manager:chmod",
    "file_manager:upload",
    "file_manager:result",
    "remote_desktop:prepare",
    "remote_desktop:close",
    "docker:image:pull",
    "docker:image:remove",
    "docker:image:tag",
    "docker:image:prune",
    "docker:container:create",
    "docker:container:start",
    "docker:container:stop",
    "docker:container:restart",
    "docker:container:kill",
    "docker:container:pause",
    "docker:container:unpause",
    "docker:container:remove",
    "docker:container:rename",
    "docker:container:update",
    "docker:container:exec",
    "docker:network:create",
    "docker:network:remove",
    "docker:network:connect",
    "docker:network:disconnect",
    "docker:network:prune",
    "docker:volume:create",
    "docker:volume:remove",
    "docker:volume:prune",
    "docker:config:update",
    "docker:config:reload",
    "docker:config:restart_service",
    "docker:compose:save",
    "docker:compose:up",
    "docker:compose:down",
    "docker:compose:start",
    "docker:compose:stop",
    "docker:compose:restart",
    "docker:compose:pull",
    "docker:compose:build",
    "docker:compose:rm",
    "docker:compose:delete",
    "docker:result",
    "plugin:uninstall",
    "plugin:uninstall:result",
}


def _canonical_payload_hash(payload: object) -> str:
    """哈希与实际 WebSocket 序列化完全一致的载荷表示（SHA-512）。"""
    serialized = json.dumps(
        payload,
        cls=ComplexEncoder,
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha512(serialized.encode("utf-8")).hexdigest()


def generate_signature(token: str, action: str, payload: dict) -> dict:
    """
    生成HMAC-SHA512签名
    :param token: 共享密钥（node_token）
    :param action: 消息动作
    :param payload: 消息载荷
    :return: {"timestamp": str, "nonce": str, "signature": str}
    """
    timestamp = str(time.time())
    nonce = secrets.token_hex(16)
    payload_hash = _canonical_payload_hash(payload)
    message = f"{action}:{timestamp}:{nonce}:{payload_hash}"
    signature = hmac.new(
        token.encode('utf-8'),
        message.encode('utf-8'),
        hashlib.sha512
    ).hexdigest()
    return {
        "timestamp": timestamp,
        "nonce": nonce,
        "signature": signature,
    }


def _claim_nonce(nonce_scope: str, action: str, nonce: str) -> bool:
    try:
        from django.core.cache import cache
        scope_hash = hashlib.sha256(str(nonce_scope or "default").encode("utf-8")).hexdigest()[:16]
        action_hash = hashlib.sha256(str(action or "").encode("utf-8")).hexdigest()[:16]
        key = f"{NONCE_CACHE_PREFIX}:{scope_hash}:{action_hash}:{nonce}"
        return bool(cache.add(key, "1", timeout=ALLOWED_TIME_DRIFT + 30))
    except Exception:
        return False


def verify_signature(token: str, action: str, payload: dict, sign_data: dict, nonce_scope: str | None = None) -> bool:
    """
    验证HMAC-SHA512签名
    :param token: 共享密钥
    :param action: 消息动作
    :param payload: 消息载荷
    :param sign_data: {"timestamp": str, "nonce": str, "signature": str}
    :param nonce_scope: 重放缓存隔离域；传入后同一 nonce 在时间窗口内只能使用一次
    :return: 签名是否有效
    """
    try:
        if not isinstance(sign_data, dict):
            return False
        timestamp = sign_data.get("timestamp")
        nonce = sign_data.get("nonce")
        signature = sign_data.get("signature")
        if not (timestamp and nonce and signature):
            return False
        if not isinstance(nonce, str) or not isinstance(signature, str):
            return False
        req_time = float(timestamp)
        if not math.isfinite(req_time) or abs(time.time() - req_time) > ALLOWED_TIME_DRIFT:
            return False
        payload_hash = _canonical_payload_hash(payload)
        message = f"{action}:{timestamp}:{nonce}:{payload_hash}"
        expected = hmac.new(
            token.encode('utf-8'),
            message.encode('utf-8'),
            hashlib.sha512
        ).hexdigest()
        if not hmac.compare_digest(expected, signature):
            return False
        if nonce_scope is not None and not _claim_nonce(nonce_scope, action, nonce):
            return False
        return True
    except (ValueError, TypeError, KeyError):
        return False


def needs_signature(action: str) -> bool:
    """检查该动作是否需要签名验证（优先使用 ActionSpec，fallback 到 CRITICAL_ACTIONS）"""
    # 优先使用 ActionSpec 注册表
    try:
        from src.apps.node_manager.protocol import needs_signature as _protocol_needs_signature
        result = _protocol_needs_signature(action)
        # ActionSpec 中注册了的动作直接返回结果
        from src.apps.node_manager.protocol import get_action
        if get_action(action) is not None:
            return result
    except Exception as exc:
        Log.warning(f"读取节点协议签名注册表失败，回退到关键 action 列表: {exc}")
    # fallback: 使用旧 CRITICAL_ACTIONS + plugin 判断
    if action in CRITICAL_ACTIONS:
        return True
    if action and action.startswith('plugin:'):
        try:
            from src.apps.plugin.core.registry import PluginRegistry
            return PluginRegistry().plugin_action_needs_signature(action)
        except Exception:
            return False
    return False
