import hmac
import hashlib
import math
import time
from django.core.cache import cache

from src.apps.node_manager.models import Node
from src.apps.node_manager.utils.nodeUtil import get_node_token_secret
from src.util.cache_keys import CACHE_KEY_NODE_AUTH_NONCE
from src.util.logger import Log

ALLOWED_TIME_DRIFT = 300  # 5 分钟时间容差
NONCE_CACHE_PREFIX = CACHE_KEY_NODE_AUTH_NONCE


def _claim_nonce(node_name: str, nonce: str) -> bool:
    """占用 nonce，防止重放攻击。

    Args:
        node_name: 正在认证的节点名称。
        nonce: 节点提供的一次性随机数。

    Returns:
        ``True`` 表示 nonce 首次使用（合法），``False`` 表示已使用过（重放）。
    """
    cache_key = f"{NONCE_CACHE_PREFIX}:{node_name}:{nonce}"
    return bool(cache.add(cache_key, "1", timeout=ALLOWED_TIME_DRIFT + 30))


def verify_node_signature(node_token: str, node_name: str, timestamp: str, signature: str, nonce: str) -> bool:
    """验证节点 HMAC-SHA512 签名（nonce 必填，防重放）。

    Args:
        node_token: 存储的节点共享密钥 token。
        node_name: 节点名称。
        timestamp: 请求的 Unix 时间戳字符串。
        signature: 十六进制 HMAC-SHA512 签名。
        nonce: 防重放随机数（必填）。

    Returns:
        时间戳在容差内且签名匹配时返回 ``True``，否则返回 ``False``。
    """
    try:
        if not signature or not nonce:
            return False
        req_time = float(timestamp)
        now = time.time()
        if not math.isfinite(req_time) or abs(now - req_time) > ALLOWED_TIME_DRIFT:
            Log.warning(f"节点认证时间戳过期: 请求时间{req_time}, 当前时间{now}")
            return False
        message = f"{node_name}:{timestamp}:{nonce}"
        expected = hmac.new(
            node_token.encode('utf-8'),
            message.encode('utf-8'),
            hashlib.sha512
        ).hexdigest()
        return hmac.compare_digest(expected, signature)
    except (ValueError, TypeError) as e:
        Log.warning(f"节点签名验证异常: {e}")
        return False


def verify_node_auth_payload(node: Node, node_name: str, timestamp: str, signature: str, nonce: str) -> bool:
    """验证节点认证载荷（nonce 必填，防重放）。

    Args:
        node: 节点模型实例。
        node_name: 节点名称。
        timestamp: 请求的 Unix 时间戳字符串。
        signature: 十六进制 HMAC-SHA512 签名。
        nonce: 防重放随机数（必填）。

    Returns:
        签名有效且 nonce 首次占用成功时返回 ``True``，否则返回 ``False``。
    """
    node_token = get_node_token_secret(node)
    if node_token and timestamp and signature and verify_node_signature(node_token, node_name, timestamp, signature, nonce):
        if not _claim_nonce(node_name, nonce):
            Log.warning(f"节点{node_name}认证失败：nonce 重放")
            return False
        return True
    return False
