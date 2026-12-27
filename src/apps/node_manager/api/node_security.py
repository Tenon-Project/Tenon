"""节点安全 REST 端点：一次性领取 WebSocket 签名密钥。"""
from django.http import HttpRequest

from src.util.cache_keys import CACHE_PREFIX_WS_SIGNING_KEY
from src.util.logger import Log
from src.util.messages import MSG_NOT_LOGGED_IN
from src.util.requestUtils import get_user_id_from_request
from src.util.response_serializers import api_success, api_fail, api_error, i18n_text
from src.util.ticketUtils import consume_cache_mapping


def get_ws_signing_key(request: HttpRequest):
    """
    取回当前登录用户浏览器控制连接的一次性 WebSocket 签名密钥。

    密钥由控制面 WebSocket 连接在 ``security:signing_session`` 动作中下发
    token，密钥本体只存于缓存，经此已认证 REST 端点原子领取一次，因此不会
    通过 WebSocket 通道传输。

    归属校验：缓存载荷绑定签发时的 ``user_id``，只有同一登录用户能领取；
    领取使用原子消费，避免并发请求重复读取同一份一次性密钥。

    Authorization: requires authenticated user token.
    """
    user_id = get_user_id_from_request(request)
    if not user_id:
        return api_error(
            message=i18n_text(MSG_NOT_LOGGED_IN, fallback="账户未登录"),
            code="TOKEN_MISSING",
            http_status=403,
        )

    token = request.GET.get("token", "").strip()
    if not token:
        return api_fail(
            message=i18n_text("api.common.paramsIncomplete", fallback="参数不完整"),
            code="PARAM_MISSING",
            http_status=400,
        )

    try:
        cache_key = f"{CACHE_PREFIX_WS_SIGNING_KEY}{token}"
        payload = consume_cache_mapping(cache_key)
    except Exception as e:
        Log.error(f"Redis 查询失败: {e}")
        return api_error(
            message=i18n_text("api.common.serverError", fallback="服务内部错误"),
            code="CACHE_ERROR",
            http_status=500,
        )

    if not isinstance(payload, dict):
        return api_fail(
            message=i18n_text("api.common.illegalAccess", fallback="签名密钥不存在或已过期"),
            code="TOKEN_INVALID",
            http_status=404,
        )

    try:
        owner_id = int(payload.get("user_id") or 0)
    except (TypeError, ValueError):
        owner_id = 0
    signing_key = payload.get("key")
    # 归属不一致或载荷结构异常时按失败关闭处理（密钥已被消费，不再泄露）。
    if owner_id != int(user_id) or not isinstance(signing_key, str) or not signing_key:
        Log.warning(f"拒绝跨用户领取 WebSocket 签名密钥: token_owner={owner_id} requester={user_id}")
        return api_fail(
            message=i18n_text("api.common.illegalAccess", fallback="签名密钥不存在或已过期"),
            code="TOKEN_INVALID",
            http_status=404,
        )

    return api_success(data={
        "key": signing_key,
        "algorithm": "hmac-sha512",
    })
