import time
import uuid

from src.apps.core.contracts.auth import AuthPrincipal
from src.apps.core.contracts.context import RequestContext
from src.apps.s3_storage.tickets import redact_ticket_path
from src.util.api_i18n import normalize_request_id
from src.util.log_context import reset_request_context, set_request_context
from src.util.logger import Log
from src.util.request_context import (
    base_url_from_request,
    reset_current_base_url,
    set_current_base_url,
)

# 高频内部/监控端点：正常流量下每 10~30 秒命中一次（健康探测、网关策略同步、
# 运行时心跳）。这些成功请求按 INFO 打印会刷满生产日志，故成功（2xx）时降级为
# DEBUG；失败（非 2xx）仍按 INFO 输出，避免掩盖真实故障。
# 注意：仅精确匹配这些高频路径，不覆盖 /_internal/runtime/ 下的低频生命周期
# 操作（start/stop/volume 迁移等），它们仍需 INFO 可见。
_HIGH_FREQUENCY_INTERNAL_PATHS = frozenset({
    "/healthz",
    "/api/auth/node/method-policies",
    "/_internal/runtime/hosts/heartbeat",
})


def _is_high_frequency_internal(path: str) -> bool:
    """判断是否为高频内部/监控端点（成功时应降级为 DEBUG 日志）。"""
    return path in _HIGH_FREQUENCY_INTERNAL_PATHS


class RequestContextMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        request_id = normalize_request_id(
            request.META.get("HTTP_X_REQUEST_ID") or
            request.META.get("HTTP_X_CORRELATION_ID") or
            uuid.uuid4().hex
        )
        request.request_id = request_id
        request.principal = AuthPrincipal.anonymous()
        request.username = ""
        request.context = RequestContext(
            request_id=request_id,
            principal=request.principal,
            ip=request.META.get("REMOTE_ADDR", ""),
            user_agent=request.META.get("HTTP_USER_AGENT", ""),
            locale=request.META.get("HTTP_ACCEPT_LANGUAGE", "zh-hans").split(",", 1)[0] or "zh-hans",
            trace_id=request_id,
        )
        user_label = request.username or "-"
        log_path = redact_ticket_path(request.path)
        tokens = set_request_context(request_id, log_path, user_label)
        request._log_context_tokens = [tokens]
        # Panel 对外基址：供票据代理 URL（本地存储模式替代预签名）使用；
        # 请求结束时复位，避免线程复用残留。
        request._base_url_token = set_current_base_url(base_url_from_request(request))
        started = time.monotonic()
        response = None
        try:
            response = self.get_response(request)
            response["X-Request-ID"] = request_id
            return response
        finally:
            duration_ms = int((time.monotonic() - started) * 1000)
            status_code = response.status_code if response is not None else "-"
            logger = Log.bind(
                request_id=request_id,
                path=log_path,
                user=request.username or "-",
            )
            line = f"{request.method} {log_path} {status_code} {duration_ms}ms"
            if (
                _is_high_frequency_internal(log_path)
                and isinstance(status_code, int)
                and 200 <= status_code < 300
            ):
                logger.debug(line)
            else:
                logger.info(line)
            for token_set in reversed(request._log_context_tokens):
                reset_request_context(token_set)
            reset_current_base_url(request._base_url_token)
