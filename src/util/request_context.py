"""请求级 Panel 基址上下文。

票据代理 URL 需要指向 Panel 自身的绝对地址（浏览器/节点直连模型）。
基址来源优先级：
1. ``RequestContextMiddleware`` 注入的当前请求 Host（同源最可靠）；
2. 部署配置 ``S3.PUBLIC_BASE``；
3. ``ALLOWED_HOSTS`` 首项（生产通常就是面板域名）。

用 ContextVar 传递：与日志上下文的 ``util.log_context`` 一致，跨
async/线程边界由 asgiref 自动传播；无请求上下文时回退配置。
"""

from __future__ import annotations

from contextvars import ContextVar

from django.conf import settings

_base_url_var: ContextVar[str] = ContextVar("panel_base_url", default="")


def set_current_base_url(base_url: str):
    """记录当前请求推导出的 Panel 基址（中间件调用）。

    Returns:
        token: ContextVar reset 令牌，中间件在请求结束时复位，避免线程复用
            时前一请求的基址残留。
    """
    return _base_url_var.set(str(base_url or "").rstrip("/"))


def reset_current_base_url(token) -> None:
    """复位基址上下文（中间件 finally 调用）。"""
    try:
        _base_url_var.reset(token)
    except ValueError:
        # 令牌属于其它上下文（异常路径）：清空即可。
        _base_url_var.set("")


def current_request_base_url() -> str:
    """返回 Panel 对外基址（不以 / 结尾）。"""
    current = _base_url_var.get()
    if current:
        return current
    configured = str(settings.S3.get('PUBLIC_BASE') or '').rstrip('/')
    if configured:
        return configured
    scheme = 'https' if not settings.DEBUG else 'http'
    hosts = [h for h in settings.ALLOWED_HOSTS if h and h != '*']
    host = hosts[0] if hosts else 'localhost'
    return f"{scheme}://{host}"


def base_url_from_request(request) -> str:
    """从 Django 请求推导 Panel 基址（尊重 X-Forwarded-Proto 代理头）。"""
    forwarded_proto = request.META.get("HTTP_X_FORWARDED_PROTO")
    scheme = forwarded_proto.split(",")[0].strip() if forwarded_proto else request.scheme
    return f"{scheme}://{request.get_host()}".rstrip("/")
