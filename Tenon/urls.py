"""Tenon 项目 URL 路由配置。"""

from functools import wraps

import django_eventstream
from django.conf import settings
from django.http import Http404
from drf_spectacular.views import SpectacularAPIView, SpectacularSwaggerView
from django.urls import path, include
from rest_framework.permissions import AllowAny

from src.apps.core.modules.urls import urlpatterns_from_manifests
from Tenon.health import healthz


def debug_only(view):
    """仅在 ``DEBUG`` 环境暴露 OpenAPI schema 与 Swagger UI。

    生产环境公开完整接口契约会泄露内部路由、参数结构与错误码，因此在非
    DEBUG 环境下统一按 404 处理。

    Args:
        view: 待包装的 Django 视图可调用对象。

    Returns:
        非 DEBUG 模式下抛出 ``Http404`` 的包装视图。
    """

    @wraps(view)
    def wrapper(request, *args, **kwargs):
        """将视图访问限制在 ``settings.DEBUG`` 启用时。

        Args:
            request: 入站 Django HTTP 请求。
            *args: 视图位置参数。
            **kwargs: 视图关键字参数。

        Returns:
            被包装视图返回的响应对象。

        Raises:
            Http404: 当 ``settings.DEBUG`` 为 False 时抛出。
        """
        if not settings.DEBUG:
            raise Http404
        return view(request, *args, **kwargs)

    return wrapper


def eventstream_events(request, **kwargs):
    """全局 ``/api/events/`` 入口：拒绝 ``es-meta`` 频道声明旁路。

    ``django-eventstream`` 在请求带签名 ``es-meta`` 时会绕过 ChannelManager
    直接采用其中声明的频道。本项目不使用 GRIP/es-meta 通道，且频道授权必须
    由专属视图在 ``view_kwargs`` 中显式声明，因此直接拒绝该参数。

    Args:
        request: 入站 Django HTTP 请求。
        **kwargs: 透传给 ``django_eventstream`` 的视图关键字参数。

    Returns:
        含 ``es-meta`` 时返回 SSE 错误响应，否则返回事件流响应。
    """
    from django_eventstream.utils import sse_error_response

    if request.GET.get("es-meta"):
        return sse_error_response("forbidden", "es-meta channel declaration is not supported")
    return django_eventstream.views.events(request, **kwargs)


urlpatterns = [
    path('healthz', healthz, name='healthz'),
    path('healthz/', healthz, name='healthz-slash'),
    # OpenAPI / Swagger（仅 DEBUG）
    path(
        'api/schema',
        debug_only(SpectacularAPIView.as_view(authentication_classes=[], permission_classes=[AllowAny])),
        name='schema-noslash',
    ),
    path(
        'api/schema/',
        debug_only(SpectacularAPIView.as_view(authentication_classes=[], permission_classes=[AllowAny])),
        name='schema',
    ),
    path(
        'api/docs',
        debug_only(SpectacularSwaggerView.as_view(
            url_name='schema',
            authentication_classes=[],
            permission_classes=[AllowAny],
        )),
        name='swagger-ui-noslash',
    ),
    path(
        'api/docs/',
        debug_only(SpectacularSwaggerView.as_view(
            url_name='schema',
            authentication_classes=[],
            permission_classes=[AllowAny],
        )),
        name='swagger-ui',
    ),
    # 安装向导
    path('api/install/', include('src.apps.install.urls')),
    # 系统与插件文档中心
    path('api/help/', include('src.apps.core.help.urls')),
    # 外部 API 凭据 OAuth AS（client_credentials / step-up consent）
    # 与 RFC 9728/8414 元数据——机器/公共端点，走全局静态入口而非 manifest。
    # 注意前缀必须以斜杠结尾（内层 pattern 不带前导斜杠，字面拼接）。
    path('api/oauth/', include('src.apps.core.api_key.oauth_urls')),
    path('.well-known/', include('src.apps.core.api_key.well_known_urls')),
    # SSE：全局入口只做失败关闭（拒绝 channel 查询参数与 es-meta），
    # 业务流一律走各自专属视图。
    path('api/events/', eventstream_events),
    path('_internal/runtime/', include('src.apps.core.runtime_control.urls')),
    # SFTPGo 外部鉴权 Hook：仅容器/本机回环可达，视图校验共享密钥与来源网段。
    path('internal/sftp/', include('src.apps.plugin.core.sftp_gateway.urls')),
]

urlpatterns += urlpatterns_from_manifests()
