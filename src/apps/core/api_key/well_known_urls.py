"""well-known OAuth 元数据路由（RFC 9728 / 8414）。

挂载见 ``Tenon/urls.py``：``path('.well-known/', include(...))``。
两个端点均为 AllowAny 只读，无状态、无副作用。
"""
from __future__ import annotations

from django.urls import path

from src.apps.core.api_key import views

urlpatterns = [
    path(
        "oauth-protected-resource",
        views.ProtectedResourceMetadataView.as_view(),
        name="well-known-protected-resource",
    ),
    path(
        "oauth-authorization-server",
        views.AuthorizationServerMetadataView.as_view(),
        name="well-known-authorization-server",
    ),
]
