"""api_key URL 路由（manifest 前缀: /api/api_keys/）。

OAuth AS 与 well-known 路由是公共端点（客户端凭据即身份 / 只读元数据），
按项目约定挂在全局静态入口 ``Tenon/urls.py``，不走本文件。
"""
from __future__ import annotations

from django.urls import path

from src.apps.core.api_key import views

urlpatterns = [
    path("", views.ApiKeyListCreateAPIView.as_view(), name="api-key-list"),
    # 固定路径必须排在 <key_id> 详情之前（同段数不同名，Django 不混淆，
    # 但保持阅读顺序与调用记录一致）
    path("calls/<uuid:key_id>", views.ApiKeyCallsAPIView.as_view(), name="api-key-calls"),
    path("rotate/<uuid:key_id>", views.ApiKeyRotateAPIView.as_view(), name="api-key-rotate"),
    path("revoke/<uuid:key_id>", views.ApiKeyRevokeAPIView.as_view(), name="api-key-revoke"),
    # 非 MCP 通道 2FA grant 签发（自授权窄端点；只签发不执行）
    path("grants/", views.ApiKeyGrantAPIView.as_view(), name="api-key-grant"),
    path("<uuid:key_id>", views.ApiKeyDetailAPIView.as_view(), name="api-key-detail"),
]
