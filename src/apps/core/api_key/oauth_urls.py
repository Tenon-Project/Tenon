"""OAuth AS 与 well-known 路由（全局静态入口，AppConfig 聚合不走 manifest 前缀）。

- ``api/oauth/token``            — machine 通道（client_secret / code 兑换）
- ``api/oauth/mcp/stepup/*``     — step-up consent 接口（登录态，subject 本人）
- ``.well-known/*``              — RFC 9728 / 8414 元数据（AllowAny 只读）

该片段被 ``Tenon/urls.py`` 挂载：
``path('api/oauth', include(...))``（APPEND_SLASH=False，token 端点同时
声明带/不带尾斜线两条，与中间件白名单两种形态对齐）。
"""
from __future__ import annotations

from django.urls import path

from src.apps.core.api_key import views

urlpatterns = [
    path("token", views.OAuthTokenAPIView.as_view(), name="oauth-token"),
    path("token/", views.OAuthTokenAPIView.as_view(), name="oauth-token-slash"),
    path("mcp/stepup/ticket", views.StepUpTicketAPIView.as_view(), name="oauth-stepup-ticket"),
    path("mcp/stepup/check", views.StepUpCheckAPIView.as_view(), name="oauth-stepup-check"),
    path("mcp/stepup/approve", views.StepUpApproveAPIView.as_view(), name="oauth-stepup-approve"),
    path("mcp/stepup/deny", views.StepUpDenyAPIView.as_view(), name="oauth-stepup-deny"),
]
