"""静态 WebSocket 路由表：声明 Agent 聊天与审批事件推送通道。"""

from django.urls import path

from src.apps.agent.consumer import AgentChatConsumer
from src.apps.core.guard.consumer import GuardUserConsumer

# Agent WS consumer 走 JWTWebSocketMiddleware，不挂在 DRF ViewSet 权限矩阵上；
# 控制端与节点通道已全面切换至 Go gRPC 网关，节点相关 WebSocket 路由已下线。
websocket_urlpatterns = [
    path(r"ws/agent/chat/<str:session_id>", AgentChatConsumer.as_asgi()),
    # 审批事件实时推送：user_{id}_events
    path(r"ws/guard/user/", GuardUserConsumer.as_asgi()),
]
