from django.urls import path

from src.apps.agent.consumer import AgentChatConsumer
from src.apps.core.guard.consumer import GuardUserConsumer
from src.apps.node_manager.node_client.consumer import node_client
from src.apps.node_manager.control.consumer import node_control
from src.apps.node_manager.control.terminal_consumer import terminal_control
from src.apps.node_manager.node_client.multi_channel import (
    NodeCommandStreamConsumer,
    NodeControlConsumer,
    NodeTelemetryConsumer,
    NodeTerminalStreamConsumer,
)

# 静态 WebSocket 路由（核心系统）
websocket_urlpatterns = [
    # 节点客户端（旧版单通道）
    path(r"ws/node/node_client", node_client.as_asgi()),
    # 节点控制器
    path(r"ws/node/node_control/<str:node_uuid>/", node_control.as_asgi()),
    # 终端专用通道，前端通过 useDedicatedChannel 建立连接
    path(r"ws/node/terminal/<str:node_uuid>/", terminal_control.as_asgi()),
    # 节点多通道路由（multi-channel 协议）
    path(r"ws/node/control", NodeControlConsumer.as_asgi()),
    path(r"ws/node/telemetry", NodeTelemetryConsumer.as_asgi()),
    path(r"ws/node/terminal_stream/<str:session_id>/", NodeTerminalStreamConsumer.as_asgi()),
    path(r"ws/node/command_stream/<str:task_uuid>/", NodeCommandStreamConsumer.as_asgi()),
    # Agent 聊天：每条消息由 AsyncBaseConsumer 重验身份，建连时校验会话归属
    path(r"ws/agent/chat/<str:session_id>", AgentChatConsumer.as_asgi()),
    # Guard 审批中心：按登录用户推送角标与状态变化（只下行）
    path(r"ws/guard/user/", GuardUserConsumer.as_asgi()),
]

# 插件 WebSocket 路由通过 apps/plugin/core/dynamic_ws_router.py 的 DynamicWSRouter 动态提供
# 路径格式：/api/plugins/{plugin_id}/ws/{path}
# Agent 运行时是宿主能力，其聊天 WS 固定为 /ws/agent/chat/<session_id>（见上），
# 不再走插件动态路由。
