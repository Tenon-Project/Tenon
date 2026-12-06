"""LLM 连接器 URL 路由。

路由前缀: /api/llm/
"""
from django.urls import path

from src.apps.core.llm import views


urlpatterns = [
    path("connectors", views.connectors, name="llm-connectors"),
    path("models", views.models, name="llm-models"),
    # 供应商：宿主级 LLM 配置的唯一入口。providers/models 必须排在
    # providers 之前解析也无碍（Django 按顺序匹配，前者更具体）。
    path("providers", views.providers, name="llm-providers"),
    path("providers/models", views.provider_models, name="llm-provider-models"),
    path("complete", views.complete, name="llm-complete"),
    path("completion-config", views.completion_config, name="llm-completion-config"),
    # 统一中转：路径后缀决定客户端说的是哪种协议（OpenAI Chat /
    # OpenAI Responses / Anthropic Messages），供应商与上游地址由
    # 票据绑定的 provider_key 决定，不信任客户端传入。
    path("relay/<path:relay_path>", views.LLMRelayView.as_view(), name="llm-relay"),
]