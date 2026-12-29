"""动态插件 WebSocket 路由的受信 SDK 上下文安全回归。"""

from __future__ import annotations

import asyncio

from src.apps.plugin.core.dynamic_ws_router import DynamicWSRouter
from src.apps.plugin.core.invocation import get_current_invocation
from src.apps.plugin.core.sdk_adapter import PluginCapabilityGateway
from src.plugin_sdk.runtime import get_context
from src.plugin_sdk.testing import FakeHost


class _BoundPlugin:
    """返回固定 SDK 上下文的最小插件替身。"""

    plugin_id = "sample-plugin"

    def __init__(self, context):
        """保存注入的插件上下文。"""
        self._context = context

    def _bound_sdk_context(self):
        """返回构造时注入的插件上下文。"""
        return self._context


class _ContextProbeConsumer:
    """探针 Consumer，把当前调用与上下文信息回传给测试。"""

    @classmethod
    def as_asgi(cls):
        """构造探针 ASGI 应用，接受连接时回传可见的身份字段。"""
        async def application(scope, receive, send):
            """回传插件 id、最终用户、能力与身份来源。"""
            invocation = get_current_invocation()
            context = get_context()
            identity = PluginCapabilityGateway(
                _BoundPlugin(context), {"api_version": 2},
            )._trusted_invocation_identity()
            await send({
                "type": "websocket.accept",
                "plugin_id": context.plugin_id,
                "actor_user_id": invocation.actor_user_id if invocation else None,
                "capability": invocation.capability if invocation else "",
                "identity_source": identity.source,
            })

        return application


def _run(application, scope):
    """以固定 scope 驱动 ASGI 应用并收集全部出站消息。"""
    messages = []

    async def receive():
        """始终返回一次 websocket.connect。"""
        return {"type": "websocket.connect"}

    async def send(message):
        """累积应用发出的消息。"""
        messages.append(message)

    asyncio.run(application(scope, receive, send))
    return messages


def test_dynamic_plugin_ws_binds_verified_scope_user_to_sdk_invocation(monkeypatch):
    """插件 Consumer 只能取得宿主验证过的最终用户身份。"""
    host = FakeHost(plugin_id="sample-plugin").with_user(27, "operator")
    plugin = _BoundPlugin(host.context())
    monkeypatch.setattr(
        "src.apps.plugin.core.registry.PluginRegistry.get_plugin",
        lambda _registry, plugin_id: plugin if plugin_id == "sample-plugin" else None,
    )

    router = DynamicWSRouter([])
    application = router._bound_plugin_consumer_asgi("sample-plugin", _ContextProbeConsumer)

    messages = _run(application, {"type": "websocket", "user_id": 27})

    assert messages == [{
        "type": "websocket.accept",
        "plugin_id": "sample-plugin",
        "actor_user_id": 27,
        "capability": "plugin.websocket",
        "identity_source": "websocket",
    }]


def test_dynamic_plugin_ws_rejects_anonymous_scope_before_consumer(monkeypatch):
    """无认证身份时不得让插件 Consumer 获得无约束的数据上下文。"""
    host = FakeHost(plugin_id="sample-plugin").with_user(27, "operator")
    plugin = _BoundPlugin(host.context())
    monkeypatch.setattr(
        "src.apps.plugin.core.registry.PluginRegistry.get_plugin",
        lambda _registry, plugin_id: plugin if plugin_id == "sample-plugin" else None,
    )

    router = DynamicWSRouter([])
    application = router._bound_plugin_consumer_asgi("sample-plugin", _ContextProbeConsumer)

    messages = _run(application, {"type": "websocket", "user_id": 0})

    assert messages == [{"type": "websocket.close", "code": 4001}]
