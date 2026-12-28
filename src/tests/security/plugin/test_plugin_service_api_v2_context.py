"""API v2 PluginService 外部 Hook 的 SDK 上下文回归。"""

from types import SimpleNamespace

from src.apps.plugin.core.loader import PluginLoader
from src.apps.plugin.core.sdk_adapter import PluginServiceAdapter
from src.plugin_sdk import PluginService
from src.plugin_sdk.runtime import bind_context, get_context


def test_loader_rebinds_v2_plugin_service_callable_to_sdk_data_context():
    """加载器把 v2 服务可调用对象重绑到 SDK 上下文，且不污染调用方上下文。"""
    class ContextAwareService(PluginService):
        """读取当前 SDK 上下文的探针服务。"""

        def current_context(self):
            """返回当前 SDK 上下文。"""
            return get_context()

    class ContextAwareAdapter(PluginServiceAdapter):
        """带探针服务的 v2 适配器。"""

        sdk_service = ContextAwareService("context-probe")
        sdk_manifest = {"api_version": 2}

    adapter = ContextAwareAdapter()
    handler = PluginLoader()._resolve_handler(adapter, adapter.sdk_service.current_context)
    legacy_context = SimpleNamespace(plugin_id="context-probe")

    with bind_context(legacy_context):
        assert handler() is adapter._sdk_context
        assert handler().data is adapter._sdk_context.data
        assert get_context() is legacy_context
