"""验证 API v2 插件服务仅能使用声明过的数据与缓存客户端。"""

import pytest

from src.plugin_sdk import PluginService
from src.plugin_sdk.runtime import bind_context
from src.plugin_sdk.testing import FakeHost


def test_api_v2_plugin_service_uses_declared_data_and_cache_clients():
    """验证 API v2 插件服务可访问已声明的模型与缓存命名空间。"""
    host = FakeHost(plugin_id="v2-sample").declare_model(
        "Record",
        fields={"id": "uuid", "version": "int"},
        operations=("get",),
        readable_fields=("id",),
        writable_fields=(),
    ).declare_cache_namespace(
        "state",
        operations=("get",),
        key_fields=(("record_id", "str"),),
        default_ttl_seconds=60,
        max_ttl_seconds=60,
        max_value_bytes=1024,
        recovery="rebuild",
    )
    service = PluginService("v2-sample")
    service.set_context(host.context())

    assert service.context.data.repository("Record") is not None
    assert service.context.cache.namespace("state") is not None


def test_plugin_service_has_no_api_v1_data_or_cache_attributes():
    """验证插件服务类上不存在 API v1 的数据库与缓存属性。"""
    service = PluginService("v1-sample")
    service.set_context(FakeHost(plugin_id="v1-sample").context())

    assert "db_model" not in vars(type(service))
    assert "get_database" not in vars(type(service))
    assert "cache_get" not in vars(type(service))


def test_api_v2_runtime_bound_context_binds_declared_data_client():
    """验证运行时绑定上下文后插件服务可访问已声明的缓存命名空间。"""
    host = FakeHost(plugin_id="v2-runtime").declare_cache_namespace(
        "state",
        operations=("get",),
        key_fields=(("item_id", "str"),),
        default_ttl_seconds=60,
        max_ttl_seconds=60,
        max_value_bytes=1024,
        recovery="rebuild",
    )

    with bind_context(host.context()):
        assert PluginService("v2-runtime").context.cache.namespace("state") is not None
