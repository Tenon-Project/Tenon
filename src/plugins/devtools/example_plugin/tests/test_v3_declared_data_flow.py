"""示例插件的 v3 声明数据流、事件幂等与清单编译测试。"""
from __future__ import annotations

import asyncio
import importlib.util
from pathlib import Path

import yaml

from src.plugin_sdk import CacheKey
from src.plugin_sdk.events import PluginEvent
from src.plugin_sdk.testing import FakeHost


PLUGIN_ROOT = Path(__file__).resolve().parents[1]


def _load_backend_module():
    """按文件路径加载插件后端模块，避免依赖宿主插件加载器。

    Returns:
        已执行完毕的后端模块对象。
    """
    spec = importlib.util.spec_from_file_location(
        "example_plugin_v3_backend",
        PLUGIN_ROOT / "backend" / "__init__.py",
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _declared_host() -> FakeHost:
    """构造已声明计数模型、反向事件关系与缓存命名空间的测试宿主。

    Returns:
        预置了操作员的 FakeHost 实例。
    """
    return (
        FakeHost(plugin_id="example_plugin")
        .with_user(7, "operator")
        .declare_model(
            "ExampleCounter",
            fields={
                "id": "uuid",
                "counter_key": "str",
                "count": "int",
                "version": "int",
                "idempotency_key": "str",
                "created_at": "datetime",
                "updated_at": "datetime",
            },
            operations=("get", "list", "create", "update"),
            readable_fields=(
                "counter_key", "count", "version", "idempotency_key",
                "created_at", "updated_at",
            ),
            writable_fields=("counter_key", "count"),
            filters={"counter_key": ("eq",)},
            ordering=("id",),
            scope="plugin",
            idempotency_field="idempotency_key",
        )
        .declare_model(
            "ExampleCounterEvent",
            fields={
                "id": "uuid",
                "counter_id": "uuid",
                "event_name": "str",
                "payload": "json",
                "version": "int",
                "idempotency_key": "str",
                "created_at": "datetime",
            },
            operations=("list", "create"),
            readable_fields=(
                "counter_id", "event_name", "payload", "version",
                "idempotency_key", "created_at",
            ),
            writable_fields=("counter_id", "event_name", "payload"),
            filters={"counter_id": ("eq",), "idempotency_key": ("eq",)},
            ordering=("created_at", "id"),
            scope="plugin",
            idempotency_field="idempotency_key",
        )
        .declare_relation(
            "ExampleCounter",
            name="events",
            target="ExampleCounterEvent",
            direction="reverse",
            local_field="id",
            remote_field="counter_id",
            cardinality="many",
        )
        .declare_cache_namespace(
            "counter_state",
            operations=("get", "set"),
            key_fields=(("scope", "enum"),),
            enum_values={"scope": ("global",)},
            default_ttl_seconds=60,
            max_ttl_seconds=60,
            max_value_bytes=4096,
            recovery="rebuild_from_counter",
        )
    )


def test_custom_event_persists_counter_and_reverse_event_then_updates_declared_cache():
    """自定义事件须落库计数与反向事件记录，并刷新已声明的缓存命名空间。"""
    module = _load_backend_module()
    host = _declared_host()

    asyncio.run(module.on_custom_event(
        host.context(),
        PluginEvent(
            name="example:custom_event",
            data={"kind": "sample"},
            source_plugin="test-plugin",
            timestamp=1_700_000_001,
        ),
    ))

    status = module.plugin_get_status(host.context())

    assert status["counter"] == 1
    assert status["events"] == 1
    assert host.context().cache.namespace("counter_state").get(
        key=CacheKey({"scope": "global"}),
    ) == {"counter": 1, "events": 1}
    operations = [call[0] for call in host.gateway.calls]
    assert "data:ExampleCounter:create" in operations
    assert "data:ExampleCounterEvent:create" in operations
    assert "cache:counter_state:set" in operations


def test_replayed_event_is_idempotent_for_counter_and_reverse_record():
    """重复投递同一事件不得重复累加计数或重复写入事件记录。"""
    module = _load_backend_module()
    host = _declared_host()
    event = PluginEvent(
        name="example:custom_event",
        data={"kind": "replay"},
        source_plugin="test-plugin",
        timestamp=1_700_000_002,
    )

    asyncio.run(module.on_custom_event(host.context(), event))
    asyncio.run(module.on_custom_event(host.context(), event))

    assert module.plugin_get_status(host.context())["counter"] == 1
    assert module.plugin_get_status(host.context())["events"] == 1


def test_example_greeting_uses_fixed_current_user_client_and_manifest_compiles():
    """问候接口只经宿主用户服务取当前身份，且插件目录可通过严格沙箱校验。"""
    module = _load_backend_module()
    host = _declared_host()

    response = module.api_hello(host.context(), host.request(method="GET"))

    assert response["data"]["user"] == {"id": 7, "username": "operator"}
    assert "system:users:profile.read" in [call[0] for call in host.gateway.calls]
    manifest = yaml.safe_load((PLUGIN_ROOT / "plugin.yaml").read_text(encoding="utf-8"))
    from src.apps.plugin.core.manifest_v2 import normalize_api_v2_data_contract
    from src.apps.plugin.core.strict_sandbox import validate_plugin_directory

    contract = normalize_api_v2_data_contract(manifest)

    assert {model.name for model in contract.plugin_models} == {
        "ExampleCounter", "ExampleCounterEvent",
    }
    assert contract.system_operations[0].approval_id == "system:users:profile.read"
    assert not [issue for issue in validate_plugin_directory(str(PLUGIN_ROOT)).issues if issue.severity == "error"]
