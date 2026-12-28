"""验证插件 SDK 钩子注册表收集结构化 manifest 字段的行为。"""

from types import SimpleNamespace

import pytest

from src.plugin_sdk.definition import Plugin
from src.plugin_sdk.hook_registry import HookRegistry
from src.plugin_sdk.hooks import (
    clear_declared_hooks_for_module,
    frontend_component,
    model,
    route,
    scheduler_job,
    ws_route,
)


def test_hook_registry_preserves_structured_manifest_fields():
    """验证钩子注册表能保留模型、调度任务、前端组件与路由等结构化 manifest 字段。"""
    clear_declared_hooks_for_module(__name__)
    @model(
        name="QueueEntry",
        table="queue_entry",
        fields={"job_id": {"type": "uuid", "unique": True}},
        indexes=[{"fields": ["job_id"], "name": "queue_job_idx"}],
    )
    class QueueEntry:
        """模型声明桩：仅供 @model 装饰器收集字段与索引。"""

        pass

    @scheduler_job(
        id="scheduling-tick",
        schedule={"interval_seconds": 5},
        task_type="sample_scheduler.tick",
        payload={"limit": 100},
        single_instance=True,
    )
    def tick():
        """调度任务声明桩。"""

        pass

    @frontend_component(
        component_type="agent_tool_card",
        name="OpsCard",
        entry="tools/OpsCard.vue",
        props={"toolNames": ["list_nodes"]},
    )
    def ops_card():
        """前端组件声明桩。"""

        pass

    @route(path="test/status", methods=["GET"])
    def status(request):
        """API 路由声明桩。"""

        return request

    defs = HookRegistry.collect(
        SimpleNamespace(
            __name__=__name__,
            QueueEntry=QueueEntry,
            tick=tick,
            ops_card=ops_card,
            status=status,
        )
    )
    manifest = HookRegistry.to_manifest_dict(defs)

    model_def = manifest["database_models"][0]
    assert model_def["table"] == "queue_entry"
    assert model_def["fields"]["job_id"]["unique"] is True
    assert model_def["indexes"][0]["name"] == "queue_job_idx"

    job_def = manifest["scheduler_jobs"][0]
    assert job_def["id"] == "scheduling-tick"
    assert job_def["task_type"] == "sample_scheduler.tick"
    assert job_def["payload"] == {"limit": 100}

    component = manifest["frontend"][0]
    assert component["type"] == "agent_tool_card"
    assert component["props"]["toolNames"] == ["list_nodes"]

    route_def = manifest["api_routes"][0]
    assert route_def["path"] == "test/status"
    assert "required_permission" not in route_def


def test_hook_registry_preserves_extended_frontend_and_ws_consumer_metadata():
    """验证全局与插件作用域前端组件、WebSocket 路由元数据均被正确收集。"""
    clear_declared_hooks_for_module(__name__)
    sdk_plugin = Plugin("test-plugin")

    @frontend_component(
        component_type="global",
        name="GlobalDock",
        entry="GlobalDock.vue",
    )
    def global_dock():
        """全局前端组件声明桩。"""

        pass

    @sdk_plugin.frontend_component(
        component_type="audit_tab",
        name="AuditTab",
        entry="AuditTab.vue",
    )
    def audit_tab():
        """插件作用域前端组件声明桩。"""

        pass

    @ws_route(
        path="chat/<str:session_id>",
        required_permission="plugin.test-plugin.use",
        consumer="backend.consumer.ChatConsumer",
    )
    def chat_ws_route():
        """WebSocket 路由声明桩。"""

        pass

    defs = HookRegistry.collect(
        SimpleNamespace(
            __name__=__name__,
            global_dock=global_dock,
            audit_tab=audit_tab,
            chat_ws_route=chat_ws_route,
        )
    )
    manifest = HookRegistry.to_manifest_dict(defs)

    component_types = {item["type"] for item in manifest["frontend"]}
    assert component_types == {"global", "audit_tab"}

    ws_route_def = manifest["websocket_routes"][0]
    assert ws_route_def["path"] == "chat/<str:session_id>"
    assert ws_route_def["consumer"] == "backend.consumer.ChatConsumer"
    assert ws_route_def["required_permission"] == "plugin.test-plugin.use"


def test_frontend_component_rejects_extra_scripts_declaration():
    """宿主运行时禁止插件注入额外脚本资源，声明期（装饰器）即拒绝。"""
    with pytest.raises(ValueError, match="不允许声明 scripts"):
        frontend_component(
            component_type="page",
            name="BadPage",
            entry="BadPage.vue",
            scripts=["BadPage.extra.js"],
        )

    sdk_plugin = Plugin("test-plugin")
    with pytest.raises(ValueError, match="不允许声明 scripts"):
        sdk_plugin.frontend_component(
            component_type="page",
            name="BadPage",
            entry="BadPage.vue",
            scripts=["BadPage.extra.js"],
        )
