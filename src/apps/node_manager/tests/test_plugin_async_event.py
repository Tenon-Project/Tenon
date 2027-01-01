"""插件异步节点事件回归测试：plugin_node_action 事件分派与防伪造安全边界。"""

from __future__ import annotations

import json
from unittest.mock import AsyncMock, patch

from src.apps.node_manager.workers.gateway_async_handlers import dispatch_async_node_event


def test_plugin_node_action_dispatches_to_registered_plugin_handler() -> None:
    """插件 action 事件被分派到已注册的插件处理器，并携带可信节点 UUID。"""
    payload = {"request_id": "request-1", "job_id": "job-1", "status": "running"}
    with patch(
        "src.apps.plugin.core.manager.plugin_manager.handle_plugin_action",
        new=AsyncMock(return_value={"ok": True}),
    ) as handler:
        assert dispatch_async_node_event("node-1", {
            "plugin_node_action": {
                "action": "plugin:example-runner:state_changed",
                "payload_json": json.dumps(payload),
            },
        })

    handler.assert_awaited_once_with("plugin:example-runner:state_changed", payload, authenticated_node_uuid="node-1")


def test_invalid_plugin_node_action_is_not_dispatched() -> None:
    """payload_json 不是 JSON 对象时事件被丢弃，不触碰插件处理器。"""
    with patch(
        "src.apps.plugin.core.manager.plugin_manager.handle_plugin_action",
        new=AsyncMock(),
    ) as handler:
        assert dispatch_async_node_event("node-1", {
            "plugin_node_action": {
                "action": "plugin:example-runner:output",
                "payload_json": "[]",
            },
        })

    handler.assert_not_awaited()


def test_plugin_node_action_cannot_claim_a_different_node() -> None:
    """载荷中声明的 node_uuid 与来源节点不一致时拒绝分派，防止节点冒名。"""
    with patch(
        "src.apps.plugin.core.manager.plugin_manager.handle_plugin_action",
        new=AsyncMock(),
    ) as handler:
        assert dispatch_async_node_event("node-1", {
            "plugin_node_action": {
                "action": "plugin:example-runner:state_changed",
                "payload_json": json.dumps({"node_uuid": "node-2"}),
            },
        })

    handler.assert_not_awaited()

def test_trusted_node_action_origin_is_invocation_local_and_not_payload():
    """可信节点 action 来源绑定在调用上下文而非载荷中，上下文退出后恢复。"""
    from src.apps.plugin.core.invocation import bind_authenticated_node_action
    from src.plugin_sdk.runtime import get_node_action_origin
    assert get_node_action_origin() is None
    with bind_authenticated_node_action("node-verified", "plugin:example:output_frame"):
        assert get_node_action_origin() == ("node-verified", "plugin:example:output_frame")
        with bind_authenticated_node_action(None, "plugin:example:legacy"):
            assert get_node_action_origin() is None
        assert get_node_action_origin() == ("node-verified", "plugin:example:output_frame")
    assert get_node_action_origin() is None


def test_unknown_execution_output_is_deferred_with_bounded_shared_warning():
    from src.apps.node_manager.workers import gateway_plugin_async as mod
    result = {"status": "deferred", "reason": "unknown_job"}
    action = "plugin:example:output_frame"
    event = {"action": action, "payload_json": "{}"}
    with patch.object(mod, "FRAME_ACTIONS", frozenset({action})), \
            patch.object(mod, "_unknown_output_next_check", 0), \
            patch.object(mod, "monotonic", side_effect=[100, 101, 161]), \
            patch("django.core.cache.cache.add", side_effect=[True, False]) as add, \
            patch("src.apps.node_manager.services.output_envelope.settings_open_output", return_value={}) as opened, \
            patch("src.apps.plugin.core.manager.plugin_manager.handle_plugin_action",
                new=AsyncMock(return_value=result)) as handler, \
            patch.object(mod.Log, "warning") as warn:
        for _ in range(3):
            mod._on_plugin_node_action("verified-node", event)
        assert opened.call_count == 3 and handler.await_count == 3
        assert add.call_count == 2 and warn.call_count == 1
        assert "未确认" in warn.call_args.args[0]


def test_unknown_deferred_result_does_not_hide_actual_gateway_error():
    from src.apps.node_manager.workers import gateway_plugin_async as mod
    action = "plugin:example:output_frame"
    with patch("src.apps.node_manager.services.output_envelope.settings_open_output", return_value={}), \
            patch("src.apps.plugin.core.manager.plugin_manager.handle_plugin_action",
                new=AsyncMock(return_value={"error": "authenticated output frame failure"})), \
            patch.object(mod, "_warn_deferred_unknown_output") as deferred, \
            patch.object(mod.Log, "warning") as warn:
        mod._on_plugin_node_action("verified-node", {"action": action, "payload_json": "{}"})
        deferred.assert_not_called()
        assert "处理失败" in warn.call_args.args[0]
