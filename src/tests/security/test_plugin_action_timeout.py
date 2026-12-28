"""插件节点 action 超时参数校验与注册表归属约束测试。"""

from unittest.mock import Mock

import pytest

from src.apps.plugin.core import port_adapters
from src.apps.plugin.core.registry import PluginRegistry


@pytest.mark.parametrize("seconds", [0, -1, 3601, True, "60", 1.5])
def test_action_timeout_rejects_invalid_values(seconds):
    """非正整数、超长值与错误类型的超时参数一律拒绝注册。"""
    with pytest.raises(ValueError):
        PluginRegistry().register_node_action(
            "sample", "task", None, direction="panel_to_node", timeout_seconds=seconds,
        )


def test_action_deadline_is_owned_by_registered_action(monkeypatch):
    """超时以注册表声明为准，调用方传入的值不得覆盖或跨插件派发。"""
    registry = PluginRegistry()
    monkeypatch.setattr(registry, "_node_actions", {})
    registry.register_node_action("sample", "task", None, direction="panel_to_node", timeout_seconds=2500)
    rpc = Mock(return_value={"ok": True})
    monkeypatch.setattr(port_adapters.default_plugin_rpc, "invoke", rpc)
    monkeypatch.setattr(port_adapters, "cache", Mock())
    port = port_adapters.HostOpsPortAdapter("sample")
    with pytest.raises(PermissionError):
        port.dispatch_node_action({}, "node", "plugin:other:task", {})
    rpc.assert_not_called()
    port.dispatch_node_action({}, "node", "plugin:sample:task", {"timeout_seconds": 9999})
    assert rpc.call_args.kwargs["timeout_seconds"] == 2500
