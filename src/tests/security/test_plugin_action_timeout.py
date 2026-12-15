from unittest.mock import Mock

import pytest

from src.apps.plugin.core import port_adapters
from src.apps.plugin.core.registry import PluginRegistry


@pytest.mark.parametrize("seconds", [0, -1, 3601, True, "60", 1.5])
def test_action_timeout_rejects_invalid_values(seconds):
    with pytest.raises(ValueError):
        PluginRegistry().register_node_action(
            "sample", "task", None, direction="panel_to_node", timeout_seconds=seconds,
        )


def test_action_deadline_is_owned_by_registered_action(monkeypatch):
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
