"""System Settings consumes plugin-list config entry metadata."""
import os
from types import SimpleNamespace

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "Tenon.settings")

import django
import pytest

django.setup()

from src.apps.plugin.api import plugin_api


@pytest.mark.parametrize(
    ("entry", "allowed", "visible", "required"),
    [
        ({"entry": "Environment.vue", "required_permission": "plugin.demo.env.manage"}, False, False, "plugin.demo.env.manage"),
        ({"entry": "Environment.vue", "required_permission": "plugin.demo.env.manage"}, True, True, "plugin.demo.env.manage"),
        ({"entry": "Legacy.vue"}, False, False, plugin_api.PERM_CHANGE_SETTINGS),
        ({"entry": "Legacy.vue"}, True, True, plugin_api.PERM_CHANGE_SETTINGS),
        (None, True, False, None),
        ("invalid", True, False, None),
    ],
)
def test_plugin_list_only_discloses_authorized_config_entry(monkeypatch, entry, allowed, visible, required):
    seen = []
    request = SimpleNamespace()
    def gate(req, permission):
        assert req is request
        seen.append(permission)
        return None if allowed else object()
    monkeypatch.setattr(plugin_api, "_require_user_permission", gate)
    plugin = {"id": "demo", "version": "1", "status": "enabled", "config_entry": entry}
    result = plugin_api._plugin_list_summary(plugin, request)
    assert ("config_entry" in result) is visible
    assert result["id"] == "demo" and result["status"] == "enabled"
    assert plugin["config_entry"] == entry
    assert seen == ([required] if required is not None else [])
