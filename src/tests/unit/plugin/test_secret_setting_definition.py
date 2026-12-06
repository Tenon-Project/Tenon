import pytest

from src.apps.plugin.core.definitions import PluginDefinitionError, normalize_setting_definition


def test_secret_setting_definition_is_reference_only_and_uses_password_input():
    definition = normalize_setting_definition("message-smtp", {
        "key": "password",
        "label": "SMTP 密码",
        "type": "secret",
        "default": "",
        "ui": {"component": "password"},
    })

    assert definition["data_type"] == "secret"
    assert definition["default_value"] == ""


@pytest.mark.parametrize("setting", (
    {"type": "secret", "default": "not-empty", "ui": {"component": "password"}},
    {"type": "secret", "default": "", "ui": {"component": "text"}},
))
def test_secret_setting_definition_rejects_default_secret_or_non_password_widget(setting):
    with pytest.raises(PluginDefinitionError):
        normalize_setting_definition("message-smtp", {"key": "password", "label": "密码", **setting})
