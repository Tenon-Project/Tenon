"""插件 secret 类型设置项定义的契约测试。"""
import pytest

from src.apps.plugin.core.definitions import PluginDefinitionError, normalize_setting_definition


def test_secret_setting_definition_is_reference_only_and_uses_password_input():
    """secret 设置项仅存引用且默认值必须为空、使用 password 组件。"""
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
    """非空默认密钥值或非 password 组件的 secret 定义被拒绝。"""
    with pytest.raises(PluginDefinitionError):
        normalize_setting_definition("message-smtp", {"key": "password", "label": "密码", **setting})
