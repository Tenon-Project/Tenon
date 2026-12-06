import pytest


@pytest.fixture
def secret_plugin(db):
    from src.apps.plugin.models import Plugin, PluginSettingDefinition
    from src.apps.setting.models import Settings

    plugin = Plugin.objects.create(
        name="secret-setting-plugin",
        version="1.0.0",
        directory_name="secret-setting-plugin",
        status="enabled",
        permissions=["setting.define", "setting.read"],
        approved_permissions=["setting.define", "setting.read"],
    )
    PluginSettingDefinition.objects.create(
        plugin=plugin,
        key="plugin.secret-setting-plugin.password",
        label="Password",
        default_value="",
        data_type="secret",
        ui={"component": "password"},
        active=True,
    )
    Settings.objects.create(key="plugin.secret-setting-plugin.password", value="")
    return plugin


@pytest.mark.django_db
def test_secret_setting_persists_reference_and_never_returns_value_to_settings_schema(secret_plugin, monkeypatch):
    from src.apps.plugin.core import definitions
    from src.apps.setting.models import Settings

    calls = []
    monkeypatch.setattr(
        definitions,
        "_secret_setting_reference",
        lambda plugin, key, value, user=None: calls.append((plugin.name, key, value, user)) or "plugin-secret://secret-setting-plugin/settings/password",
    )

    changed = definitions.update_plugin_settings({
        "plugin.secret-setting-plugin": {"password": "plaintext-password"},
    })
    schema = definitions.get_plugin_settings_schema()["plugin.secret-setting-plugin"]["password"]

    assert changed == ["plugin.secret-setting-plugin.password"]
    assert calls[0][2] == "plaintext-password"
    assert Settings.objects.get(key="plugin.secret-setting-plugin.password").value == "plugin-secret://secret-setting-plugin/settings/password"
    assert schema["value"] == ""
    assert schema["secret_configured"] is True
    assert definitions.read_plugin_setting("secret-setting-plugin", "password", permissions=["setting.read"]) == "plugin-secret://secret-setting-plugin/settings/password"


@pytest.mark.django_db
def test_register_secret_setting_migrates_existing_plaintext_in_host_layer(monkeypatch):
    from src.apps.plugin.core import definitions
    from src.apps.plugin.models import Plugin
    from src.apps.setting.models import Settings

    plugin = Plugin.objects.create(
        name="legacy-secret-setting-plugin",
        version="1.0.0",
        directory_name="legacy-secret-setting-plugin",
        status="disabled",
        permissions=["setting.define"],
        approved_permissions=["setting.define"],
    )
    setting_key = "plugin.legacy-secret-setting-plugin.password"
    Settings.objects.create(key=setting_key, value="old-plaintext")
    monkeypatch.setattr(
        definitions,
        "_secret_setting_reference",
        lambda *_args, **_kwargs: "plugin-secret://legacy-secret-setting-plugin/settings/password",
    )

    definitions.register_plugin_setting("legacy-secret-setting-plugin", {
        "key": "password", "label": "Password", "type": "secret", "default": "", "ui": {"component": "password"},
    }, permissions=plugin.permissions)

    assert Settings.objects.get(key=setting_key).value == "plugin-secret://legacy-secret-setting-plugin/settings/password"


@pytest.mark.django_db
def test_explicit_secret_setting_clear_revokes_the_old_secret(secret_plugin, monkeypatch):
    from src.apps.plugin.core import definitions
    from src.apps.setting.models import Settings

    key = "plugin.secret-setting-plugin.password"
    Settings.objects.filter(key=key).update(value="plugin-secret://secret-setting-plugin/settings/password")
    cleared = []
    monkeypatch.setattr(definitions, "_clear_secret_setting", lambda *args: cleared.append(args))

    changed = definitions.update_plugin_settings({"plugin.secret-setting-plugin": {"password": None}})

    assert changed == [key]
    assert Settings.objects.get(key=key).value == ""
    assert cleared[0][1] == key
