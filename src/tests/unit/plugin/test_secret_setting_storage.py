"""插件 secret 设置项的宿主层存储与引用迁移测试。"""
import pytest


@pytest.fixture
def secret_plugin(db):
    """创建带 secret 设置项定义的已启用插件。"""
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
def test_reconcile_loaded_plugins_omits_manifest(secret_plugin, django_assert_num_queries, monkeypatch):
    from src.apps.plugin.core.manager import plugin_manager
    from src.apps.plugin.models import Plugin

    loaded = set(Plugin.objects.filter(status="enabled").values_list("name", flat=True))
    monkeypatch.setattr(plugin_manager.registry, "get_all_plugins", lambda: loaded)
    monkeypatch.setattr(plugin_manager, "_restore_failures", {})
    with django_assert_num_queries(1) as queries:
        assert plugin_manager.reconcile_runtime_state() == {"loaded": [], "unloaded": []}
    assert "manifest" not in queries[0]["sql"].lower()


@pytest.mark.django_db
def test_setting_projection(secret_plugin, django_assert_num_queries):
    from src.apps.plugin.core.definitions import read_plugin_setting
    from src.apps.plugin.core.hot_reload import _poll_settings

    with django_assert_num_queries(1) as queries:
        assert read_plugin_setting(secret_plugin.name, "password", permissions=["setting.read"]) == ""
    assert "manifest" not in queries[0]["sql"].lower()
    with django_assert_num_queries(1):
        _poll_settings()
    secret_plugin.status = "error"
    secret_plugin.save(update_fields=["status"])
    assert read_plugin_setting(secret_plugin.name, "password", permissions=["setting.read"]) is None


@pytest.mark.django_db
def test_secret_setting_persists_reference_and_never_returns_value_to_settings_schema(secret_plugin, monkeypatch):
    """secret 值以引用落库，schema 与读取接口不返回明文。"""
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
    """注册 secret 设置项时宿主层既有明文自动迁移为引用。"""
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
    """显式清除 secret 设置项时旧密钥引用被吊销。"""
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
