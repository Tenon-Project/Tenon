"""Django setup 后运行态初始化边界测试。"""
from __future__ import annotations

from importlib import import_module
from unittest.mock import patch


def test_database_backed_app_ready_methods_do_not_initialize_runtime(monkeypatch) -> None:
    """AppConfig.ready 不得读取数据库、写缓存或生成运行态配置。"""
    from src.apps.screen.apps import ScreenConfig
    from src.apps.setting.apps import SettingConfig
    from src.apps.user_manager.apps import UserManagerConfig

    monkeypatch.delenv('SKIP_READY_DB_ACCESS', raising=False)
    setting_config = SettingConfig('src.apps.setting', import_module('src.apps.setting'))
    user_config = UserManagerConfig('src.apps.user_manager', import_module('src.apps.user_manager'))
    screen_config = ScreenConfig('src.apps.screen', import_module('src.apps.screen'))

    with (
        patch('src.apps.setting.util.ConfigService.ConfigService') as config_service,
        patch.object(user_config, '_UserManagerConfig__load_disable_user_list') as load_disabled,
        patch.object(screen_config, 'cache_init') as reset_screen_cache,
    ):
        setting_config.ready()
        user_config.ready()
        screen_config.ready()

    config_service.assert_not_called()
    load_disabled.assert_not_called()
    reset_screen_cache.assert_not_called()


def test_runtime_startup_initializes_each_database_backed_app_once(monkeypatch) -> None:
    """显式运行态 bootstrap 必须初始化全部组件，且同进程内保持幂等。"""
    from src.apps.core import runtime_startup

    calls: list[str] = []

    class _RuntimeConfig:
        """记录运行态初始化调用的 AppConfig 替身。"""

        def __init__(self, label: str) -> None:
            """保存用于断言调用顺序的标签。"""
            self.label = label

        def initialize_runtime(self) -> bool:
            """记录初始化并报告成功。"""
            calls.append(self.label)
            return True

    configs = {
        label: _RuntimeConfig(label)
        for label in ('setting', 'user_manager', 'screen')
    }
    monkeypatch.delenv('SKIP_READY_DB_ACCESS', raising=False)
    monkeypatch.setattr(runtime_startup, '_runtime_initialized', False)
    monkeypatch.setattr(
        runtime_startup.django_apps,
        'get_app_config',
        lambda label: configs[label],
    )

    assert runtime_startup.initialize_runtime_state_once() is True
    assert runtime_startup.initialize_runtime_state_once() is True
    assert calls == ['setting', 'user_manager', 'screen']


def test_runtime_startup_honors_database_access_skip(monkeypatch) -> None:
    """迁移与静态检查进程设置跳过标记时不得触发运行态初始化。"""
    from src.apps.core import runtime_startup

    monkeypatch.setenv('SKIP_READY_DB_ACCESS', '1')
    monkeypatch.setattr(runtime_startup, '_runtime_initialized', False)
    with patch.object(runtime_startup.django_apps, 'get_app_config') as get_app_config:
        assert runtime_startup.initialize_runtime_state_once() is False

    get_app_config.assert_not_called()


def test_runtime_startup_marker_waits_for_all_initializers_and_retries(monkeypatch):
    """任一初始化器未成功时不置完成标记，补齐后重试并恰好各执行一次。"""
    from types import SimpleNamespace
    from src.apps.core import runtime_startup

    monkeypatch.delenv("SKIP_READY_DB_ACCESS", raising=False)
    monkeypatch.setattr(runtime_startup, "_runtime_initialized", False)
    calls = []
    complete = {"screen": False}
    def initialize(label):
        """桩初始化器：记录调用并按预置完成状态返回结果。"""
        calls.append(label)
        return complete.get(label, True)
    monkeypatch.setattr(runtime_startup.django_apps, "get_app_config",
                       lambda label: SimpleNamespace(initialize_runtime=lambda: initialize(label)))
    assert runtime_startup.initialize_runtime_state_once() is False
    assert runtime_startup._runtime_initialized is False
    complete["screen"] = True
    assert runtime_startup.initialize_runtime_state_once() is True
    assert runtime_startup._runtime_initialized is True
    assert runtime_startup.initialize_runtime_state_once() is True
    assert calls == ["setting", "user_manager", "screen"] * 2


def test_plugin_startup_marker_waits_for_success(monkeypatch):
    """插件加载失败不置完成标记，重试成功后热重载监控只启动一次。"""
    import pytest
    from src.apps.plugin import startup

    monkeypatch.setattr(startup, "_plugins_loaded", False)
    calls = []
    def fail_then_succeed():
        """桩加载器：首次抛出异常，后续成功。"""
        calls.append("load")
        if calls == ["load"]:
            raise RuntimeError("startup probe failure")
    monkeypatch.setattr(startup.plugin_manager, "load_all_plugins", fail_then_succeed)
    monkeypatch.setattr(startup.plugin_hot_reload_monitor, "start", lambda: calls.append("monitor"))
    with pytest.raises(RuntimeError, match="startup probe failure"):
        startup.load_plugins_once()
    assert not startup.plugins_loaded()
    startup.load_plugins_once()
    assert startup.plugins_loaded()
    startup.load_plugins_once()
    assert calls == ["load", "load", "monitor"]
