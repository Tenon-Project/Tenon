"""LLM 连接器配置状态的实时性测试。

历史缺陷：``ConnectorRegistry`` 缓存的是插件加载时的连接器定义快照。
管理员之后在设置页保存 API 地址与密钥，注册表里的 ``configured`` /
``missing_config`` 不会更新，导致界面持续显示「未配置」，
Agent Core 的默认连接器下拉也被标成未配置。

修复点：读取连接器列表、构建模型、拉取模型时，按当前持久化设置重算
配置完成状态，而不是信任注册时的快照。
"""

from __future__ import annotations

from typing import Any

import pytest

from src.apps.core.llm.registry import ConnectorRegistry


PLUGIN_ID = 'agent-llm-fake-connector'
CONNECTOR_ID = 'fake-compatible'
REQUIRED_SETTINGS = ('base_url', 'api_key')


@pytest.fixture
def registry() -> ConnectorRegistry:
    """返回一个隔离的注册表实例，避免污染进程级单例。"""
    ConnectorRegistry._instance = None
    instance = ConnectorRegistry()
    instance._connectors = {}
    return instance


def _register(registry: ConnectorRegistry, *, configured: bool, missing: list[str]) -> None:
    """按插件加载时的快照注册连接器。"""
    registry.register({
        'id': CONNECTOR_ID,
        'plugin_id': PLUGIN_ID,
        'name': 'Fake Compatible',
        'configured': configured,
        'missing_config': list(missing),
        'required_settings': list(REQUIRED_SETTINGS),
    })


def _patch_setting_values(monkeypatch: pytest.MonkeyPatch, values: dict[str, Any]) -> None:
    """让注册表从给定的设置值读取，避免依赖真实数据库。"""
    import src.apps.core.llm.registry as registry_module

    def fake_reader(plugin_id: str, setting_names) -> dict[str, Any]:
        """伪造连接器设置读取：仅放行本插件 ID，并按需返回值字典。"""
        assert plugin_id == PLUGIN_ID
        return {name: values.get(name, '') for name in setting_names}

    monkeypatch.setattr(registry_module, '_read_connector_setting_values', fake_reader)


def test_configured_state_follows_saved_settings(
    registry: ConnectorRegistry,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """插件加载时未配置，之后保存了设置 —— 读取必须报告已配置。"""
    _register(registry, configured=False, missing=['base_url', 'api_key'])
    _patch_setting_values(monkeypatch, {'base_url': 'http://llm.local/v1', 'api_key': 'sk-live'})

    connector = registry.list_all(include_disabled=True)[0]

    assert connector['configured'] is True
    assert connector['missing_config'] == []


def test_missing_config_detected_from_current_settings(
    registry: ConnectorRegistry,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """快照声称已配置但当前密钥为空 —— 读取必须如实报告缺失项。"""
    _register(registry, configured=True, missing=[])
    _patch_setting_values(monkeypatch, {'base_url': 'http://llm.local/v1', 'api_key': ''})

    connector = registry.list_all(include_disabled=True)[0]

    assert connector['configured'] is False
    assert connector['missing_config'] == ['api_key']


def test_blank_values_are_treated_as_missing(
    registry: ConnectorRegistry,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """只有空白的值等同于未填写。"""
    _register(registry, configured=False, missing=['base_url', 'api_key'])
    _patch_setting_values(monkeypatch, {'base_url': '   ', 'api_key': '\t'})

    connector = registry.list_all(include_disabled=True)[0]

    assert connector['configured'] is False
    assert connector['missing_config'] == ['base_url', 'api_key']


def test_reading_settings_twice_is_idempotent(
    registry: ConnectorRegistry,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """重复读取不应产生额外变更计数。"""
    _register(registry, configured=False, missing=['base_url', 'api_key'])
    _patch_setting_values(monkeypatch, {'base_url': 'http://llm.local/v1', 'api_key': 'sk-live'})

    registry.list_all(include_disabled=True)
    # 第二次重算时状态已一致，返回 0
    assert registry.refresh_configuration_state() == 0


def test_connector_without_required_settings_is_untouched(
    registry: ConnectorRegistry,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """未声明必填项的连接器保持原状，不受设置读取影响。"""
    registry.register({
        'id': CONNECTOR_ID,
        'plugin_id': PLUGIN_ID,
        'name': 'Fake Compatible',
        'configured': True,
        'missing_config': [],
    })
    _patch_setting_values(monkeypatch, {'base_url': '', 'api_key': ''})

    connector = registry.list_all(include_disabled=True)[0]

    assert connector['configured'] is True
    assert connector['missing_config'] == []
