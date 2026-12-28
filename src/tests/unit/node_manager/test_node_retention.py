"""节点数据保留策略配置的默认值与边界测试。"""
from types import SimpleNamespace
from unittest.mock import patch

from src.apps.node_manager.services.node_retention import (
    clock_offset_warning_ms,
    diagnostic_retention_days,
    system_log_retention_hours,
)


def _config(**values):
    """构造模拟 setting 应用配置的测试替身。"""
    return SimpleNamespace(get_config=lambda: SimpleNamespace(node=SimpleNamespace(**values)))


def test_node_retention_defaults_when_setting_is_missing():
    """设置缺失时保留策略回退到安全默认值。"""
    with patch("src.apps.node_manager.services.node_retention.apps.get_app_config", return_value=_config()):
        assert diagnostic_retention_days() == 7
        assert system_log_retention_hours() == 24
        assert clock_offset_warning_ms() == 300_000


def test_node_retention_values_are_bounded_before_services_use_them():
    """越界的保留配置在服务使用前被收敛到合法边界。"""
    with patch(
        "src.apps.node_manager.services.node_retention.apps.get_app_config",
        return_value=_config(diagnostic_retention_days=999, system_log_retention_hours=-1, clock_offset_warning_seconds=1),
    ):
        assert diagnostic_retention_days() == 90
        assert system_log_retention_hours() == 1
        assert clock_offset_warning_ms() == 10_000
