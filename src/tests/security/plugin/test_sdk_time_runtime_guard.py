"""插件运行时守卫下 SDK 时间接口的时区完整性测试。"""
from src.apps.plugin.core.sandbox import enter_plugin_context, exit_plugin_context, runtime_guard
from src.plugin_sdk import time as sdk_time


def test_system_now_does_not_read_environment_inside_plugin_runtime_guard():
    """运行时守卫内取系统时间仍带时区，不受环境影响。"""
    token = enter_plugin_context("time-consumer", [], "/tmp/time-consumer", False)
    try:
        with runtime_guard():
            value = sdk_time.system_now()
    finally:
        exit_plugin_context(token)

    assert value.tzinfo is not None
