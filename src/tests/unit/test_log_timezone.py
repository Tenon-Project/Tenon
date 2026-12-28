"""验证插件日志时间戳以显式系统时区瞬时呈现。"""

from django.test import SimpleTestCase, override_settings

from src.apps.plugin.services.log_service import read_plugin_logs


@override_settings(USE_TZ=True, TIME_ZONE="Asia/Shanghai")
class PluginLogTimezoneTests(SimpleTestCase):
    """插件日志读取的时区契约测试。"""

    def test_log_timestamp_is_exposed_as_an_explicit_system_timezone_instant(self):
        """日志行时间戳输出为带系统时区偏移的 ISO-8601 瞬时。"""
        from tempfile import TemporaryDirectory
        from pathlib import Path

        with TemporaryDirectory() as temp_dir:
            Path(temp_dir, "demo.log").write_text(
                "2025-01-15 14:30:00.123 | INFO | plugins.demo.runtime - ready\n",
                encoding="utf-8",
            )

            logs = read_plugin_logs("demo", logs_dir=temp_dir)

        self.assertEqual(logs[0]["timestamp"], "2025-01-15T14:30:00.123000+08:00")
