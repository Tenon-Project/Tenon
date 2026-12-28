"""系统时区解析优先级与 localtime 文件识别的单元测试。"""

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from zoneinfo import TZPATH

from django.test import SimpleTestCase

from src.util.system_timezone import _zone_name_from_localtime, resolve_system_time_zone


class SystemTimeZoneTests(SimpleTestCase):
    """系统时区解析行为测试。"""

    def test_explicit_system_timezone_override_takes_precedence(self):
        """TENON_TIME_ZONE 显式配置优先于 TZ 环境变量。"""
        with patch.dict(
            "os.environ",
            {"TENON_TIME_ZONE": "America/New_York", "TZ": "Asia/Shanghai"},
            clear=False,
        ):
            self.assertEqual(resolve_system_time_zone(), "America/New_York")

    @patch("src.plugin_sdk.time._zone_name_from_localtime", return_value="Asia/Shanghai")
    def test_django_global_tz_environment_does_not_override_the_system_timezone(self, _localtime):
        """Django 全局 TZ 环境变量不会覆盖系统时区解析结果。"""
        with patch.dict("os.environ", {"TZ": "America/Chicago"}, clear=True):
            self.assertEqual(resolve_system_time_zone(), "Asia/Shanghai")

    def test_copied_localtime_file_resolves_to_an_iana_zone(self):
        """复制的 localtime 文件能解析出对应 IANA 时区名。"""
        source = next(
            Path(base) / "Asia" / "Shanghai"
            for base in TZPATH
            if (Path(base) / "Asia" / "Shanghai").is_file()
        )
        with TemporaryDirectory() as directory:
            copied_localtime = Path(directory) / "localtime"
            copied_localtime.write_bytes(source.read_bytes())

            self.assertEqual(_zone_name_from_localtime(copied_localtime), "Asia/Shanghai")
