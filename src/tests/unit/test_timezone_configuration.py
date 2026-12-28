"""验证项目全局启用时区感知的时间处理。"""

from django.conf import settings


def test_project_enables_timezone_aware_datetimes():
    """USE_TZ 配置为 True。"""
    assert settings.USE_TZ is True
