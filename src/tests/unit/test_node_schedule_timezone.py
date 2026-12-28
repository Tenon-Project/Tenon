"""验证节点调度窗口按系统默认时区换算本地时间与星期。"""

from datetime import datetime, time, timezone as datetime_timezone

from django.test import override_settings


@override_settings(USE_TZ=True, TIME_ZONE="Asia/Shanghai")
def test_node_schedule_window_uses_system_default_timezone():
    """UTC 瞬时按系统时区（Asia/Shanghai）换算为本地调度时间与星期。"""
    from src.apps.node_manager.utils.nodeUtil import _schedule_local_time_and_weekday

    local_time, weekday = _schedule_local_time_and_weekday(
        datetime(2026, 7, 13, 16, 30, tzinfo=datetime_timezone.utc)
    )

    assert local_time == time(0, 30)
    assert weekday == 1
