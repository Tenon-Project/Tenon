"""动态 datetime 字段的时区归一化测试。"""
from __future__ import annotations

import warnings
from datetime import datetime
from zoneinfo import ZoneInfo

from django.test import override_settings
from django.utils import timezone

from src.apps.plugin.core.database import _field_from_definition


@override_settings(USE_TZ=True, TIME_ZONE='Asia/Shanghai')
def test_dynamic_datetime_field_converts_naive_values_without_runtime_warning():
    """naive datetime 入库前按站点时区补全且无 RuntimeWarning。"""
    field = _field_from_definition('scheduled_at', {'type': 'datetime'})

    with warnings.catch_warnings():
        warnings.simplefilter('error', RuntimeWarning)
        prepared = field.get_prep_value(datetime(2024, 1, 1, 8, 0))

    assert timezone.is_aware(prepared)
    assert prepared.tzinfo == ZoneInfo('Asia/Shanghai')
