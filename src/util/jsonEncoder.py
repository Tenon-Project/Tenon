
import json
import uuid

from django.db.models import QuerySet
from datetime import date, datetime
from django.utils import timezone
from src.apps.setting.entity.Config import ConfigItem


class ComplexEncoder(json.JSONEncoder):
    """支持时间、查询集、UUID 与 ``ConfigItem`` 的扩展 JSON 编码器。"""

    def default(self, obj):
        """将内置 JSON 编码器不支持的常见对象转换为可序列化类型。

        Args:
            obj: 待编码的 Python 对象。

        Returns:
            可 JSON 序列化的基础表示值。
        """
        if isinstance(obj, datetime):
            if timezone.is_naive(obj):
                obj = timezone.make_aware(obj, timezone.get_default_timezone())
            return obj.isoformat()
        elif isinstance(obj, date):
            return obj.strftime('%Y-%m-%d')
        elif isinstance(obj, QuerySet):
            return list(obj)
        elif isinstance(obj, uuid.UUID):
            return str(obj)
        elif isinstance(obj, ConfigItem):
            return obj.unwrap()
        else:
            return json.JSONEncoder.default(self, obj)
