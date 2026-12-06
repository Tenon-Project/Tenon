
import json
import uuid

from django.db.models import QuerySet
from datetime import date, datetime
from django.utils import timezone
from src.apps.setting.entity.Config import ConfigItem


class ComplexEncoder(json.JSONEncoder):
    def default(self, obj):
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
