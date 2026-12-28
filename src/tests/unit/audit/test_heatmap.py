"""审计热力图统计的日期范围与周起始契约测试。"""
from datetime import timedelta

from django.utils import timezone

from src.apps.audit.models import Audit
from src.apps.screen.utils.screen_data import get_audit_heatmap
from src.tests.base import BaseTestCase


class AuditHeatmapTests(BaseTestCase):
    """审计热力图聚合结果的形状与落位校验。"""

    def test_heatmap_supports_multiple_day_ranges_and_monday_first_rows(self):
        """热力图应支持多种天数范围，且行以周一为首。"""
        audit = Audit.objects.create(
            user=self.admin_user,
            action="测试操作",
            module="测试模块",
            content="ok",
        )
        now = timezone.localtime()
        monday = now - timedelta(days=now.weekday())
        monday = monday.replace(hour=2, minute=0, second=0, microsecond=0)
        Audit.objects.filter(id=audit.id).update(time=monday)

        seven_days = get_audit_heatmap(days=7)
        thirty_days = get_audit_heatmap(days=30)

        self.assertEqual(seven_days["days"][0], "周一")
        self.assertEqual(seven_days["matrix"][0][2], 1)
        self.assertEqual(len(thirty_days["matrix"]), 7)
        self.assertEqual(len(thirty_days["matrix"][0]), 24)
        self.assertTrue(thirty_days["range_start"])
        self.assertTrue(thirty_days["range_end"])
