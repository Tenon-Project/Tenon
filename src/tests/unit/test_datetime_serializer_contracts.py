"""时间字段序列化契约：所有对外的 ``createdAt`` / ``expiresAt`` 等字段必须带显式时区偏移。"""
import json
from datetime import datetime, timedelta, timezone as datetime_timezone

from django.test import SimpleTestCase, TestCase, override_settings

from src.apps.user_manager.serializers import (
    LoginDeviceItemSerializer,
    PasswordResetRequestListItemSerializer,
    UserListItemSerializer,
)

#: ISO-8601 时间串必须携带显式偏移（``Z`` 或 ``±HH:MM``），前端才能稳定换算本地时间。
_ISO_WITH_OFFSET = r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$"


@override_settings(USE_TZ=True, TIME_ZONE="Asia/Shanghai")
class DateTimeSerializerContractsTests(SimpleTestCase):
    """DRF 序列化器字段的时间表示契约。"""

    def test_user_datetime_fields_keep_an_explicit_offset(self):
        """用户相关序列化器的时间字段输出带偏移的 ISO-8601 字符串。"""
        value = datetime(2025, 1, 15, 14, 30, tzinfo=datetime_timezone.utc)
        serializer_fields = (
            (UserListItemSerializer, "createdAt"),
            (UserListItemSerializer, "lastLoginTime"),
            (PasswordResetRequestListItemSerializer, "createdAt"),
            (PasswordResetRequestListItemSerializer, "expiresAt"),
            (LoginDeviceItemSerializer, "loginAt"),
            (LoginDeviceItemSerializer, "lastSeenAt"),
        )

        for serializer_class, field_name in serializer_fields:
            rendered = serializer_class().fields[field_name].to_representation(value)
            self.assertEqual(rendered, "2025-01-15T22:30:00+08:00")


@override_settings(USE_TZ=True, TIME_ZONE="Asia/Shanghai")
class PermissionGroupDateTimePayloadTests(TestCase):
    """权限组详情经统一响应渲染后同样保留显式偏移。"""

    def test_group_detail_payload_datetime_fields_keep_an_explicit_offset(self):
        """权限组详情的 ``createdAt`` / 节点 ``expiresAt`` 渲染为带偏移的 ISO-8601。"""
        from django.utils import timezone

        from src.apps.permission_manager.models import GroupPermissionNode, PermissionGroup
        from src.apps.permission_manager.services.group_service import get_group_detail
        from src.util.response_serializers import api_success

        group = PermissionGroup.objects.create(key="datetime_contract_group", name="时间契约组")
        node = GroupPermissionNode.objects.create(
            group=group,
            node="node.view",
            context_hash="global",
            value=True,
            contexts={},
            expires_at=timezone.now() + timedelta(days=1),
        )

        response = api_success(data=get_group_detail(group.id))
        payload = json.loads(response.content)["data"]

        self.assertRegex(payload["createdAt"], _ISO_WITH_OFFSET)
        self.assertIsNotNone(datetime.fromisoformat(payload["createdAt"]).tzinfo)
        rendered_nodes = {item["id"]: item for item in payload["nodes"]}
        self.assertIn(node.id, rendered_nodes)
        self.assertRegex(rendered_nodes[node.id]["expiresAt"], _ISO_WITH_OFFSET)
        self.assertIsNotNone(datetime.fromisoformat(rendered_nodes[node.id]["expiresAt"]).tzinfo)
