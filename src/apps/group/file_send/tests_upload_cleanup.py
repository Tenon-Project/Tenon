from __future__ import annotations

from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from django.test import SimpleTestCase
from django.utils import timezone

from src.apps.group.file_send.handlers import (
    CleanupTempUploadsPayload,
    handle_cleanup_file_send_temp_uploads,
)
from src.apps.group.file_send.upload_cleanup import (
    TEMP_UPLOAD_OBJECT_PREFIX,
    TempUploadCleanupResult,
    cleanup_stale_temp_upload_objects,
)


class FileSendTempUploadCleanupTests(SimpleTestCase):
    """临时上传对象清理任务的行为测试。"""

    def test_cleanup_deletes_only_expired_core_temp_objects(self):
        """仅删除核心前缀下的过期临时对象；未过期与非核心对象保留。"""
        now = timezone.now()
        old_name = f"{TEMP_UPLOAD_OBJECT_PREFIX}{'a' * 64}"
        recent_name = f"{TEMP_UPLOAD_OBJECT_PREFIX}{'b' * 64}"
        outside_name = f"plugin/another-owner/{TEMP_UPLOAD_OBJECT_PREFIX}{'c' * 64}"
        client = MagicMock()
        client.list_objects.return_value = (
            SimpleNamespace(
                object_name=old_name,
                last_modified=now - timedelta(hours=25),
            ),
            SimpleNamespace(
                object_name=recent_name,
                last_modified=now - timedelta(hours=2),
            ),
            SimpleNamespace(
                object_name=outside_name,
                last_modified=now - timedelta(hours=25),
            ),
        )
        with patch(
            "src.apps.group.file_send.upload_cleanup.get_s3_client",
            return_value=client,
        ), patch(
            "src.apps.group.file_send.upload_cleanup.get_s3_bucket",
            return_value="files",
        ):
            result = cleanup_stale_temp_upload_objects(now=now, limit=100)

        self.assertEqual(result.deleted, 1)
        self.assertEqual(result.recent_skipped, 1)
        client.remove_object.assert_called_once_with("files", old_name)
        client.list_objects.assert_called_once_with(
            "files",
            prefix=TEMP_UPLOAD_OBJECT_PREFIX,
            recursive=True,
        )

    def test_cleanup_keeps_object_when_timestamp_is_unavailable(self):
        """对象时间戳不可用时保留对象并计入跳过计数。"""
        now = timezone.now()
        client = MagicMock()
        client.list_objects.return_value = (
            SimpleNamespace(
                object_name=f"{TEMP_UPLOAD_OBJECT_PREFIX}{'a' * 64}",
                last_modified=None,
            ),
        )
        with patch(
            "src.apps.group.file_send.upload_cleanup.get_s3_client",
            return_value=client,
        ), patch(
            "src.apps.group.file_send.upload_cleanup.get_s3_bucket",
            return_value="files",
        ):
            result = cleanup_stale_temp_upload_objects(now=now, limit=100)

        self.assertEqual(result.invalid_timestamp_skipped, 1)
        client.remove_object.assert_not_called()

    def test_worker_payload_rejects_unknown_and_reports_cleanup_result(self):
        """处理器载荷拒绝未知/非法字段，并回报清理统计。"""
        with self.assertRaises(ValueError):
            CleanupTempUploadsPayload.parse({"limit": 10, "unexpected": True})
        with self.assertRaises(ValueError):
            CleanupTempUploadsPayload.parse({"limit": "10"})

        with patch(
            "src.apps.group.file_send.handlers.cleanup_stale_temp_upload_objects",
            return_value=TempUploadCleanupResult(scanned=3, deleted=2),
        ):
            result = handle_cleanup_file_send_temp_uploads({"limit": 10})

        self.assertEqual(result, {
            "scanned": 3,
            "deleted": 2,
            "recent_skipped": 0,
            "invalid_timestamp_skipped": 0,
            "failed": 0,
        })
