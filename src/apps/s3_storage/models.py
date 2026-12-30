"""S3 存储降级层的登记表模型。

``S3FallbackObject`` 仅在“已配置但降级”模式下登记写入本地文件系统的对象，供恢复后
回迁至 S3。纯本地模式（未配置 S3）不登记，避免在数据库中堆积永不迁走的行。
"""

from __future__ import annotations

from django.db import models


class S3FallbackObject(models.Model):
    """降级期写入本地文件系统的对象登记行。"""

    STATUS_PENDING = "pending"
    STATUS_MIGRATED = "migrated"
    STATUS_FAILED = "failed"
    STATUS_CHOICES = (
        (STATUS_PENDING, "待回迁"),
        (STATUS_MIGRATED, "已回迁"),
        (STATUS_FAILED, "回迁失败"),
    )

    bucket = models.CharField("存储桶", max_length=128)
    object_key = models.CharField("对象键", max_length=1024)
    size = models.BigIntegerField("大小(B)", default=0)
    sha256 = models.CharField("SHA-256", max_length=64, default="")
    content_type = models.CharField(
        "MIME 类型", max_length=128, default="application/octet-stream",
    )
    status = models.CharField("状态", max_length=16, choices=STATUS_CHOICES, default=STATUS_PENDING, db_index=True)
    attempts = models.PositiveIntegerField("回迁尝试次数", default=0)
    last_error = models.CharField("最近错误", max_length=256, default="")
    created_at = models.DateTimeField("写入时间", auto_now_add=True)
    migrated_at = models.DateTimeField("回迁时间", null=True, blank=True)

    class Meta:
        """降级对象登记表的唯一约束与索引元数据。"""

        verbose_name = "S3降级对象"
        verbose_name_plural = "S3降级对象"
        constraints = [
            models.UniqueConstraint(
                fields=["bucket", "object_key"],
                name="uniq_s3_fallback_object_key",
            ),
        ]
        indexes = [
            models.Index(fields=["status", "created_at"], name="s3_fb_status_created"),
        ]


class StorageQuotaScope(models.Model):
    scope = models.CharField(max_length=64, primary_key=True)
    swept_through = models.DateTimeField(null=True)


class StorageUploadReservation(models.Model):
    scope = models.ForeignKey(StorageQuotaScope, on_delete=models.PROTECT)
    binding = models.CharField(max_length=64)
    size = models.PositiveBigIntegerField()
    expires_at = models.DateTimeField()

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["scope", "binding"], name="s3_unique_upload_binding"),
        ]
        indexes = [
            models.Index(fields=["scope", "expires_at"], name="s3_upload_expiry"),
        ]
