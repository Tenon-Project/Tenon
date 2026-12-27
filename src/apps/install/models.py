from django.db import models


class InstallStep(models.Model):
    """安装步骤跟踪模型，支持幂等和可恢复的安装流程。

    安装服务会写入该表，并通过 ``/api/install/state`` 与 SSE 暴露脱敏进度。
    """

    STATUS_PENDING = "pending"
    STATUS_COMPLETE = "complete"
    STATUS_FAILED = "failed"
    STATUS_CHOICES = [
        (STATUS_PENDING, "待执行"),
        (STATUS_COMPLETE, "已完成"),
        (STATUS_FAILED, "失败"),
    ]

    session_key = models.CharField(max_length=64, db_index=True, verbose_name="会话幂等键")
    step_name = models.CharField(max_length=64, verbose_name="步骤名称")
    status = models.CharField(
        max_length=16,
        choices=STATUS_CHOICES,
        default=STATUS_PENDING,
        verbose_name="步骤状态",
    )
    data = models.JSONField(default=dict, blank=True, verbose_name="步骤数据（敏感字段已脱敏）")
    created_at = models.DateTimeField(auto_now_add=True, verbose_name="创建时间")
    updated_at = models.DateTimeField(auto_now=True, verbose_name="更新时间")

    class Meta:
        """``InstallStep`` 的 Django 模型元数据。"""

        app_label = "install"
        unique_together = [("session_key", "step_name")]
        verbose_name = "安装步骤"
        verbose_name_plural = "安装步骤"

    def __str__(self):
        """返回当前安装步骤的可读摘要。

        Returns:
            包含会话键、步骤名和状态的格式化字符串。
        """
        return f"InstallStep({self.session_key}, {self.step_name}, {self.status})"
