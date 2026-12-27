from django.db import models


def default_dashboard_layout():
    """返回空的默认仪表盘布局字典。

    Returns:
        空布局字典。
    """
    return {}


class DashboardConfig(models.Model):
    """用户自定义仪表盘配置模型。"""

    user = models.ForeignKey("user_manager.User", on_delete=models.CASCADE, related_name="dashboard_configs")
    name = models.CharField("仪表盘名称", max_length=64)
    layout = models.JSONField("仪表盘布局", default=default_dashboard_layout, blank=True)
    is_active = models.BooleanField("是否当前使用", default=False)
    sort_order = models.IntegerField("排序", default=0)
    created_at = models.DateTimeField("创建时间", auto_now_add=True)
    updated_at = models.DateTimeField("更新时间", auto_now=True)

    class Meta:
        """DashboardConfig 的数据库元数据选项。"""

        db_table = "dashboard_config"
        db_table_comment = "用户仪表盘配置"
        unique_together = [("user", "name")]
        ordering = ["sort_order", "created_at", "id"]
