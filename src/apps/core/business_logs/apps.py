"""通用业务日志存储内核 app 配置。"""
from django.apps import AppConfig


class BusinessLogsAppConfig(AppConfig):
    """业务日志存储内核应用配置（ready 阶段不做 DB 访问或启线程）。"""

    default_auto_field = "django.db.models.BigAutoField"
    name = "src.apps.core.business_logs"
    label = "core_business_logs"
    verbose_name = "业务日志存储"

    def ready(self) -> None:
        """仅做内存级注册；禁止访问数据库或启动长线程。"""
        return None
