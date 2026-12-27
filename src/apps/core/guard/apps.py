"""Guard 审批与确认内核 app 配置。"""
from django.apps import AppConfig


class GuardAppConfig(AppConfig):
    """Guard 内核应用配置。"""

    default_auto_field = "django.db.models.BigAutoField"
    name = "src.apps.core.guard"
    label = "core_guard"
    verbose_name = "审批与确认"

    def ready(self) -> None:
        """注册 worker handler 与事件订阅；只做内存操作。"""
        from src.apps.core.guard import tasks  # noqa: F401
        from src.apps.core.guard.subscribers import register_guard_notification_subscribers

        register_guard_notification_subscribers()
