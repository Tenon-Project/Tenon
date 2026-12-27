"""外部 API 凭据模块 AppConfig。"""
from django.apps import AppConfig


class CoreApiKeyConfig(AppConfig):
    """外部 API 凭据 Django app 配置。"""

    default_auto_field = "django.db.models.BigAutoField"
    name = "src.apps.core.api_key"
    label = "core_api_key"
    verbose_name = "外部 API 凭据"

    def ready(self) -> None:
        """订阅事件总线：授权过期/消费等小组件登记（消费方见 services/events）。"""
        from src.apps.core.api_key.services import events
        from src.apps.core.events.bus import default_event_bus

        events.register_subscribers(default_event_bus)
