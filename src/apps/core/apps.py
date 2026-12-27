"""core 应用的 Django 配置入口。"""

from django.apps import AppConfig


class CoreConfig(AppConfig):
    """core 应用的 Django AppConfig。"""

    default_auto_field = "django.db.models.BigAutoField"
    name = "src.apps.core"
    verbose_name = "Core"

