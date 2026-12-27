"""通用 Runtime 控制面应用的 Django 配置。"""

from django.apps import AppConfig


class RuntimeConfig(AppConfig):
    """通用 Runtime 控制面的应用配置。"""

    default_auto_field = "django.db.models.BigAutoField"
    name = "src.apps.core.runtime_control"
    label = "runtime"
    verbose_name = "通用 Runtime 控制面"
