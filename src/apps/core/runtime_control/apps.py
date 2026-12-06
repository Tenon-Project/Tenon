from django.apps import AppConfig


class RuntimeConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "src.apps.core.runtime_control"
    label = "runtime"
    verbose_name = "通用 Runtime 控制面"
