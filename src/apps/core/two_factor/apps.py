"""二次验证管理器 app 配置。"""
from django.apps import AppConfig


class CoreTwoFactorConfig(AppConfig):
    """二次验证管理器 Django app 配置。"""

    default_auto_field = "django.db.models.BigAutoField"
    name = "src.apps.core.two_factor"
    label = "core_two_factor"
    verbose_name = "二次验证管理器"
