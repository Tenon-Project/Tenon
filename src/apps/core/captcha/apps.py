"""core.captcha app 的 Django AppConfig 声明。"""
from django.apps import AppConfig


class CoreCaptchaConfig(AppConfig):
    """验证码管理器的 app 配置（core_captcha）。"""

    default_auto_field = "django.db.models.BigAutoField"
    name = "src.apps.core.captcha"
    label = "core_captcha"
    verbose_name = "验证码管理器"
