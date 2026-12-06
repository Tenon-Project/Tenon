from django.apps import AppConfig


class CoreCaptchaConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "src.apps.core.captcha"
    label = "core_captcha"
    verbose_name = "验证码管理器"
