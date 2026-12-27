"""OAuth2 管理器应用的 Django 配置入口。"""

from django.apps import AppConfig


class CoreOAuth2Config(AppConfig):
    """OAuth2 管理器应用的 Django AppConfig。"""

    default_auto_field = "django.db.models.BigAutoField"
    name = "src.apps.core.oauth2"
    label = "core_oauth2"
    verbose_name = "OAuth2管理器"
