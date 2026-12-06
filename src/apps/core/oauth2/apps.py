from django.apps import AppConfig


class CoreOAuth2Config(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "src.apps.core.oauth2"
    label = "core_oauth2"
    verbose_name = "OAuth2管理器"
