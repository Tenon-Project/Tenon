from django.apps import AppConfig


class PluginConfig(AppConfig):
    default_auto_field = 'django.db.models.BigAutoField'
    name = 'src.apps.plugin'

    def ready(self):
        from django.conf import settings
        if getattr(settings, "GUARDED_OBJECT_STORAGE", {}).get("ENABLED") is True:
            from src.apps.plugin.core.guarded_object_factory import validate_guarded_storage_startup
            validate_guarded_storage_startup()
