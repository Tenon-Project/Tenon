"""插件应用配置：声明应用元信息并在启动时执行必要校验。"""
from django.apps import AppConfig


class PluginConfig(AppConfig):
    """插件 Django 应用配置。"""

    default_auto_field = 'django.db.models.BigAutoField'
    name = 'src.apps.plugin'

    def ready(self):
        """应用就绪回调：启用受保护对象存储时执行启动校验。"""
        from django.conf import settings
        try:
            configuration = settings.GUARDED_OBJECT_STORAGE
        except AttributeError:
            configuration = {}
        if configuration.get("ENABLED") is True:
            from src.apps.plugin.core.guarded_object_factory import validate_guarded_storage_startup
            validate_guarded_storage_startup()
        from src.apps.plugin.services.gateway import jobs as _gateway_jobs  # noqa: F401
        from src.apps.plugin.services import install_snapshots as _snapshot_jobs  # noqa: F401
