"""配置漂移检测 Django 应用配置。"""
from django.apps import AppConfig


class DriftConfig(AppConfig):
    """配置漂移检测应用配置类。"""

    default_auto_field = 'django.db.models.BigAutoField'
    name = 'src.apps.group.drift'
    verbose_name = '配置漂移检测'

    def ready(self):
        """应用启动就绪时注册漂移检测任务处理器。"""
        # 注册漂移检测任务处理器
        import src.apps.group.drift.handlers  # noqa: F401
