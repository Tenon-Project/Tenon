from django.apps import AppConfig


class DriftConfig(AppConfig):
    default_auto_field = 'django.db.models.BigAutoField'
    name = 'src.apps.group.drift'
    verbose_name = '配置漂移检测'

    def ready(self):
        # 注册漂移检测任务 handler
        import src.apps.group.drift.handlers  # noqa: F401
