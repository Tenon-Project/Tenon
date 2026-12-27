from django.apps import AppConfig


class WorkersConfig(AppConfig):
    """``src.apps.workers`` 独立任务队列 Worker 应用的 Django AppConfig。"""

    default_auto_field = "django.db.models.BigAutoField"
    name = "src.apps.workers"
    verbose_name = "Workers"

    def ready(self):
        """导入 handlers 模块以完成内置任务处理器注册。"""
        import src.apps.workers.handlers  # noqa: F401 — 注册内置任务处理器

