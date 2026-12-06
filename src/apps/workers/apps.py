from django.apps import AppConfig


class WorkersConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "src.apps.workers"
    verbose_name = "Workers"

    def ready(self):
        import src.apps.workers.handlers  # noqa: F401 — 注册内置 task handler

