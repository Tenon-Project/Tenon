from django.apps import AppConfig


class PerformanceConfig(AppConfig):
    """``src.apps.performance`` 性能约束应用的 Django AppConfig。

    该应用承载请求预算、背压与性能约束，不定义 ``ready()`` 钩子。
    """

    default_auto_field = "django.db.models.BigAutoField"
    name = "src.apps.performance"
    verbose_name = "Performance"

