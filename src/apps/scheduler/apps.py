from django.apps import AppConfig


class SchedulerConfig(AppConfig):
    """单实例任务调度应用 ``src.apps.scheduler`` 的 Django AppConfig。

    未定义 ``ready()`` 钩子，避免应用加载时触发调度逻辑；运行器仅由
    ``run_scheduler`` 命令或嵌入式 worker 驱动。
    """

    default_auto_field = "django.db.models.BigAutoField"
    name = "src.apps.scheduler"
    verbose_name = "Scheduler"

