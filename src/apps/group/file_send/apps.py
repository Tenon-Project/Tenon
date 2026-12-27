from django.apps import AppConfig


class GroupFileDistributionConfig(AppConfig):
    """文件分发应用配置：负责注册 worker 任务处理器。"""

    default_auto_field = 'django.db.models.BigAutoField'
    name = 'src.apps.group.file_send'

    def ready(self):
        """应用就绪时按 manifest 注册文件分发 worker 处理器。"""
        from src.apps.group.file_send.manifest import WORKER_HANDLERS
        from src.apps.workers.task_queue import register_handler

        for spec in WORKER_HANDLERS:
            register_handler(spec.task_type, spec.handler)
