from django.apps import AppConfig


class GroupFileDistributionConfig(AppConfig):
    default_auto_field = 'django.db.models.BigAutoField'
    name = 'src.apps.group.file_send'

    def ready(self):
        from src.apps.group.file_send.manifest import WORKER_HANDLERS
        from src.apps.workers.task_queue import register_handler

        for spec in WORKER_HANDLERS:
            register_handler(spec.task_type, spec.handler)
