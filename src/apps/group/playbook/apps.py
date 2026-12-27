from django.apps import AppConfig


class PlaybookConfig(AppConfig):
    """命令模板与 Playbook 应用配置。"""

    default_auto_field = 'django.db.models.BigAutoField'
    name = 'src.apps.group.playbook'
    verbose_name = '命令模板与Playbook'
