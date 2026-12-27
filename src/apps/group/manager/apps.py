from django.apps import AppConfig


class GroupManagerConfig(AppConfig):
    """节点组管理应用配置。"""
    default_auto_field = 'django.db.models.BigAutoField'
    name = 'src.apps.group.manager'
