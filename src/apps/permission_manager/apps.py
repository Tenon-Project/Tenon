from django.apps import AppConfig
from src.util.logger import Log


class PermissionManagerConfig(AppConfig):
    default_auto_field = 'django.db.models.BigAutoField'
    name = 'src.apps.permission_manager'

    def __init__(self, app_name, app_module):
        super().__init__(app_name, app_module)

    def ready(self):
        # 只注册 signal，不执行查询或写入；满足 AppConfig 生命周期约束。
        from src.apps.permission_manager import signals  # noqa: F401
