from django.apps import AppConfig
from src.util.logger import Log


class PermissionManagerConfig(AppConfig):
    """权限管理模块的 Django 应用配置。"""

    default_auto_field = 'django.db.models.BigAutoField'
    name = 'src.apps.permission_manager'

    def __init__(self, app_name, app_module):
        """初始化应用配置。

        Args:
            app_name: 应用的 Python 点分路径。
            app_module: 已导入的应用模块对象。
        """
        super().__init__(app_name, app_module)

    def ready(self):
        """在应用启动时注册权限失效信号。"""
        # 只注册 signal，不执行查询或写入；满足 AppConfig 生命周期约束。
        from src.apps.permission_manager import signals  # noqa: F401
