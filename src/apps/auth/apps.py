from django.apps import AppConfig
from src.util.logger import Log

class AuthConfig(AppConfig):
    """认证应用的 Django 配置。"""

    default_auto_field = 'django.db.models.BigAutoField'
    name = 'src.apps.auth'
    label = 'app_auth'

    def __init__(self, app_name, app_module):
        """初始化认证应用配置。

        Args:
            app_name: 应用的点分隔导入路径。
            app_module: 已导入的应用模块对象。
        """
        super().__init__(app_name, app_module)