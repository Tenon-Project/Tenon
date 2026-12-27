from django.apps import AppConfig
from django.apps import apps
from src.util.logger import Log


class UserManagerConfig(AppConfig):
    """用户管理模块的 Django 应用配置。"""
    default_auto_field = 'django.db.models.BigAutoField'
    name = 'src.apps.user_manager'
    disable_user_list: list[int] = []

    def __init__(self, app_name, app_module):
        """初始化用户管理应用配置。

        Args:
            app_name: Django 应用的完整点分路径。
            app_module: 应用对应的已导入 Python 模块对象。
        """
        super().__init__(app_name, app_module)

    def ready(self) -> None:
        """仅完成 Django 应用注册，不访问数据库。"""

    def initialize_runtime(self) -> bool:
        """在 Django setup 完成后加载禁用用户 ID 列表。

        Returns:
            加载成功返回 True，发生异常返回 False。
        """
        try:
            self.__load_disable_user_list()
            return True
        except Exception as e:
            Log.error(f"load disable user list error: {e}")
            return False

    def __load_disable_user_list(self) -> None:
        """从数据库刷新缓存的禁用用户 ID 列表。"""
        disable_user = apps.get_model('user_manager', 'User').objects.filter(disable=True)
        self.disable_user_list = [user.id for user in disable_user]
