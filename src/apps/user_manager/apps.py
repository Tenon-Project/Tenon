from django.apps import AppConfig
from django.apps import apps
from src.util.logger import Log


class UserManagerConfig(AppConfig):
    default_auto_field = 'django.db.models.BigAutoField'
    name = 'src.apps.user_manager'
    disable_user_list: list[int] = []

    def __init__(self, app_name, app_module):
        super().__init__(app_name, app_module)

    def ready(self) -> None:
        """仅完成 Django app 注册，不访问数据库。"""

    def initialize_runtime(self) -> bool:
        """在 Django setup 完成后加载禁用用户列表。"""
        try:
            self.__load_disable_user_list()
            return True
        except Exception as e:
            Log.error(f"load disable user list error: {e}")
            return False

    def __load_disable_user_list(self) -> None:
        """从数据库刷新禁用用户 ID 列表。"""
        disable_user = apps.get_model('user_manager', 'User').objects.filter(disable=True)
        self.disable_user_list = [user.id for user in disable_user]
