import os.path
from datetime import datetime

from django.apps import AppConfig, apps
from src.apps.screen.entity.ScreenCacheKey import ScreenCacheKey
from src.apps.screen.utils.CacheUtil import CacheUtil
from src.util.logger import Log


class ScreenConfig(AppConfig):
    """数据大屏 Django 应用配置。"""

    default_auto_field = 'django.db.models.BigAutoField'
    name = 'src.apps.screen'

    def __init__(self, app_name, app_module):
        """初始化数据大屏应用配置。

        Args:
            app_name: 应用名称。
            app_module: 应用模块对象。
        """
        super().__init__(app_name, app_module)

    def ready(self) -> None:
        """仅完成 Django app 注册，不访问数据库或缓存。"""

    def initialize_runtime(self) -> bool:
        """在 Django setup 完成后初始化大屏缓存数据。

        Returns:
            初始化成功返回 True，失败返回 False。
        """
        try:
            self.cache_init()
            return True
        except Exception as e:
            Log.warning(f"Screen initialize_runtime 失败（使用空缓存继续）: {e}")
            return False

    def cache_init(self) -> None:
        """重建大屏使用的聚合缓存。"""
        from src.apps.screen.utils import screenUtil
        screenUtil.reset_cache()
