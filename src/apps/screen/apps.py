import os.path
from datetime import datetime

from django.apps import AppConfig, apps
from src.apps.screen.entity.ScreenCacheKey import ScreenCacheKey
from src.apps.screen.utils.CacheUtil import CacheUtil
from src.util.logger import Log


class ScreenConfig(AppConfig):
    default_auto_field = 'django.db.models.BigAutoField'
    name = 'src.apps.screen'

    def __init__(self, app_name, app_module):
        super().__init__(app_name, app_module)

    def ready(self) -> None:
        """仅完成 Django app 注册，不访问数据库或缓存。"""

    def initialize_runtime(self) -> bool:
        """在 Django setup 完成后初始化大屏缓存数据。"""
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
