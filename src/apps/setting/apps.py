from django.apps import AppConfig

from src.util.logger import Log
from src.apps.setting.entity.Config import Config


class SettingConfig(AppConfig):
    default_auto_field = 'django.db.models.BigAutoField'
    name = 'src.apps.setting'
    __config = None
    __service = None

    def __init__(self, *args, **kwargs):
        super(SettingConfig, self).__init__(*args, **kwargs)

    def ready(self) -> None:
        """仅完成 Django app 注册，不访问数据库。"""

    def initialize_runtime(self) -> bool:
        """在 Django setup 完成后加载数据库配置。"""
        if self.__service is not None:
            return True
        try:
            from src.apps.setting.util.ConfigService import ConfigService
            self.__service = ConfigService()
            self.__config = self.__service.get_config()
            return True
        except Exception as err:
            Log.error(f"从数据库加载配置失败！\n{err}")
            self.__service = None
            return False

    def get_config(self):
        if self.__service is not None:
            return self.__service.get_config()
        return self._make_fallback_proxy()

    def get_config_entity(self) -> Config:
        if self.__service is not None:
            return self.__service.get_config_entity()
        if self.__config is not None:
            return self.__config
        config = Config()
        self.__config = config
        return config

    def update_config(self, config):
        self.__config = config
        if self.__service is not None:
            self.__service._config = config

    def get_service(self):
        return self.__service

    def _make_fallback_proxy(self):
        from src.apps.setting.util.ConfigService import _ConfigValueGroupProxy
        if self.__config is None:
            self.__config = Config()
        return _ConfigValueGroupProxy(self.__config)
