from django.apps import AppConfig

from src.util.logger import Log
from src.apps.setting.entity.Config import Config


class SettingConfig(AppConfig):
    """管理 setting 应用运行时配置状态的 Django AppConfig。"""

    default_auto_field = 'django.db.models.BigAutoField'
    name = 'src.apps.setting'
    __config = None
    __service = None

    def __init__(self, *args, **kwargs):
        """初始化 AppConfig 实例。"""
        super(SettingConfig, self).__init__(*args, **kwargs)

    def ready(self) -> None:
        """仅完成 Django app 注册，不访问数据库。"""

    def initialize_runtime(self) -> bool:
        """在 Django setup 完成后加载数据库配置。

        Returns:
            配置服务初始化成功返回 ``True``，失败返回 ``False``。
        """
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
        """返回当前生效配置的值代理视图。

        Returns:
            包装活跃或兜底 ``Config`` 的 ``_ConfigValueGroupProxy`` 实例。
        """
        if self.__service is not None:
            return self.__service.get_config()
        return self._make_fallback_proxy()

    def get_config_entity(self) -> Config:
        """返回底层 ``Config`` 实体实例。

        Returns:
            当前 ``Config`` 对象，必要时创建默认实例。
        """
        if self.__service is not None:
            return self.__service.get_config_entity()
        if self.__config is not None:
            return self.__config
        config = Config()
        self.__config = config
        return config

    def update_config(self, config):
        """替换内存缓存的配置实体并同步到当前服务。

        Args:
            config: 要写入内存的新 ``Config`` 实体。
        """
        self.__config = config
        if self.__service is not None:
            self.__service._config = config

    def get_service(self):
        """返回已初始化的 ``ConfigService`` 实例。

        Returns:
            当前 ``ConfigService``；未初始化前返回 ``None``。
        """
        return self.__service

    def _make_fallback_proxy(self):
        """基于内存默认 Config 实例创建值代理。

        Returns:
            包装兜底 ``Config`` 的 ``_ConfigValueGroupProxy`` 实例。
        """
        from src.apps.setting.util.ConfigService import _ConfigValueGroupProxy
        if self.__config is None:
            self.__config = Config()
        return _ConfigValueGroupProxy(self.__config)
