from django.apps import AppConfig
from src.util.logger import Log


class TdengineConfig(AppConfig):
    """TDengine Django 应用配置。"""

    default_auto_field = 'django.db.models.BigAutoField'
    name = 'src.apps.tdengine'
    verbose_name = 'TDengine'
