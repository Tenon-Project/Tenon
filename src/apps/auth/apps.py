from django.apps import AppConfig
from src.util.logger import Log

class AuthConfig(AppConfig):
    default_auto_field = 'django.db.models.BigAutoField'
    name = 'src.apps.auth'
    label = 'app_auth'

    def __init__(self, app_name, app_module):
        super().__init__(app_name, app_module)