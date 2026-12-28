"""Django admin 查询检查专用的最小化 settings 覆盖模块。"""

from .settings import *  # noqa: F401,F403


INSTALLED_APPS = [
    "src.apps.user_manager",
    "src.apps.permission_manager",
]

MIDDLEWARE = []
ROOT_URLCONF = "Tenon.empty_urls"
TEMPLATES = []
WSGI_APPLICATION = None
ASGI_APPLICATION = None

