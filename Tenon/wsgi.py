"""
WSGI config for Tenon project.

It exposes the WSGI callable as a module-level variable named ``application``.

For more information on this file, see
https://docs.djangoproject.com/en/4.2/howto/deployment/wsgi/
"""

import os
from src.apps.plugin.core.python_paths import register_plugin_python_paths

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'Tenon.settings')
register_plugin_python_paths()

from django.core.wsgi import get_wsgi_application
from src.apps.core.runtime_startup import initialize_runtime_state_once
from src.apps.plugin.startup import load_plugins_once
from Tenon.url_preload import preload_urlconf

application = get_wsgi_application()
initialize_runtime_state_once()
load_plugins_once()
preload_urlconf()
