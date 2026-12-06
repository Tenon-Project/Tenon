import os
from pathlib import Path

_local_root = Path(__file__).resolve().parents[4] / 'data' / 'gitea-code-local'
DATABASES = {'default': {
    'ENGINE': 'django.db.backends.sqlite3',
    'NAME': _local_root / 'panel.sqlite3',
}}
CACHES = {'default': {
    'BACKEND': 'django.core.cache.backends.redis.RedisCache',
    'LOCATION': 'redis://127.0.0.1:6379/14',
    'KEY_PREFIX': 'scm-gitea-code-local',
}}
CHANNEL_LAYERS = {'default': {
    'BACKEND': 'channels_redis.core.RedisChannelLayer',
    'CONFIG': {'hosts': ['redis://127.0.0.1:6379/14'], 'prefix': 'scm-gitea-code-local-asgi'},
}}
ALLOWED_HOSTS = ['localhost', '127.0.0.1']
SECRET_KEY = (_local_root / 'panel-secrets' / 'secret_key').read_text().strip()
JWT_SECRET_KEY = (_local_root / 'panel-secrets' / 'internal_token').read_text().strip()
os.environ['TENON_WORKER_MODE'] = 'disabled'
