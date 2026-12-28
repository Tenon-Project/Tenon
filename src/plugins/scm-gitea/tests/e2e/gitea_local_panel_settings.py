"""本地 E2E 使用的面板 Django 设置，指向本地 SQLite 与 Redis。"""
import os
from pathlib import Path

_local_root = next(p for p in Path(__file__).resolve().parents if (p / "manage.py").is_file()) / 'data' / 'gitea-code-local'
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
