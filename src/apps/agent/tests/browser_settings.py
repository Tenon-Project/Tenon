"""浏览器验收测试的隔离配置。

固定密钥、独立 SQLite 文件、内存缓存与内存通道层，确保验收用例不会碰到
开发者本机的数据库、Redis 与真实邮件后端。仅供测试进程加载，不参与生产运行。
"""
SECRET_KEY = "agent-browser-acceptance-isolated-20261113"
JWT_SECRET_KEY = "agent-browser-acceptance-jwt-isolated-20261113"
DATABASES = {"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": "/tmp/tenon-agent-acceptance-20261113.sqlite3", "OPTIONS": {"timeout": 30}}}
CACHES = {"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache", "LOCATION": "agent-acceptance-20261113"}}
CHANNEL_LAYERS = {"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}}
ALLOWED_HOSTS = ["localhost", "127.0.0.1", "testserver"]
EMAIL_BACKEND = "django.core.mail.backends.locmem.EmailBackend"
