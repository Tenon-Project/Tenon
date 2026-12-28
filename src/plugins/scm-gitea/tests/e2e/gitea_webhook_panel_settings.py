"""Webhook 投递 E2E 使用的轻量面板设置，使用内存缓存与通道层。"""
import os

if os.environ.get("SM_E2E_SQLITE_PATH"):
    DATABASES["default"]["NAME"] = os.environ["SM_E2E_SQLITE_PATH"]  # noqa: F405

CACHES = {
    "default": {
        "BACKEND": "django.core.cache.backends.locmem.LocMemCache",
        "LOCATION": "scm-gitea-webhook-e2e",
    }
}
CHANNEL_LAYERS = {
    "default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}
}
