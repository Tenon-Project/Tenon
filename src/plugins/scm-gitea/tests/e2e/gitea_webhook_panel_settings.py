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
