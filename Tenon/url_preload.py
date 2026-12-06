from __future__ import annotations

from django.urls import get_resolver

from src.util.logger import Log


def preload_urlconf() -> None:
    """Load URL patterns during process startup, not on the first request."""
    try:
        get_resolver().url_patterns
    except Exception as exc:
        Log.warning(f"URL 路由预热失败: {exc}")
