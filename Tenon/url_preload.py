from __future__ import annotations

from django.urls import get_resolver

from src.util.logger import Log


def preload_urlconf() -> None:
    """在进程启动阶段预热 URL 路由表，而非延迟到首个请求时加载。"""
    try:
        get_resolver().url_patterns
    except Exception as exc:
        Log.warning(f"URL 路由预热失败: {exc}")
