"""Django 应用注册完成后的宿主运行态初始化。"""
from __future__ import annotations

import os
import threading
from collections.abc import Callable
from typing import cast

from django.apps import apps as django_apps

from src.util.logger import Log


_RUNTIME_APP_LABELS = ('setting', 'user_manager', 'screen')
_runtime_lock = threading.RLock()
_runtime_initialized = False


def initialize_runtime_state_once() -> bool:
    """在 Django setup 完成后幂等初始化依赖数据库或缓存的宿主状态。"""
    global _runtime_initialized

    from src.apps.plugin.core.host_grant_policy import assert_deployment_policy_from_environment
    assert_deployment_policy_from_environment()

    if os.environ.get('SKIP_READY_DB_ACCESS'):
        return False
    if _runtime_initialized:
        return True

    with _runtime_lock:
        if _runtime_initialized:
            return True
        from src.apps.core.help.builtin import ensure_builtin_help_registered

        ensure_builtin_help_registered()
        failed_labels: list[str] = []
        for app_label in _RUNTIME_APP_LABELS:
            app_config = django_apps.get_app_config(app_label)
            initializer = app_config.initialize_runtime
            if not callable(initializer):
                failed_labels.append(app_label)
                continue
            initialize = cast(Callable[[], bool], initializer)
            if not initialize():
                failed_labels.append(app_label)
        if failed_labels:
            Log.warning(f"宿主运行态初始化未完成: {', '.join(failed_labels)}")
            return False
        _runtime_initialized = True
        return True
