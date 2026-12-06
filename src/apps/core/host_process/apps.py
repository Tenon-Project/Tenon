"""host_process Django AppConfig。

严禁在 ``ready()`` 中启动后台线程、调度器或子进程。
"""
from __future__ import annotations

from django.apps import AppConfig


class HostProcessAppConfig(AppConfig):
    """宿主侧受控子进程运行时应用配置。"""

    default_auto_field = "django.db.models.BigAutoField"
    name = "src.apps.core.host_process"
    label = "host_process"
    verbose_name = "宿主侧托管子进程运行时"
