"""宿主侧托管子进程运行时配置常量与环境判定。"""
from __future__ import annotations

import os
from pathlib import Path

from django.conf import settings


ENV_HOST_DEVICE_AGENT = "TENON_HOST_DEVICE_AGENT"
ENV_HOST_PROCESS_USER = "TENON_HOST_PROCESS_USER"
HOST_PROCESS_LEADER_LOCK_NAME = "host_process_supervisor"
HOST_PROCESS_LEADER_LOCK_TTL = 120
HOST_PROCESS_LOCK_REFRESH_INTERVAL = 30.0
HOST_PROCESS_RECONCILE_INTERVAL = 2.0

DEFAULT_HOST_RUNTIME_SUBDIR = "host_runtime"
DEFAULT_RUN_AS_USER = "nobody"

MAX_ARCHIVE_BYTES = 256 * 1024 * 1024
MAX_EXTRACTED_TOTAL_BYTES = 512 * 1024 * 1024
MAX_EXTRACTED_FILE_BYTES = 128 * 1024 * 1024
MAX_ARCHIVE_FILES = 4096
MAX_ARGS_COUNT = 128
MAX_ARG_LENGTH = 4096
MAX_ENV_ENTRIES = 64
MAX_ENV_VALUE_LENGTH = 4096
MAX_LOG_FILE_BYTES = 2 * 1024 * 1024
MAX_LOG_TAIL_LINES = 1000
MAX_PROCESSES_PER_PLUGIN = 32
MAX_RESTARTS_CEILING = 100
MAX_STOP_TIMEOUT_SECONDS = 60.0
MIN_STOP_TIMEOUT_SECONDS = 0.2
MAX_BACKOFF_SECONDS = 3600.0

FORBIDDEN_ENV_KEYS = frozenset({
    "BASH_ENV",
    "CDPATH",
    "DYLD_FALLBACK_FRAMEWORK_PATH",
    "DYLD_FALLBACK_LIBRARY_PATH",
    "DYLD_FRAMEWORK_PATH",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "ENV",
    "HOME",
    "HOSTALIASES",
    "IFS",
    "LD_AUDIT",
    "LD_LIBRARY_PATH",
    "LD_PRELOAD",
    "PATH",
    "PYTHONHOME",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "SHELL",
    "TMPDIR",
})

SENSITIVE_ENV_SUBSTRINGS = (
    "TOKEN",
    "SECRET",
    "PASSWORD",
    "CREDENTIAL",
    "AUTH",
    "PRIVATE_KEY",
    "DATABASE_URL",
    "REDIS_URL",
    "DJANGO_",
    "JWT_",
    "AWS_",
    "S3_",
    "OCEANBASE_",
)


def is_host_device_agent_enabled() -> bool:
    """判断当前进程是否显式开启宿主设备代理模式。"""
    return os.environ.get(ENV_HOST_DEVICE_AGENT, "").strip() == "1"


def default_host_runtime_root() -> Path:
    """返回宿主侧受控运行时包的默认持久化根目录。"""
    return (Path(settings.DATA_DIR) / DEFAULT_HOST_RUNTIME_SUBDIR).resolve()


def configured_run_as_user() -> str:
    """读取宿主层配置的默认降权用户。"""
    return os.environ.get(ENV_HOST_PROCESS_USER, "").strip() or DEFAULT_RUN_AS_USER
