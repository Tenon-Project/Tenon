"""Stable capability names exposed to Tenon plugins.

Plugins should prefer these constants over handwritten strings when checking
``ctx.capabilities`` or building manifest ``capabilities`` requirements.
"""

from __future__ import annotations

CAP_REALTIME = "realtime"
CAP_PREFERENCES = "preferences"
CAP_STORAGE = "storage"
CAP_DEVTOOLS = "devtools"
CAP_TASKS = "tasks"
CAP_NOTIFICATIONS = "notifications"
CAP_OBJECT_STORAGE = "object_storage"
CAP_UPLOAD = "upload"
CAP_DOWNLOAD = "download"
CAP_I18N = "i18n"
CAP_THEME = "theme"
CAP_TIME = "time"
CAP_A11Y = "a11y"
CAP_LIFECYCLE = "lifecycle"
CAP_S3_INVENTORY = "s3_inventory"
CAP_HOST_PROCESS_MANAGED = "host.process.managed"

DEFAULT_V2_CAPABILITIES = {
    CAP_REALTIME: ">=1",
    CAP_PREFERENCES: ">=1",
    CAP_STORAGE: ">=1",
    CAP_DEVTOOLS: ">=1",
}

PUBLIC_CAPABILITIES = frozenset({
    CAP_REALTIME,
    CAP_PREFERENCES,
    CAP_STORAGE,
    CAP_DEVTOOLS,
    CAP_TASKS,
    CAP_NOTIFICATIONS,
    CAP_OBJECT_STORAGE,
    CAP_UPLOAD,
    CAP_DOWNLOAD,
    CAP_I18N,
    CAP_THEME,
    CAP_TIME,
    CAP_A11Y,
    CAP_LIFECYCLE,
    CAP_S3_INVENTORY,
    CAP_HOST_PROCESS_MANAGED,
})

__all__ = [
    "CAP_A11Y",
    "CAP_DEVTOOLS",
    "CAP_DOWNLOAD",
    "CAP_HOST_PROCESS_MANAGED",
    "CAP_I18N",
    "CAP_LIFECYCLE",
    "CAP_S3_INVENTORY",
    "CAP_NOTIFICATIONS",
    "CAP_OBJECT_STORAGE",
    "CAP_PREFERENCES",
    "CAP_REALTIME",
    "CAP_STORAGE",
    "CAP_TASKS",
    "CAP_THEME",
    "CAP_TIME",
    "CAP_UPLOAD",
    "DEFAULT_V2_CAPABILITIES",
    "PUBLIC_CAPABILITIES",
]
