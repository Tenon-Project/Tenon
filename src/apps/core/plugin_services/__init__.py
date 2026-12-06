"""插件系统服务注册与调度的公开宿主接口。"""

from src.apps.core.plugin_services.contracts import (
    PluginInvocationIdentity,
    SystemOperationGrant,
    SystemOperationSpec,
    SystemServiceAuditRecord,
    SystemServiceSpec,
)
from src.apps.core.plugin_services.dispatcher import SystemServiceDispatcher
from src.apps.core.plugin_services.registry import SystemServiceRegistry

__all__ = [
    "PluginInvocationIdentity",
    "SystemOperationGrant",
    "SystemOperationSpec",
    "SystemServiceAuditRecord",
    "SystemServiceDispatcher",
    "SystemServiceRegistry",
    "SystemServiceSpec",
]
