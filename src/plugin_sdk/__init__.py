"""Public SDK for Tenon plugins.

职责边界：
  - 本包（src.plugin_sdk）是插件开发的唯一推荐 SDK。
  - 采用能力注入模式：宿主在运行时注入 capability gateway，
    插件通过 PluginContext 访问宿主服务，不直接导入宿主内部模块。
  - 支持沙箱隔离：插件在受限环境中运行，权限由 manifest 声明。
  - 本包独立于 Django 宿主，可单独发布。

与旧 SDK 的关系：
  - 旧 pluginsdk 已退出插件运行时允许列表。
  - 新旧插件都必须使用本包（src.plugin_sdk）。
  - 迁移工具仍会识别旧导入，用于生成改写建议。

This package must stay independent from the Django host. Plugins import this
package; the host injects a capability gateway at runtime.
"""

from src.plugin_sdk.context import PluginContext
from src.plugin_sdk.cache_namespace import CacheClient, CacheKey, CacheNamespace, CacheRead, CacheWrite
from src.plugin_sdk.data import (
    AtomicUpdate,
    CreateRecord,
    DataClient,
    DataFilter,
    DataPredicate,
    DataQuery,
    DataSort,
    DataTransaction,
    NamedQueryRequest,
    PageDTO,
    RecordDTO,
    RecordKey,
    RelationPath,
    RepositoryClient,
    ScalarResultDTO,
    UpdateRecord,
)
from src.plugin_sdk.authenticated_http import (
    AuthenticatedHttpPort,
    AuthenticatedHttpRequest,
)
from src.plugin_sdk.s3_inventory import (
    S3InventoryPort,
    S3InventoryReadRequest,
    S3InventorySnapshot,
)
from src.plugin_sdk.capabilities import (
    CAP_A11Y,
    CAP_DEVTOOLS,
    CAP_DOWNLOAD,
    CAP_GATEWAY,
    CAP_HOST_PROCESS_MANAGED,
    CAP_I18N,
    CAP_LIFECYCLE,
    CAP_NOTIFICATIONS,
    CAP_OBJECT_STORAGE,
    CAP_PREFERENCES,
    CAP_REALTIME,
    CAP_S3_INVENTORY,
    CAP_STORAGE,
    CAP_TASKS,
    CAP_THEME,
    CAP_TIME,
    CAP_UPLOAD,
    DEFAULT_V2_CAPABILITIES,
    PUBLIC_CAPABILITIES,
)
from src.plugin_sdk.host_process import (
    CAPABILITY_HOST_PROCESS_MANAGED,
    HostIpmiPowerRequest,
    HostLoopbackTcpExchangeRequest,
    HostManagedProcessExecRequest,
    HostManagedProcessListRequest,
    HostManagedProcessLogsRequest,
    HostManagedProcessRemoveRequest,
    HostManagedProcessRestartRequest,
    HostManagedProcessStartRequest,
    HostManagedProcessStatusRequest,
    HostManagedProcessStopRequest,
    HostRuntimePackageListRequest,
    HostRuntimePackageRegisterRequest,
    HostWolSendRequest,
)
from src.plugin_sdk.gateway import (
    AccessDecision,
    AccessRequest,
    EndpointRef,
    GatewayClient,
    GatewayTarget,
    GrantEpoch,
    GrantedTarget,
    ManagedTarget,
    Route,
    RouteStatus,
    VerifiedPrincipal,
)
from src.plugin_sdk.sftp import (
    SftpUploadIssueRequest,
    SftpUploadRevokeRequest,
    SftpUploadStatusRequest,
)
from src.plugin_sdk.definition import Plugin
from src.plugin_sdk.events import EventSubscription, PluginEvent
from src.plugin_sdk.errors import (
    PluginConflictError,
    PluginError,
    PluginNotFoundError,
    PluginPermissionError,
    PluginQuotaError,
    PluginQuotaUnconfiguredError,
    PluginRateLimitError,
    PluginUnavailableError,
    PluginValidationError,
)
from src.plugin_sdk.system import (
    NodeInstallClient,
    NodesClient,
    SmtpClient,
    SmtpConfiguration,
    SmtpConnectionTestRequest,
    SmtpMessage,
    SmtpResult,
    SmtpSendRequest,
    UsersClient,
)
from src.plugin_sdk.helpers import (
    build_dto,
    paginate_queryset,
    parse_file_upload,
    structured_log,
    validate_params,
)
from src.plugin_sdk.hooks import (
    audit_action,
    event as hook_event,
    frontend_component,
    model as hook_model,
    node_action,
    plugin_api,
    plugin_hook,
    route,
    scheduler_job,
    ws_route,
)
from src.plugin_sdk.logger import Log
from src.plugin_sdk.params import parse_json, parse_json_list, parse_json_object
from src.plugin_sdk.responses import (
    error as resp_error,
    fail as resp_fail,
    file_stream,
    ok as resp_ok,
    paginated,
)
from src.plugin_sdk.service import PluginService, SecretDelegationAcceptance
from src.plugin_sdk.secret_delegation import SecretDelegationLease
from src.plugin_sdk.secrets import SecretResolveResult
from src.plugin_sdk.workers import WorkerTerminalFailure
from src.plugin_sdk.testing import (
    FakeHookCall,
    FakeHost,
    FakeHostGateway,
    FakePluginApiCall,
    FakeRequest,
)

__all__ = [
    "HostIpmiPowerRequest",
    "HostLoopbackTcpExchangeRequest",
    "HostManagedProcessExecRequest",
    "HostManagedProcessListRequest",
    "HostManagedProcessLogsRequest",
    "HostManagedProcessRemoveRequest",
    "HostManagedProcessRestartRequest",
    "HostManagedProcessStartRequest",
    "HostManagedProcessStatusRequest",
    "HostManagedProcessStopRequest",
    "HostRuntimePackageListRequest",
    "HostRuntimePackageRegisterRequest",
    "HostWolSendRequest",
    "SftpUploadIssueRequest",
    "SftpUploadRevokeRequest",
    "SftpUploadStatusRequest",
    "CAPABILITY_HOST_PROCESS_MANAGED",
    "EventSubscription",
    "AtomicUpdate",
    "AuthenticatedHttpPort",
    "AuthenticatedHttpRequest",
    "S3InventoryPort",
    "S3InventoryReadRequest",
    "S3InventorySnapshot",
    "CacheClient",
    "CAP_S3_INVENTORY",
    "CacheKey",
    "CacheNamespace",
    "CacheRead",
    "CacheWrite",
    "CreateRecord",
    "DataClient",
    "DataFilter",
    "DataPredicate",
    "DataQuery",
    "DataSort",
    "DataTransaction",
    "FakeHookCall",
    "FakeHost",
    "FakeHostGateway",
    "FakePluginApiCall",
    "FakeRequest",
    "CAP_A11Y",
    "CAP_DEVTOOLS",
    "CAP_DOWNLOAD",
    "CAP_GATEWAY",
    "CAP_HOST_PROCESS_MANAGED",
    "AccessDecision",
    "AccessRequest",
    "EndpointRef",
    "GatewayClient",
    "GatewayTarget",
    "GrantEpoch",
    "GrantedTarget",
    "ManagedTarget",
    "Route",
    "RouteStatus",
    "VerifiedPrincipal",
    "CAP_I18N",
    "CAP_LIFECYCLE",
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
    "Log",
    "NamedQueryRequest",
    "NodeInstallClient",
    "NodesClient",
    "PageDTO",
    "PUBLIC_CAPABILITIES",
    "Plugin",
    "PluginConflictError",
    "PluginContext",
    "PluginError",
    "PluginEvent",
    "PluginPermissionError",
    "PluginNotFoundError",
    "PluginQuotaError",
    "PluginQuotaUnconfiguredError",
    "PluginRateLimitError",
    "PluginService",
    "SecretDelegationLease",
    "SecretResolveResult",
    "SecretDelegationAcceptance",
    "PluginUnavailableError",
    "PluginValidationError",
    "RecordDTO",
    "RecordKey",
    "RelationPath",
    "RepositoryClient",
    "ScalarResultDTO",
    "SmtpClient",
    "SmtpConfiguration",
    "SmtpConnectionTestRequest",
    "SmtpMessage",
    "SmtpResult",
    "SmtpSendRequest",
    "UpdateRecord",
    "UsersClient",
    "audit_action",
    "build_dto",
    "file_stream",
    "frontend_component",
    "get_plugin",
    "hook_event",
    "hook_model",
    "node_action",
    "paginate_queryset",
    "paginated",
    "parse_file_upload",
    "parse_json",
    "parse_json_list",
    "parse_json_object",
    "plugin_api",
    "plugin_hook",
    "resp_error",
    "resp_fail",
    "resp_ok",
    "route",
    "scheduler_job",
    "structured_log",
    "validate_params",
    "ws_route",
]
__version__ = "4.0.0"


def get_plugin(plugin_id: str):
    """Resolve the live plugin instance for *plugin_id*.

    Plugins built on :class:`PluginService` declare a module-level ``plugin``
    singleton (``plugin = MyPlugin()``). This helper loads that singleton from
    the host registry when available, otherwise imports the plugin module and
    returns its ``plugin`` attribute. The returned object exposes the full
    ``host_*`` capability surface (``host_register_worker_handler``,
    ``call_plugin_api``, ...).

    Resolution order:
      1. Host ``PluginRegistry`` if it already holds a bound instance.
      2. The plugin module's ``plugin`` global (re-bound to the current host
         context so SDK capability calls work).

    Raises ``RuntimeError`` if the plugin cannot be resolved.
    """
    plugin_id = str(plugin_id or "").strip()
    if not plugin_id:
        raise ValueError("plugin_id is required")

    # 1) Host registry (production path). The registry stores BasePlugin
    #    wrappers; PluginService plugins also expose their SDK instance via the
    #    module-level `plugin` global, which we prefer because it carries the
    #    host_* helpers.
    try:
        from src.apps.plugin.core.registry import PluginRegistry
        host_plugin = PluginRegistry().get_plugin(plugin_id)
    except Exception:
        host_plugin = None

    if host_plugin is not None:
        sdk_service = host_plugin.sdk_service
        if isinstance(sdk_service, PluginService):
            return sdk_service
        return host_plugin
    sdk_instance = _resolve_sdk_singleton(plugin_id)
    if sdk_instance is not None:
        return sdk_instance
    raise RuntimeError(f"无法解析插件实例: {plugin_id}")


def _resolve_sdk_singleton(plugin_id: str):
    """Return the module-level ``plugin`` PluginService instance if importable."""
    # Plugin dirs use hyphens (not importable as packages); map id -> module path
    # via the host plugin loader's discovered roots.
    try:
        from src.apps.plugin.core.manager import plugin_manager
    except Exception:
        return None
    try:
        plugin_dir = plugin_manager.get_plugin_dir(plugin_id)
    except Exception:
        plugin_dir = None
    if not plugin_dir:
        return None
    import importlib.util
    import os
    init_path = os.path.join(str(plugin_dir), "backend", "__init__.py")
    if not os.path.isfile(init_path):
        return None
    try:
        spec = importlib.util.spec_from_file_location(
            f"_sdk_get_plugin_{plugin_id.replace('-', '_')}", init_path
        )
        if spec is None or spec.loader is None:
            return None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        instance = module.plugin
        if not isinstance(instance, PluginService):
            return None
        # Bind the current host context so host_* capability calls work.
        try:
            from src.apps.plugin.core.registry import PluginRegistry
            host_plugin = PluginRegistry().get_plugin(plugin_id)
            if host_plugin is not None:
                context = host_plugin.context
                if context is not None:
                    instance.set_context(context)
        except Exception as exc:
            Log.warning(f"绑定宿主插件上下文失败 plugin={plugin_id}: {exc}")
        return instance
    except Exception:
        return None
