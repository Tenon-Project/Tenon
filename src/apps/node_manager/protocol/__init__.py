"""
ActionSpec — 节点协议动作注册表

集中定义所有节点通信 action 的 schema、安全级别和方向。
替代散落在 signUtil.py 的 CRITICAL_ACTIONS 字符串集合。
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Type, Dict, Optional


class SecurityLevel(Enum):
    """安全级别"""
    UNSIGNED = "unsigned"             # 心跳等低风险消息
    CHANNEL_AUTH = "channel_auth"     # 仅 WebSocket 连接认证
    SIGNED = "signed"                 # 需要 HMAC 签名


class Direction(Enum):
    """消息方向"""
    NODE_TO_SERVER = "node_to_server"
    SERVER_TO_NODE = "server_to_node"
    BIDIRECTIONAL = "bidirectional"


SUPPORTED_PROTOCOL_VERSIONS = frozenset(range(1, 30))


@dataclass(frozen=True)
class ActionSpec:
    """动作规范"""
    name: str
    direction: Direction
    security: SecurityLevel
    payload_schema: Optional[Type] = None  # dataclass / Pydantic model
    description: str = ""
    protocol_version: int = 1


_ACTION_REGISTRY: Dict[str, ActionSpec] = {}


def register_action(spec: ActionSpec) -> ActionSpec:
    """注册动作规范"""
    _ACTION_REGISTRY[spec.name] = spec
    return spec


def get_action(name: str) -> Optional[ActionSpec]:
    """获取动作规范"""
    return _ACTION_REGISTRY.get(name)


def get_all_actions() -> Dict[str, ActionSpec]:
    """获取所有已注册的动作"""
    return dict(_ACTION_REGISTRY)


def needs_signature(action: str) -> bool:
    """检查动作是否需要签名（兼容旧接口）"""
    spec = _ACTION_REGISTRY.get(action)
    if spec:
        return spec.security == SecurityLevel.SIGNED
    # plugin: 前缀的动作由插件系统判断
    if action and action.startswith('plugin:'):
        try:
            from src.apps.plugin.core.registry import PluginRegistry
            return PluginRegistry().plugin_action_needs_signature(action)
        except Exception:
            return False
    return False


def export_action_specs() -> list[dict]:
    """导出 public action registry，供 Panel/Node 契约测试比较。"""
    direction_map = {
        Direction.SERVER_TO_NODE: "panel_to_node",
        Direction.NODE_TO_SERVER: "node_to_panel",
        Direction.BIDIRECTIONAL: "bidirectional",
    }
    return [
        {
            "action": spec.name,
            "direction": direction_map.get(spec.direction, spec.direction.value),
            "critical": spec.security == SecurityLevel.SIGNED,
            "protocol_version": spec.protocol_version,
            "visibility": "public_protocol",
        }
        for spec in _ACTION_REGISTRY.values()
    ]


# Action 常量：替代散落在各文件中的 raw 字符串

NODE_HEARTBEAT = "node:heartbeat"
NODE_HANDSHAKE = "node:handshake"
NODE_UPLOAD_RUNNING_DATA = "node:upload_running_data"
NODE_CLOSE = "node:close"
NODE_INIT_CONFIG = "node:init_config"
NODE_SYSTEM_OPERATION = "node:system_operation"
PANEL_SYSTEM_OPERATION_RESULT = "panel:system_operation_result"
NODE_SYSTEM_MAINTENANCE = "node:system_maintenance"
NODE_SYSTEM_MAINTENANCE_CANCEL = "node:system_maintenance_cancel"
PANEL_SYSTEM_MAINTENANCE_PROGRESS = "panel:system_maintenance_progress"
PANEL_SYSTEM_MAINTENANCE_RESULT = "panel:system_maintenance_result"
NODE_SYSTEM_MANAGEMENT_PROBE = "node:system_management_probe"
PANEL_SYSTEM_MANAGEMENT_CAPABILITIES = "panel:system_management_capabilities"
NODE_SYSTEM_MANAGEMENT = "node:system_management"
PANEL_SYSTEM_MANAGEMENT_RESULT = "panel:system_management_result"

EXECUTE_RUN_SHELL = "execute:run_shell"
EXECUTE_RUN_SHELL_ABORT = "execute:run_shell_abort"
EXECUTE_OUTPUT = "execute:output"
EXECUTE_STDOUT_CHUNK = "execute:stdout_chunk"
EXECUTE_STOP = "execute:stop"
EXECUTE_RESULT = "execute:result"
EXECUTE_START = "execute:start"
ERROR_ACTION_FAILED = "error:action_failed"

TERMINAL_CREATE_SESSION = "terminal:create_session"
TERMINAL_CLOSE_SESSION = "terminal:close_session"
TERMINAL_INPUT = "terminal:input"
TERMINAL_RESIZE = "terminal:resize"
TERMINAL_OUTPUT = "terminal:output"
TERMINAL_RETURN_SESSION = "terminal:return_session"
TERMINAL_LOGIN_FAILED = "terminal:login_failed"
TERMINAL_NOT_ENABLED = "safe:Terminal_not_enabled"

PROCESS_LIST_SHOW = "process_list:show"
PROCESS_LIST_START = "process_list:start"
PROCESS_LIST_STOP = "process_list:stop"
PROCESS_LIST_KILL = "process_list:kill"

FILE_MANAGER_LIST = "file_manager:list"
FILE_MANAGER_READ = "file_manager:read"
FILE_MANAGER_WRITE = "file_manager:write"
FILE_MANAGER_MKDIR = "file_manager:mkdir"
FILE_MANAGER_DELETE = "file_manager:delete"
FILE_MANAGER_RENAME = "file_manager:rename"
FILE_MANAGER_CHMOD = "file_manager:chmod"
FILE_MANAGER_UPLOAD = "file_manager:upload"
FILE_MANAGER_RESULT = "file_manager:result"

DOWNLOAD_FILE_ADD_TASKS = "download_file:add_tasks"
FILE_DOWNLOAD_SUCCESS = "file_download:success"
FILE_DOWNLOAD_FAILURE = "file_download:failure"
FILE_DEPLOY_BUNDLE = "file:deploy_bundle"
FILE_DEPLOY_BUNDLE_PROGRESS = "file:deploy_bundle_progress"
FILE_DEPLOY_BUNDLE_COMPLETE = "file:deploy_bundle_complete"

TASK_ADD = "task:add"
TASK_REMOVE = "task:remove"
TASK_RELOAD = "task:reload"
TASK_PROCESS_START = "task:process_start"
TASK_PROCESS_OUTPUT = "task:process_output"
TASK_PROCESS_STOP = "task:process_stop"

NODE_NETWORK_DIAGNOSE = "node:network_diagnose"
PANEL_NETWORK_DIAGNOSE_RESULT = "panel:network_diagnose_result"
NODE_DIAGNOSTIC_COLLECT = "node:diagnostic_collect"
PANEL_DIAGNOSTIC_COLLECT_RESULT = "panel:diagnostic_collect_result"
NODE_SYSTEM_LOG_QUERY = "node:system_log_query"
PANEL_SYSTEM_LOG_QUERY_RESULT = "panel:system_log_query_result"
NODE_SYSTEM_LOG_FOLLOW = "node:system_log_follow"
NODE_SYSTEM_LOG_FOLLOW_STOP = "node:system_log_follow_stop"
PANEL_SYSTEM_LOG_FOLLOW_STARTED = "panel:system_log_follow_started"
PANEL_SYSTEM_LOG_FOLLOW_ENTRY = "panel:system_log_follow_entry"
PANEL_SYSTEM_LOG_FOLLOW_RESULT = "panel:system_log_follow_result"
NODE_INVENTORY_COLLECT = "node:inventory_collect"
PANEL_INVENTORY_COLLECT_RESULT = "panel:inventory_collect_result"
NODE_PACKAGE_INVENTORY_COLLECT = "node:package_inventory_collect"
PANEL_PACKAGE_INVENTORY_COLLECT_RESULT = "panel:package_inventory_collect_result"
NODE_GPU_HEALTH_COLLECT = "node:gpu_health_collect"
PANEL_GPU_HEALTH_COLLECT_RESULT = "panel:gpu_health_collect_result"
NODE_STORAGE_INVENTORY_COLLECT = "node:storage_inventory_collect"
PANEL_STORAGE_INVENTORY_RESULT = "panel:storage_inventory_result"
NODE_STORAGE_OPERATION = "node:storage_operation"
PANEL_STORAGE_OPERATION_RESULT = "panel:storage_operation_result"
NODE_STORAGE_CONFIG_SET = "node:storage_config_set"
PANEL_STORAGE_CONFIG_RESULT = "panel:storage_config_result"
NODE_STORAGE_CONFIG_RECEIPT_QUERY = "node:storage_config_receipt_query"
PANEL_STORAGE_CONFIG_RECEIPT_RESULT = "panel:storage_config_receipt_result"
NODE_STORAGE_CREDENTIAL_PUT = "node:storage_credential_put"
PANEL_STORAGE_CREDENTIAL_RESULT = "panel:storage_credential_result"
NODE_DOCKER_BUILDER_PRUNE = "node:docker_builder_prune"
PANEL_DOCKER_BUILDER_PRUNE_RESULT = "panel:docker_builder_prune_result"
NODE_SYSTEM_USER_QUERY = "node:system_user_query"
PANEL_SYSTEM_USER_QUERY_RESULT = "panel:system_user_query_result"
NODE_SYSTEM_USER_MANAGE = "node:system_user_manage"
PANEL_SYSTEM_USER_MANAGE_RESULT = "panel:system_user_manage_result"
NODE_MAINTENANCE_PREVIEW_EXECUTE = "node:maintenance_preview_execute"
PANEL_MAINTENANCE_PREVIEW_EXECUTE_RESULT = "panel:maintenance_preview_execute_result"
NODE_PACKAGE_CACHE_PREVIEW = "node:package_cache_preview"
PANEL_PACKAGE_CACHE_PREVIEW_RESULT = "panel:package_cache_preview_result"
NODE_PACKAGE_CACHE_EXECUTE = "node:package_cache_execute"
PANEL_PACKAGE_CACHE_EXECUTE_RESULT = "panel:package_cache_execute_result"
DOCKER_SYSTEM_INFO = "docker:system:info"
DOCKER_SYSTEM_VERSION = "docker:system:version"
DOCKER_SYSTEM_DF = "docker:system:df"
DOCKER_SYSTEM_EVENTS = "docker:system:events"
DOCKER_IMAGE_LIST = "docker:image:list"
DOCKER_IMAGE_INSPECT = "docker:image:inspect"
DOCKER_IMAGE_HISTORY = "docker:image:history"
DOCKER_IMAGE_PULL = "docker:image:pull"
DOCKER_IMAGE_BUILD = "docker:image:build"
DOCKER_IMAGE_REMOVE = "docker:image:remove"
DOCKER_IMAGE_TAG = "docker:image:tag"
DOCKER_IMAGE_PRUNE = "docker:image:prune"

DOCKER_CONTAINER_CREATE = "docker:container:create"
DOCKER_CONTAINER_LIST = "docker:container:list"
DOCKER_CONTAINER_INSPECT = "docker:container:inspect"
DOCKER_CONTAINER_STATS = "docker:container:stats"
DOCKER_CONTAINER_LOGS = "docker:container:logs"
DOCKER_CONTAINER_START = "docker:container:start"
DOCKER_CONTAINER_STOP = "docker:container:stop"
DOCKER_CONTAINER_RESTART = "docker:container:restart"
DOCKER_CONTAINER_KILL = "docker:container:kill"
DOCKER_CONTAINER_PAUSE = "docker:container:pause"
DOCKER_CONTAINER_UNPAUSE = "docker:container:unpause"
DOCKER_CONTAINER_REMOVE = "docker:container:remove"
DOCKER_CONTAINER_RENAME = "docker:container:rename"
DOCKER_CONTAINER_UPDATE = "docker:container:update"
DOCKER_CONTAINER_EXEC = "docker:container:exec"

DOCKER_WORKSPACE_REMOVE = "docker:workspace:remove"
DOCKER_WORKSPACE_COLLECT = "docker:workspace:collect"

DOCKER_NETWORK_LIST = "docker:network:list"
DOCKER_NETWORK_INSPECT = "docker:network:inspect"
DOCKER_NETWORK_CREATE = "docker:network:create"
DOCKER_NETWORK_REMOVE = "docker:network:remove"
DOCKER_NETWORK_CONNECT = "docker:network:connect"
DOCKER_NETWORK_DISCONNECT = "docker:network:disconnect"
DOCKER_NETWORK_PRUNE = "docker:network:prune"

DOCKER_VOLUME_LIST = "docker:volume:list"
DOCKER_VOLUME_INSPECT = "docker:volume:inspect"
DOCKER_VOLUME_CREATE = "docker:volume:create"
DOCKER_VOLUME_REMOVE = "docker:volume:remove"
DOCKER_VOLUME_PRUNE = "docker:volume:prune"

DOCKER_CONFIG_GET = "docker:config:get"
DOCKER_CONFIG_VALIDATE = "docker:config:validate"
DOCKER_CONFIG_UPDATE = "docker:config:update"
DOCKER_CONFIG_RELOAD = "docker:config:reload"
DOCKER_CONFIG_RESTART_SERVICE = "docker:config:restart_service"
DOCKER_REGISTRY_SYNC = "docker:registry:sync"

DOCKER_COMPOSE_LIST = "docker:compose:list"
DOCKER_COMPOSE_PS = "docker:compose:ps"
DOCKER_COMPOSE_LOGS = "docker:compose:logs"
DOCKER_COMPOSE_CONFIG = "docker:compose:config"
DOCKER_COMPOSE_SAVE = "docker:compose:save"
DOCKER_COMPOSE_UP = "docker:compose:up"
DOCKER_COMPOSE_DOWN = "docker:compose:down"
DOCKER_COMPOSE_START = "docker:compose:start"
DOCKER_COMPOSE_STOP = "docker:compose:stop"
DOCKER_COMPOSE_RESTART = "docker:compose:restart"
DOCKER_COMPOSE_PULL = "docker:compose:pull"
DOCKER_COMPOSE_BUILD = "docker:compose:build"
DOCKER_COMPOSE_RM = "docker:compose:rm"
DOCKER_COMPOSE_DELETE = "docker:compose:delete"

DOCKER_RESULT = "docker:result"

REMOTE_DESKTOP_PREPARE = "remote_desktop:prepare"
REMOTE_DESKTOP_CLOSE = "remote_desktop:close"
REMOTE_DESKTOP_READY = "remote_desktop:ready"
REMOTE_DESKTOP_ERROR = "remote_desktop:error"

PLUGIN_SYNC = "plugin:sync"
PLUGIN_SYNC_RESULT = "plugin:sync:result"
PLUGIN_RUNTIME_LOG = "plugin:runtime_log"
PLUGIN_UNINSTALL = "plugin:uninstall"
PLUGIN_UNINSTALL_RESULT = "plugin:uninstall:result"

NODE_UPLOAD_MIG_INVENTORY = "node:upload_mig_inventory"
DRIFT_COLLECT_PROBE = "drift:collect_probe"
DRIFT_PROBE_RESULT = "drift:probe_result"

NODE_EXEC_SHELL_SINGLE = "node:exec_shell_single"
PANEL_EXEC_SHELL_SINGLE_OUTPUT = "panel:exec_shell_single_output"
PANEL_EXEC_SHELL_SINGLE_COMPLETED = "panel:exec_shell_single_completed"

NODE_ARTIFACT_UPLOAD = "node:artifact_upload"
PANEL_ARTIFACT_UPLOAD_RESULT = "panel:artifact_upload_result"

NODE_PER_PROC_GPU_ENABLE = "node:per_proc_gpu_enable"
NODE_PER_PROC_GPU_DISABLE = "node:per_proc_gpu_disable"
NODE_PER_PROC_GPU_CONFIGURE = "node:per_proc_gpu_configure"
PANEL_PER_PROC_GPU_BATCH = "panel:per_proc_gpu_batch"

NODE_UPGRADE = "node:upgrade"
PANEL_UPGRADE_STARTED = "panel:upgrade_started"
PANEL_UPGRADE_PROGRESS = "panel:upgrade_progress"
PANEL_UPGRADE_COMPLETED = "panel:upgrade_completed"
PANEL_UPGRADE_FAILED = "panel:upgrade_failed"

PING = "ping"
PONG = "pong"

# 节点上报（非注册，仅用于常量引用）
NODE_REFRESH_INFO = "node:refresh_info"
NODE_UPLOAD_MSG = "node:upload_msg"

# 控制端动作（浏览器→控制端，非节点协议）
TERMINAL_LOGIN = "terminal:login"
TERMINAL_CLOSE = "terminal:close"
TERMINAL_READY = "terminal:ready"


register_action(ActionSpec(
    name=PING,
    direction=Direction.NODE_TO_SERVER,
    security=SecurityLevel.CHANNEL_AUTH,
    description="节点连接探测",
    protocol_version=25,
))
register_action(ActionSpec(
    name=PONG,
    direction=Direction.SERVER_TO_NODE,
    security=SecurityLevel.CHANNEL_AUTH,
    description="节点连接探测响应",
    protocol_version=25,
))

register_action(ActionSpec(
    name=NODE_HEARTBEAT,
    direction=Direction.NODE_TO_SERVER,
    security=SecurityLevel.CHANNEL_AUTH,
    description="节点心跳",
))
register_action(ActionSpec(name=NODE_SYSTEM_MAINTENANCE, direction=Direction.SERVER_TO_NODE, security=SecurityLevel.SIGNED, description="下发受控系统维护任务", protocol_version=12))
register_action(ActionSpec(name=NODE_SYSTEM_MAINTENANCE_CANCEL, direction=Direction.SERVER_TO_NODE, security=SecurityLevel.SIGNED, description="取消受控系统维护任务", protocol_version=12))
register_action(ActionSpec(name=PANEL_SYSTEM_MAINTENANCE_PROGRESS, direction=Direction.NODE_TO_SERVER, security=SecurityLevel.SIGNED, description="节点系统维护进度", protocol_version=12))
register_action(ActionSpec(name=PANEL_SYSTEM_MAINTENANCE_RESULT, direction=Direction.NODE_TO_SERVER, security=SecurityLevel.SIGNED, description="节点系统维护结果", protocol_version=12))
register_action(ActionSpec(name=NODE_SYSTEM_MANAGEMENT_PROBE, direction=Direction.SERVER_TO_NODE, security=SecurityLevel.SIGNED, description="探测节点服务和防火墙能力", protocol_version=13))
register_action(ActionSpec(name=PANEL_SYSTEM_MANAGEMENT_CAPABILITIES, direction=Direction.NODE_TO_SERVER, security=SecurityLevel.SIGNED, description="节点服务和防火墙能力", protocol_version=13))
register_action(ActionSpec(name=NODE_SYSTEM_MANAGEMENT, direction=Direction.SERVER_TO_NODE, security=SecurityLevel.SIGNED, description="下发受控服务或防火墙操作", protocol_version=13))
register_action(ActionSpec(name=PANEL_SYSTEM_MANAGEMENT_RESULT, direction=Direction.NODE_TO_SERVER, security=SecurityLevel.SIGNED, description="节点服务或防火墙操作结果", protocol_version=13))

register_action(ActionSpec(
    name=NODE_HANDSHAKE,
    direction=Direction.NODE_TO_SERVER,
    security=SecurityLevel.CHANNEL_AUTH,
    description="节点握手（上报能力和安全设置）",
    protocol_version=2,
))

register_action(ActionSpec(
    name=NODE_UPLOAD_RUNNING_DATA,
    direction=Direction.NODE_TO_SERVER,
    security=SecurityLevel.CHANNEL_AUTH,
    description="节点遥测数据上报",
))

register_action(ActionSpec(
    name=NODE_REFRESH_INFO,
    direction=Direction.NODE_TO_SERVER,
    security=SecurityLevel.CHANNEL_AUTH,
    description="节点基础信息刷新",
))

register_action(ActionSpec(
    name=NODE_UPLOAD_MSG,
    direction=Direction.NODE_TO_SERVER,
    security=SecurityLevel.CHANNEL_AUTH,
    description="节点消息上报",
))

register_action(ActionSpec(
    name=NODE_CLOSE,
    direction=Direction.SERVER_TO_NODE,
    security=SecurityLevel.SIGNED,
    description="服务端通知节点关闭",
))

register_action(ActionSpec(
    name=NODE_INIT_CONFIG,
    direction=Direction.SERVER_TO_NODE,
    security=SecurityLevel.SIGNED,
    description="服务端下发初始化配置",
))

register_action(ActionSpec(
    name=NODE_SYSTEM_OPERATION,
    direction=Direction.SERVER_TO_NODE,
    security=SecurityLevel.SIGNED,
    description="下发受控节点系统操作",
    protocol_version=11,
))

register_action(ActionSpec(
    name=PANEL_SYSTEM_OPERATION_RESULT,
    direction=Direction.NODE_TO_SERVER,
    security=SecurityLevel.SIGNED,
    description="节点系统操作接受或失败回执",
    protocol_version=11,
))

register_action(ActionSpec(
    name=EXECUTE_RUN_SHELL,
    direction=Direction.SERVER_TO_NODE,
    security=SecurityLevel.SIGNED,
    description="下发 Shell 命令",
))

register_action(ActionSpec(
    name=EXECUTE_OUTPUT,
    direction=Direction.NODE_TO_SERVER,
    security=SecurityLevel.CHANNEL_AUTH,
    description="命令输出",
))

register_action(ActionSpec(
    name=EXECUTE_START,
    direction=Direction.NODE_TO_SERVER,
    security=SecurityLevel.CHANNEL_AUTH,
    description="命令开始执行",
))

register_action(ActionSpec(
    name=EXECUTE_STOP,
    direction=Direction.BIDIRECTIONAL,
    security=SecurityLevel.SIGNED,
    description="停止命令执行",
))

register_action(ActionSpec(
    name=EXECUTE_RESULT,
    direction=Direction.NODE_TO_SERVER,
    security=SecurityLevel.CHANNEL_AUTH,
    description="命令执行结果",
))

register_action(ActionSpec(
    name=ERROR_ACTION_FAILED,
    direction=Direction.NODE_TO_SERVER,
    security=SecurityLevel.CHANNEL_AUTH,
    description="节点动作执行失败回执",
))

register_action(ActionSpec(
    name=TERMINAL_CREATE_SESSION,
    direction=Direction.SERVER_TO_NODE,
    security=SecurityLevel.SIGNED,
    description="创建终端会话",
))

register_action(ActionSpec(
    name=TERMINAL_CLOSE_SESSION,
    direction=Direction.SERVER_TO_NODE,
    security=SecurityLevel.SIGNED,
    description="关闭终端会话",
))

register_action(ActionSpec(
    name=TERMINAL_INPUT,
    direction=Direction.SERVER_TO_NODE,
    security=SecurityLevel.SIGNED,
    description="终端输入",
))

register_action(ActionSpec(
    name=TERMINAL_RESIZE,
    direction=Direction.SERVER_TO_NODE,
    security=SecurityLevel.SIGNED,
    description="终端窗口大小调整",
))

register_action(ActionSpec(
    name=TERMINAL_OUTPUT,
    direction=Direction.NODE_TO_SERVER,
    security=SecurityLevel.CHANNEL_AUTH,
    description="终端输出",
))

register_action(ActionSpec(
    name=TERMINAL_RETURN_SESSION,
    direction=Direction.NODE_TO_SERVER,
    security=SecurityLevel.CHANNEL_AUTH,
    description="节点返回终端会话",
))

register_action(ActionSpec(
    name=TERMINAL_LOGIN_FAILED,
    direction=Direction.NODE_TO_SERVER,
    security=SecurityLevel.CHANNEL_AUTH,
    description="终端登录失败",
))

register_action(ActionSpec(
    name=TERMINAL_NOT_ENABLED,
    direction=Direction.NODE_TO_SERVER,
    security=SecurityLevel.CHANNEL_AUTH,
    description="终端未启用",
))

register_action(ActionSpec(
    name=PROCESS_LIST_SHOW,
    direction=Direction.NODE_TO_SERVER,
    security=SecurityLevel.CHANNEL_AUTH,
    description="进程列表上报",
))

register_action(ActionSpec(
    name=PROCESS_LIST_START,
    direction=Direction.SERVER_TO_NODE,
    security=SecurityLevel.SIGNED,
    description="启动进程列表订阅",
))

register_action(ActionSpec(
    name=PROCESS_LIST_STOP,
    direction=Direction.SERVER_TO_NODE,
    security=SecurityLevel.SIGNED,
    description="停止进程列表订阅",
))

register_action(ActionSpec(
    name=PROCESS_LIST_KILL,
    direction=Direction.SERVER_TO_NODE,
    security=SecurityLevel.SIGNED,
    description="杀进程",
))

_FILE_MANAGER_ACTIONS = (
    (FILE_MANAGER_LIST, "list"),
    (FILE_MANAGER_READ, "read"),
    (FILE_MANAGER_WRITE, "write"),
    (FILE_MANAGER_MKDIR, "mkdir"),
    (FILE_MANAGER_DELETE, "delete"),
    (FILE_MANAGER_RENAME, "rename"),
    (FILE_MANAGER_CHMOD, "chmod"),
    (FILE_MANAGER_UPLOAD, "upload"),
    (FILE_MANAGER_RESULT, "result"),
)
for action_name, operation in _FILE_MANAGER_ACTIONS:
    register_action(ActionSpec(
        name=action_name,
        direction=Direction.NODE_TO_SERVER if operation == "result" else Direction.SERVER_TO_NODE,
        security=SecurityLevel.SIGNED,
        description=f"文件管理-{operation}",
    ))

register_action(ActionSpec(
    name=DOWNLOAD_FILE_ADD_TASKS,
    direction=Direction.SERVER_TO_NODE,
    security=SecurityLevel.SIGNED,
    description="添加文件下载任务",
))

register_action(ActionSpec(
    name=FILE_DOWNLOAD_SUCCESS,
    direction=Direction.NODE_TO_SERVER,
    security=SecurityLevel.CHANNEL_AUTH,
    description="文件下载成功",
))

register_action(ActionSpec(
    name=FILE_DOWNLOAD_FAILURE,
    direction=Direction.NODE_TO_SERVER,
    security=SecurityLevel.CHANNEL_AUTH,
    description="文件下载失败",
))

register_action(ActionSpec(
    name=FILE_DEPLOY_BUNDLE,
    direction=Direction.SERVER_TO_NODE,
    security=SecurityLevel.SIGNED,
    description="下发文件包分发任务",
    protocol_version=2,
))

register_action(ActionSpec(
    name=FILE_DEPLOY_BUNDLE_PROGRESS,
    direction=Direction.NODE_TO_SERVER,
    security=SecurityLevel.CHANNEL_AUTH,
    description="文件包分发进度回传",
    protocol_version=2,
))

register_action(ActionSpec(
    name=FILE_DEPLOY_BUNDLE_COMPLETE,
    direction=Direction.NODE_TO_SERVER,
    security=SecurityLevel.SIGNED,
    description="文件包分发完成回传",
    protocol_version=2,
))

_task_ops = {"add": TASK_ADD, "remove": TASK_REMOVE, "reload": TASK_RELOAD}
for op, const in _task_ops.items():
    register_action(ActionSpec(
        name=const,
        direction=Direction.SERVER_TO_NODE,
        security=SecurityLevel.SIGNED,
        description=f"任务-{op}",
    ))

register_action(ActionSpec(
    name=TASK_PROCESS_START,
    direction=Direction.NODE_TO_SERVER,
    security=SecurityLevel.CHANNEL_AUTH,
    description="任务开始执行",
))

register_action(ActionSpec(
    name=TASK_PROCESS_OUTPUT,
    direction=Direction.NODE_TO_SERVER,
    security=SecurityLevel.CHANNEL_AUTH,
    description="任务输出",
))

register_action(ActionSpec(
    name=TASK_PROCESS_STOP,
    direction=Direction.NODE_TO_SERVER,
    security=SecurityLevel.CHANNEL_AUTH,
    description="任务停止",
))

_docker_system_ops = {
    "info": DOCKER_SYSTEM_INFO, "version": DOCKER_SYSTEM_VERSION,
    "df": DOCKER_SYSTEM_DF, "events": DOCKER_SYSTEM_EVENTS,
}
_docker_image_ops = {
    "list": DOCKER_IMAGE_LIST, "inspect": DOCKER_IMAGE_INSPECT, "history": DOCKER_IMAGE_HISTORY,
    "pull": DOCKER_IMAGE_PULL, "build": DOCKER_IMAGE_BUILD, "remove": DOCKER_IMAGE_REMOVE,
    "tag": DOCKER_IMAGE_TAG, "prune": DOCKER_IMAGE_PRUNE,
}
_docker_container_ops = {
    "create": DOCKER_CONTAINER_CREATE, "list": DOCKER_CONTAINER_LIST,
    "inspect": DOCKER_CONTAINER_INSPECT, "stats": DOCKER_CONTAINER_STATS, "logs": DOCKER_CONTAINER_LOGS,
    "start": DOCKER_CONTAINER_START, "stop": DOCKER_CONTAINER_STOP,
    "restart": DOCKER_CONTAINER_RESTART, "kill": DOCKER_CONTAINER_KILL, "pause": DOCKER_CONTAINER_PAUSE,
    "unpause": DOCKER_CONTAINER_UNPAUSE, "remove": DOCKER_CONTAINER_REMOVE, "rename": DOCKER_CONTAINER_RENAME,
    "update": DOCKER_CONTAINER_UPDATE, "exec": DOCKER_CONTAINER_EXEC,
}
_docker_workspace_ops = {"remove": DOCKER_WORKSPACE_REMOVE, "collect": DOCKER_WORKSPACE_COLLECT}
_docker_network_ops = {
    "list": DOCKER_NETWORK_LIST, "inspect": DOCKER_NETWORK_INSPECT,
    "create": DOCKER_NETWORK_CREATE, "remove": DOCKER_NETWORK_REMOVE,
    "connect": DOCKER_NETWORK_CONNECT, "disconnect": DOCKER_NETWORK_DISCONNECT,
    "prune": DOCKER_NETWORK_PRUNE,
}
_docker_volume_ops = {
    "list": DOCKER_VOLUME_LIST, "inspect": DOCKER_VOLUME_INSPECT,
    "create": DOCKER_VOLUME_CREATE, "remove": DOCKER_VOLUME_REMOVE, "prune": DOCKER_VOLUME_PRUNE,
}
_docker_config_ops = {
    "get": DOCKER_CONFIG_GET, "validate": DOCKER_CONFIG_VALIDATE,
    "update": DOCKER_CONFIG_UPDATE, "reload": DOCKER_CONFIG_RELOAD,
    "restart_service": DOCKER_CONFIG_RESTART_SERVICE,
}
_docker_compose_ops = {
    "list": DOCKER_COMPOSE_LIST, "ps": DOCKER_COMPOSE_PS, "logs": DOCKER_COMPOSE_LOGS,
    "config": DOCKER_COMPOSE_CONFIG,
    "save": DOCKER_COMPOSE_SAVE, "up": DOCKER_COMPOSE_UP, "down": DOCKER_COMPOSE_DOWN,
    "start": DOCKER_COMPOSE_START, "stop": DOCKER_COMPOSE_STOP, "restart": DOCKER_COMPOSE_RESTART,
    "pull": DOCKER_COMPOSE_PULL, "build": DOCKER_COMPOSE_BUILD, "rm": DOCKER_COMPOSE_RM, "delete": DOCKER_COMPOSE_DELETE,
}

for op, const in _docker_system_ops.items():
    register_action(ActionSpec(name=const, direction=Direction.SERVER_TO_NODE, security=SecurityLevel.SIGNED, description=f"Docker 系统-{op}"))
for op, const in _docker_image_ops.items():
    register_action(ActionSpec(name=const, direction=Direction.SERVER_TO_NODE, security=SecurityLevel.SIGNED, description=f"Docker 镜像-{op}"))
for op, const in _docker_container_ops.items():
    register_action(ActionSpec(name=const, direction=Direction.SERVER_TO_NODE, security=SecurityLevel.SIGNED, description=f"Docker 容器-{op}"))
for op, const in _docker_workspace_ops.items():
    register_action(ActionSpec(name=const, direction=Direction.SERVER_TO_NODE, security=SecurityLevel.SIGNED, description=f"Docker 工作区-{op}"))
for op, const in _docker_network_ops.items():
    register_action(ActionSpec(name=const, direction=Direction.SERVER_TO_NODE, security=SecurityLevel.SIGNED, description=f"Docker 网络-{op}"))
for op, const in _docker_volume_ops.items():
    register_action(ActionSpec(name=const, direction=Direction.SERVER_TO_NODE, security=SecurityLevel.SIGNED, description=f"Docker 卷-{op}"))
for op, const in _docker_config_ops.items():
    register_action(ActionSpec(name=const, direction=Direction.SERVER_TO_NODE, security=SecurityLevel.SIGNED, description=f"Docker 配置-{op}"))
register_action(ActionSpec(
    name=DOCKER_REGISTRY_SYNC,
    direction=Direction.SERVER_TO_NODE,
    security=SecurityLevel.SIGNED,
    description="同步 Docker 仓库账户",
))
for op, const in _docker_compose_ops.items():
    register_action(ActionSpec(name=const, direction=Direction.SERVER_TO_NODE, security=SecurityLevel.SIGNED, description=f"Docker Compose-{op}"))

register_action(ActionSpec(
    name=NODE_NETWORK_DIAGNOSE,
    direction=Direction.SERVER_TO_NODE,
    security=SecurityLevel.SIGNED,
    description="节点网络诊断",
    protocol_version=23,
))
register_action(ActionSpec(
    name=PANEL_NETWORK_DIAGNOSE_RESULT,
    direction=Direction.NODE_TO_SERVER,
    security=SecurityLevel.SIGNED,
    description="节点网络诊断结果",
    protocol_version=23,
))
register_action(ActionSpec(name=NODE_DIAGNOSTIC_COLLECT, direction=Direction.SERVER_TO_NODE, security=SecurityLevel.SIGNED, description="节点诊断包采集", protocol_version=14))
register_action(ActionSpec(name=PANEL_DIAGNOSTIC_COLLECT_RESULT, direction=Direction.NODE_TO_SERVER, security=SecurityLevel.SIGNED, description="节点诊断包采集结果", protocol_version=14))
register_action(ActionSpec(name=NODE_SYSTEM_LOG_QUERY, direction=Direction.SERVER_TO_NODE, security=SecurityLevel.SIGNED, description="节点结构化系统日志查询", protocol_version=24))
register_action(ActionSpec(name=PANEL_SYSTEM_LOG_QUERY_RESULT, direction=Direction.NODE_TO_SERVER, security=SecurityLevel.SIGNED, description="节点结构化系统日志结果", protocol_version=24))
register_action(ActionSpec(name=NODE_SYSTEM_LOG_FOLLOW, direction=Direction.SERVER_TO_NODE, security=SecurityLevel.SIGNED, description="节点结构化系统日志实时跟随", protocol_version=21))
register_action(ActionSpec(name=NODE_SYSTEM_LOG_FOLLOW_STOP, direction=Direction.SERVER_TO_NODE, security=SecurityLevel.SIGNED, description="停止节点系统日志实时跟随", protocol_version=21))
register_action(ActionSpec(name=PANEL_SYSTEM_LOG_FOLLOW_STARTED, direction=Direction.NODE_TO_SERVER, security=SecurityLevel.SIGNED, description="节点系统日志跟随已启动", protocol_version=21))
register_action(ActionSpec(name=PANEL_SYSTEM_LOG_FOLLOW_ENTRY, direction=Direction.NODE_TO_SERVER, security=SecurityLevel.SIGNED, description="节点系统日志跟随条目", protocol_version=21))
register_action(ActionSpec(name=PANEL_SYSTEM_LOG_FOLLOW_RESULT, direction=Direction.NODE_TO_SERVER, security=SecurityLevel.SIGNED, description="节点系统日志跟随结束", protocol_version=21))
register_action(ActionSpec(name=NODE_INVENTORY_COLLECT, direction=Direction.SERVER_TO_NODE, security=SecurityLevel.SIGNED, description="节点硬件与系统清单采集", protocol_version=16))
register_action(ActionSpec(name=PANEL_INVENTORY_COLLECT_RESULT, direction=Direction.NODE_TO_SERVER, security=SecurityLevel.SIGNED, description="节点硬件与系统清单结果", protocol_version=16))
register_action(ActionSpec(name=NODE_PACKAGE_INVENTORY_COLLECT, direction=Direction.SERVER_TO_NODE, security=SecurityLevel.SIGNED, description="节点软件包清单采集", protocol_version=17))
register_action(ActionSpec(name=PANEL_PACKAGE_INVENTORY_COLLECT_RESULT, direction=Direction.NODE_TO_SERVER, security=SecurityLevel.SIGNED, description="节点软件包清单结果", protocol_version=17))
register_action(ActionSpec(name=NODE_GPU_HEALTH_COLLECT, direction=Direction.SERVER_TO_NODE, security=SecurityLevel.SIGNED, description="节点 GPU 健康采集", protocol_version=26))
register_action(ActionSpec(name=PANEL_GPU_HEALTH_COLLECT_RESULT, direction=Direction.NODE_TO_SERVER, security=SecurityLevel.SIGNED, description="节点 GPU 健康采集结果", protocol_version=26))
register_action(ActionSpec(name=NODE_STORAGE_INVENTORY_COLLECT, direction=Direction.SERVER_TO_NODE, security=SecurityLevel.SIGNED, description="节点磁盘与存储清单采集", protocol_version=27))
register_action(ActionSpec(name=PANEL_STORAGE_INVENTORY_RESULT, direction=Direction.NODE_TO_SERVER, security=SecurityLevel.SIGNED, description="节点磁盘与存储清单结果", protocol_version=27))
register_action(ActionSpec(name=NODE_STORAGE_OPERATION, direction=Direction.SERVER_TO_NODE, security=SecurityLevel.SIGNED, description="节点受控磁盘操作", protocol_version=27))
register_action(ActionSpec(name=PANEL_STORAGE_OPERATION_RESULT, direction=Direction.NODE_TO_SERVER, security=SecurityLevel.SIGNED, description="节点受控磁盘操作结果", protocol_version=27))
register_action(ActionSpec(name=NODE_STORAGE_CONFIG_SET, direction=Direction.SERVER_TO_NODE, security=SecurityLevel.SIGNED, description="切换节点数据根目录", protocol_version=27))
register_action(ActionSpec(name=PANEL_STORAGE_CONFIG_RESULT, direction=Direction.NODE_TO_SERVER, security=SecurityLevel.SIGNED, description="节点数据根目录切换结果", protocol_version=27))
register_action(ActionSpec(name=NODE_STORAGE_CONFIG_RECEIPT_QUERY, direction=Direction.SERVER_TO_NODE, security=SecurityLevel.SIGNED, description="查询节点切根回执", protocol_version=28))
register_action(ActionSpec(name=PANEL_STORAGE_CONFIG_RECEIPT_RESULT, direction=Direction.NODE_TO_SERVER, security=SecurityLevel.SIGNED, description="节点切根回执查询结果", protocol_version=28))
register_action(ActionSpec(name=NODE_STORAGE_CREDENTIAL_PUT, direction=Direction.SERVER_TO_NODE, security=SecurityLevel.SIGNED, description="写入节点本地加密存储凭据", protocol_version=27))
register_action(ActionSpec(name=PANEL_STORAGE_CREDENTIAL_RESULT, direction=Direction.NODE_TO_SERVER, security=SecurityLevel.SIGNED, description="存储凭据写入结果", protocol_version=27))
register_action(ActionSpec(name=NODE_DOCKER_BUILDER_PRUNE, direction=Direction.SERVER_TO_NODE, security=SecurityLevel.SIGNED, description="清理节点构建缓存", protocol_version=27))
register_action(ActionSpec(name=PANEL_DOCKER_BUILDER_PRUNE_RESULT, direction=Direction.NODE_TO_SERVER, security=SecurityLevel.SIGNED, description="节点构建缓存清理结果", protocol_version=27))
register_action(ActionSpec(name=NODE_SYSTEM_USER_QUERY, direction=Direction.SERVER_TO_NODE, security=SecurityLevel.SIGNED, description="查询节点系统用户与受管用户", protocol_version=29))
register_action(ActionSpec(name=PANEL_SYSTEM_USER_QUERY_RESULT, direction=Direction.NODE_TO_SERVER, security=SecurityLevel.SIGNED, description="节点系统用户查询结果", protocol_version=29))
register_action(ActionSpec(name=NODE_SYSTEM_USER_MANAGE, direction=Direction.SERVER_TO_NODE, security=SecurityLevel.SIGNED, description="创建/修改/删除/清理受管系统用户", protocol_version=29))
register_action(ActionSpec(name=PANEL_SYSTEM_USER_MANAGE_RESULT, direction=Direction.NODE_TO_SERVER, security=SecurityLevel.SIGNED, description="受管系统用户管理结果", protocol_version=29))
register_action(ActionSpec(name=NODE_MAINTENANCE_PREVIEW_EXECUTE, direction=Direction.SERVER_TO_NODE, security=SecurityLevel.SIGNED, description="执行冻结的 Docker 维护预览", protocol_version=22))
register_action(ActionSpec(name=PANEL_MAINTENANCE_PREVIEW_EXECUTE_RESULT, direction=Direction.NODE_TO_SERVER, security=SecurityLevel.SIGNED, description="冻结 Docker 维护预览执行结果", protocol_version=22))
register_action(ActionSpec(name=NODE_PACKAGE_CACHE_PREVIEW, direction=Direction.SERVER_TO_NODE, security=SecurityLevel.SIGNED, description="节点包缓存只读预览", protocol_version=19))
register_action(ActionSpec(name=PANEL_PACKAGE_CACHE_PREVIEW_RESULT, direction=Direction.NODE_TO_SERVER, security=SecurityLevel.SIGNED, description="节点包缓存预览结果", protocol_version=19))
register_action(ActionSpec(name=NODE_PACKAGE_CACHE_EXECUTE, direction=Direction.SERVER_TO_NODE, security=SecurityLevel.SIGNED, description="执行冻结包缓存预览", protocol_version=20))
register_action(ActionSpec(name=PANEL_PACKAGE_CACHE_EXECUTE_RESULT, direction=Direction.NODE_TO_SERVER, security=SecurityLevel.SIGNED, description="冻结包缓存执行结果", protocol_version=20))

register_action(ActionSpec(
    name=DOCKER_RESULT,
    direction=Direction.NODE_TO_SERVER,
    security=SecurityLevel.SIGNED,
    description="Docker 操作结果",
))

register_action(ActionSpec(
    name=REMOTE_DESKTOP_PREPARE,
    direction=Direction.SERVER_TO_NODE,
    security=SecurityLevel.SIGNED,
    description="准备远程桌面",
))

register_action(ActionSpec(
    name=REMOTE_DESKTOP_CLOSE,
    direction=Direction.SERVER_TO_NODE,
    security=SecurityLevel.SIGNED,
    description="关闭远程桌面",
))

register_action(ActionSpec(
    name=REMOTE_DESKTOP_READY,
    direction=Direction.NODE_TO_SERVER,
    security=SecurityLevel.CHANNEL_AUTH,
    description="远程桌面就绪",
))

register_action(ActionSpec(
    name=REMOTE_DESKTOP_ERROR,
    direction=Direction.NODE_TO_SERVER,
    security=SecurityLevel.CHANNEL_AUTH,
    description="远程桌面错误",
))

register_action(ActionSpec(
    name=PLUGIN_SYNC,
    direction=Direction.SERVER_TO_NODE,
    security=SecurityLevel.SIGNED,
    description="同步 Panel 管理的节点插件 bundle",
    protocol_version=9,
))

register_action(ActionSpec(
    name=PLUGIN_SYNC_RESULT,
    direction=Direction.NODE_TO_SERVER,
    security=SecurityLevel.SIGNED,
    description="节点插件 bundle 同步结果",
    protocol_version=9,
))

register_action(ActionSpec(
    name=PLUGIN_RUNTIME_LOG,
    direction=Direction.NODE_TO_SERVER,
    security=SecurityLevel.SIGNED,
    description="节点插件隔离工作进程运行日志",
    protocol_version=10,
))

register_action(ActionSpec(
    name=PLUGIN_UNINSTALL,
    direction=Direction.SERVER_TO_NODE,
    security=SecurityLevel.SIGNED,
    description="卸载插件",
))

register_action(ActionSpec(
    name=PLUGIN_UNINSTALL_RESULT,
    direction=Direction.NODE_TO_SERVER,
    security=SecurityLevel.SIGNED,
    description="插件卸载结果",
))

register_action(ActionSpec(
    name=NODE_UPLOAD_MIG_INVENTORY,
    direction=Direction.NODE_TO_SERVER,
    security=SecurityLevel.SIGNED,
    description="MIG 静态清单上报",
    protocol_version=4,
))

register_action(ActionSpec(
    name=DRIFT_COLLECT_PROBE,
    direction=Direction.SERVER_TO_NODE,
    security=SecurityLevel.SIGNED,
    description="采集节点漂移探针",
    protocol_version=2,
))

register_action(ActionSpec(
    name=DRIFT_PROBE_RESULT,
    direction=Direction.NODE_TO_SERVER,
    security=SecurityLevel.CHANNEL_AUTH,
    description="节点漂移探针结果回传",
    protocol_version=2,
))

register_action(ActionSpec(
    name=NODE_EXEC_SHELL_SINGLE,
    direction=Direction.SERVER_TO_NODE,
    security=SecurityLevel.SIGNED,
    description="单次 Shell 执行",
    protocol_version=2,
))

register_action(ActionSpec(
    name=PANEL_EXEC_SHELL_SINGLE_OUTPUT,
    direction=Direction.NODE_TO_SERVER,
    security=SecurityLevel.SIGNED,
    description="单次 Shell 输出回传",
    protocol_version=2,
))

register_action(ActionSpec(
    name=PANEL_EXEC_SHELL_SINGLE_COMPLETED,
    direction=Direction.NODE_TO_SERVER,
    security=SecurityLevel.SIGNED,
    description="单次 Shell 完成回传",
    protocol_version=2,
))

register_action(ActionSpec(
    name=NODE_ARTIFACT_UPLOAD,
    direction=Direction.SERVER_TO_NODE,
    security=SecurityLevel.SIGNED,
    description="请求节点上传产物",
    protocol_version=3,
))

register_action(ActionSpec(
    name=PANEL_ARTIFACT_UPLOAD_RESULT,
    direction=Direction.NODE_TO_SERVER,
    security=SecurityLevel.SIGNED,
    description="节点产物上传结果回传",
    protocol_version=3,
))

register_action(ActionSpec(
    name=NODE_PER_PROC_GPU_ENABLE,
    direction=Direction.SERVER_TO_NODE,
    security=SecurityLevel.SIGNED,
    description="启用进程级 GPU 遥测",
    protocol_version=4,
))

register_action(ActionSpec(
    name=NODE_PER_PROC_GPU_DISABLE,
    direction=Direction.SERVER_TO_NODE,
    security=SecurityLevel.SIGNED,
    description="禁用进程级 GPU 遥测",
    protocol_version=4,
))

register_action(ActionSpec(
    name=NODE_PER_PROC_GPU_CONFIGURE,
    direction=Direction.SERVER_TO_NODE,
    security=SecurityLevel.SIGNED,
    description="配置进程级 GPU 遥测",
    protocol_version=4,
))

register_action(ActionSpec(
    name=PANEL_PER_PROC_GPU_BATCH,
    direction=Direction.NODE_TO_SERVER,
    security=SecurityLevel.SIGNED,
    description="进程级 GPU 遥测批量回传",
    protocol_version=4,
))

register_action(ActionSpec(
    name=EXECUTE_RUN_SHELL_ABORT,
    direction=Direction.SERVER_TO_NODE,
    security=SecurityLevel.SIGNED,
    description="中止运行中的 Shell 命令",
    protocol_version=2,
))

register_action(ActionSpec(
    name=EXECUTE_STDOUT_CHUNK,
    direction=Direction.NODE_TO_SERVER,
    security=SecurityLevel.CHANNEL_AUTH,
    description="命令标准输出分片",
))

register_action(ActionSpec(
    name=NODE_UPGRADE,
    direction=Direction.SERVER_TO_NODE,
    security=SecurityLevel.SIGNED,
    description="节点客户端自升级",
    protocol_version=7,
))

register_action(ActionSpec(
    name=PANEL_UPGRADE_STARTED,
    direction=Direction.NODE_TO_SERVER,
    security=SecurityLevel.CHANNEL_AUTH,
    description="节点升级开始回传",
    protocol_version=7,
))

register_action(ActionSpec(
    name=PANEL_UPGRADE_PROGRESS,
    direction=Direction.NODE_TO_SERVER,
    security=SecurityLevel.CHANNEL_AUTH,
    description="节点升级进度回传",
    protocol_version=7,
))

register_action(ActionSpec(
    name=PANEL_UPGRADE_COMPLETED,
    direction=Direction.NODE_TO_SERVER,
    security=SecurityLevel.CHANNEL_AUTH,
    description="节点升级完成回传",
    protocol_version=7,
))

register_action(ActionSpec(
    name=PANEL_UPGRADE_FAILED,
    direction=Direction.NODE_TO_SERVER,
    security=SecurityLevel.CHANNEL_AUTH,
    description="节点升级失败回传",
    protocol_version=7,
))
