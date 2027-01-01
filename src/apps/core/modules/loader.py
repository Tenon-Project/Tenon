"""模块清单加载器：聚合各 app 导出的模块清单对象，提供按路径查找与全量加载。"""
from __future__ import annotations

from src.apps.agent.manifest import MODULE_MANIFEST as AGENT_MANIFEST
from src.apps.audit.manifest import MODULE_MANIFEST as AUDIT_MANIFEST
from src.apps.auth.manifest import MODULE_MANIFEST as AUTH_MANIFEST
from src.apps.container_image.manifest import MODULE_MANIFEST as CONTAINER_IMAGE_MANIFEST
from src.apps.cluster_maintenance.manifest import MODULE_MANIFEST as CLUSTER_MAINTENANCE_MANIFEST
from src.apps.core.guard.manifest import MODULE_MANIFEST as GUARD_MANIFEST
from src.apps.core.captcha.manifest import MODULE_MANIFEST as CAPTCHA_MANIFEST
from src.apps.core.llm.manifest import MODULE_MANIFEST as LLM_MANIFEST
from src.apps.core.oauth2.manifest import MODULE_MANIFEST as OAUTH2_MANIFEST
from src.apps.core.api_key.manifest import MODULE_MANIFEST as API_KEY_MANIFEST
from src.apps.core.two_factor.manifest import MODULE_MANIFEST as TWO_FACTOR_MANIFEST
from src.apps.core.runtime_control.manifest import MODULE_MANIFEST as RUNTIME_MANIFEST
from src.apps.dashboard.manifest import MODULE_MANIFEST as DASHBOARD_MANIFEST
from src.apps.group.commandExecution.manifest import MODULE_MANIFEST as COMMAND_EXECUTION_MANIFEST
from src.apps.group.drift.manifest import MODULE_MANIFEST as DRIFT_MANIFEST
from src.apps.group.file_send.manifest import MODULE_MANIFEST as FILE_SEND_MANIFEST
from src.apps.group.group_task.manifest import MODULE_MANIFEST as GROUP_TASK_MANIFEST
from src.apps.group.manager.manifest import MODULE_MANIFEST as GROUP_MANAGER_MANIFEST
from src.apps.group.playbook.manifest import MODULE_MANIFEST as PLAYBOOK_MANIFEST
from src.apps.message.manifest import MODULE_MANIFEST as MESSAGE_MANIFEST
from src.apps.node_manager.manifest import MODULE_MANIFEST as NODE_MANAGER_MANIFEST
from src.apps.package_proxy.manifest import MODULE_MANIFEST as PACKAGE_PROXY_MANIFEST
from src.apps.os_package_proxy.manifest import MODULE_MANIFEST as OS_PACKAGE_PROXY_MANIFEST
from src.apps.permission_manager.manifest import MODULE_MANIFEST as PERMISSION_MANAGER_MANIFEST
from src.apps.plugin.manifest import MODULE_MANIFEST as PLUGIN_MANIFEST
from src.apps.scheduler.manifest import MODULE_MANIFEST as SCHEDULER_MANIFEST
from src.apps.screen.manifest import MODULE_MANIFEST as SCREEN_MANIFEST
from src.apps.setting.manifest import MODULE_MANIFEST as SETTING_MANIFEST
from src.apps.user_manager.manifest import MODULE_MANIFEST as USER_MANAGER_MANIFEST
from src.apps.workers.manifest import MODULE_MANIFEST as WORKERS_MANIFEST
from src.apps.s3_storage.manifest import MODULE_MANIFEST as S3_STORAGE_MANIFEST
from src.apps.tdengine.manifest import MODULE_MANIFEST as TDENGINE_MANIFEST
from src.apps.core.contracts.modules import ModuleManifest


MODULE_MANIFEST_PATHS = (
    "src.apps.auth.manifest.MODULE_MANIFEST",
    "src.apps.user_manager.manifest.MODULE_MANIFEST",
    "src.apps.permission_manager.manifest.MODULE_MANIFEST",
    "src.apps.agent.manifest.MODULE_MANIFEST",
    "src.apps.node_manager.manifest.MODULE_MANIFEST",
    "src.apps.package_proxy.manifest.MODULE_MANIFEST",
    "src.apps.os_package_proxy.manifest.MODULE_MANIFEST",
    "src.apps.cluster_maintenance.manifest.MODULE_MANIFEST",
    "src.apps.group.manager.manifest.MODULE_MANIFEST",
    "src.apps.group.group_task.manifest.MODULE_MANIFEST",
    "src.apps.group.commandExecution.manifest.MODULE_MANIFEST",
    "src.apps.group.playbook.manifest.MODULE_MANIFEST",
    "src.apps.group.file_send.manifest.MODULE_MANIFEST",
    "src.apps.group.drift.manifest.MODULE_MANIFEST",
    "src.apps.container_image.manifest.MODULE_MANIFEST",
    "src.apps.audit.manifest.MODULE_MANIFEST",
    "src.apps.setting.manifest.MODULE_MANIFEST",
    "src.apps.dashboard.manifest.MODULE_MANIFEST",
    "src.apps.message.manifest.MODULE_MANIFEST",
    "src.apps.screen.manifest.MODULE_MANIFEST",
    "src.apps.plugin.manifest.MODULE_MANIFEST",
    "src.apps.workers.manifest.MODULE_MANIFEST",
    "src.apps.scheduler.manifest.MODULE_MANIFEST",
    "src.apps.core.guard.manifest.MODULE_MANIFEST",
    "src.apps.core.llm.manifest.MODULE_MANIFEST",
    "src.apps.core.captcha.manifest.MODULE_MANIFEST",
    "src.apps.core.two_factor.manifest.MODULE_MANIFEST",
    "src.apps.core.oauth2.manifest.MODULE_MANIFEST",
    "src.apps.core.api_key.manifest.MODULE_MANIFEST",
    "src.apps.core.runtime_control.manifest.MODULE_MANIFEST",
    "src.apps.s3_storage.manifest.MODULE_MANIFEST",
    "src.apps.tdengine.manifest.MODULE_MANIFEST",
)

_MANIFESTS_BY_PATH = dict(zip(
    MODULE_MANIFEST_PATHS,
    (
        AUTH_MANIFEST,
        USER_MANAGER_MANIFEST,
        PERMISSION_MANAGER_MANIFEST,
        AGENT_MANIFEST,
        NODE_MANAGER_MANIFEST,
        PACKAGE_PROXY_MANIFEST,
        OS_PACKAGE_PROXY_MANIFEST,
        CLUSTER_MAINTENANCE_MANIFEST,
        GROUP_MANAGER_MANIFEST,
        GROUP_TASK_MANIFEST,
        COMMAND_EXECUTION_MANIFEST,
        PLAYBOOK_MANIFEST,
        FILE_SEND_MANIFEST,
        DRIFT_MANIFEST,
        CONTAINER_IMAGE_MANIFEST,
        AUDIT_MANIFEST,
        SETTING_MANIFEST,
        DASHBOARD_MANIFEST,
        MESSAGE_MANIFEST,
        SCREEN_MANIFEST,
        PLUGIN_MANIFEST,
        WORKERS_MANIFEST,
        SCHEDULER_MANIFEST,
        GUARD_MANIFEST,
        LLM_MANIFEST,
        CAPTCHA_MANIFEST,
        TWO_FACTOR_MANIFEST,
        OAUTH2_MANIFEST,
        API_KEY_MANIFEST,
        RUNTIME_MANIFEST,
        S3_STORAGE_MANIFEST,
        TDENGINE_MANIFEST,
    ),
    strict=True,
))


def load_manifest(path: str) -> ModuleManifest:
    """按清单路径查找并加载模块清单。

    Args:
        path: 清单路径，须为 MODULE_MANIFEST_PATHS 中登记的路径。

    Returns:
        对应的 ModuleManifest 对象。

    Raises:
        KeyError: 路径未登记。
        TypeError: 路径导出的对象不是 ModuleManifest 类型。
    """
    try:
        manifest = _MANIFESTS_BY_PATH[path]
    except KeyError as error:
        raise KeyError(f"未知模块清单路径: {path}") from error
    if not isinstance(manifest, ModuleManifest):
        raise TypeError(f"{path} did not export ModuleManifest")
    return manifest


def load_module_manifests() -> tuple[ModuleManifest, ...]:
    """加载全部已登记的模块清单。

    Returns:
        所有 ModuleManifest 对象的元组。
    """
    return tuple(_MANIFESTS_BY_PATH.values())
