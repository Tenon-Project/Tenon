"""插件模块清单：声明路由前缀、权限、审计动作与审批 kind 等中性注册项。

由 ``Tenon/urls.py`` 经 ``urlpatterns_from_manifests()`` 聚合；本文件只
做声明，不含业务逻辑。
"""

from src.apps.core.contracts.modules import (
    AuditActionSpec,
    AuditModuleSpec,
    ModuleManifest,
    PermissionRequirement,
    RouteSpec,
)
from src.apps.plugin.approval_execution_service import APPROVAL_EXECUTION_PLUGIN_SERVICE
from src.apps.plugin.guard_delegation import (
    build_plugin_delegated_execute_kind,
)
from src.apps.plugin.permissions import PERMISSION_CATEGORIES, PERMISSIONS
from src.apps.plugin.presets import PERMISSION_PRESETS

MODULE_MANIFEST = ModuleManifest(
    module_id="plugin",
    label="插件",
    url_prefix="api/plugins/",
    urls_module="src.apps.plugin.urls",
    permissions=PERMISSIONS,
    permission_categories=PERMISSION_CATEGORIES,
    permission_presets=PERMISSION_PRESETS,
    routes=(
        RouteSpec("plugins", "api/plugins/", permission=PermissionRequirement.any("plugin.manage")),
        RouteSpec("plugin_devtools", "api/plugins/devtools/", permission=PermissionRequirement.any("plugin.develop", "plugin.manage")),
    ),
    audit_modules=(
        AuditModuleSpec(
            id="plugin_host_ports",
            module_id="plugin",
            label_key="audit.module.pluginHostPorts",
        ),
    ),
    audit_actions=(
        AuditActionSpec(
            id="plugin.data.restricted_count",
            audit_module_id="plugin_host_ports",
            module_id="plugin",
            label_key="audit.action.pluginSystemServiceInvoke",
            severity="warn",
            sensitive=True,
            requires_actor=False,
        ),
        AuditActionSpec(
            id="plugin.system_service.invoke",
            audit_module_id="plugin_host_ports",
            module_id="plugin",
            label_key="audit.action.pluginSystemServiceInvoke",
            severity="critical",
            sensitive=True,
            requires_actor=False,
        ),
        AuditActionSpec(
            id="plugin.secret.access",
            audit_module_id="plugin_host_ports",
            module_id="plugin",
            label_key="audit.action.pluginSecretAccess",
            severity="critical",
            sensitive=True,
            requires_actor=False,
        ),
        AuditActionSpec(
            id="plugin.notification.send",
            audit_module_id="plugin_host_ports",
            module_id="plugin",
            label_key="audit.action.pluginNotificationSend",
            severity="warn",
            sensitive=True,
            requires_actor=False,
        ),
        AuditActionSpec(
            id="plugin.command.execute_node",
            audit_module_id="plugin_host_ports",
            module_id="plugin",
            label_key="audit.action.pluginCommandExecuteNode",
            severity="critical",
            sensitive=True,
        ),
        # 后台（worker / scheduler / 事件）插件命令没有最终用户，与上面那条相比
        # 唯一差别是操作者由插件后台身份承担、因此不要求 user actor。复用同一个
        # label（同一业务动作）以避免新增前端文案；实际插件身份与原因落在
        # payload 快照里。
        AuditActionSpec(
            id="plugin.command.execute_node_background",
            audit_module_id="plugin_host_ports",
            module_id="plugin",
            label_key="audit.action.pluginCommandExecuteNode",
            severity="critical",
            sensitive=True,
            requires_actor=False,
        ),
        AuditActionSpec(
            id="plugin.artifact.upload_requested",
            audit_module_id="plugin_host_ports",
            module_id="plugin",
            label_key="audit.action.pluginArtifactUploadRequested",
            severity="warn",
            sensitive=True,
        ),
        AuditActionSpec(
            id="plugin.artifact.upload_completed",
            audit_module_id="plugin_host_ports",
            module_id="plugin",
            label_key="audit.action.pluginArtifactUploadCompleted",
            severity="info",
        ),
        AuditActionSpec(
            id="plugin.artifact.upload_failed",
            audit_module_id="plugin_host_ports",
            module_id="plugin",
            label_key="audit.action.pluginArtifactUploadFailed",
            severity="warn",
        ),
        AuditActionSpec(
            id="plugin.per_process_gpu.enable",
            audit_module_id="plugin_host_ports",
            module_id="plugin",
            label_key="audit.action.pluginPerProcessGpuEnable",
            severity="critical",
        ),
        AuditActionSpec(
            id="plugin.per_process_gpu.disable",
            audit_module_id="plugin_host_ports",
            module_id="plugin",
            label_key="audit.action.pluginPerProcessGpuDisable",
            severity="critical",
        ),
        AuditActionSpec(
            id="plugin.per_process_gpu.configure",
            audit_module_id="plugin_host_ports",
            module_id="plugin",
            label_key="audit.action.pluginPerProcessGpuConfigure",
            severity="critical",
        ),
        AuditActionSpec(
            id="plugin.file_distribution.create",
            audit_module_id="plugin_host_ports",
            module_id="plugin",
            label_key="audit.action.pluginFileDistributionCreate",
            severity="critical",
            sensitive=True,
        ),
        AuditActionSpec(
            id="plugin.sftp.credential_issue",
            audit_module_id="plugin_host_ports",
            module_id="plugin",
            label_key="audit.action.pluginSftpCredentialIssue",
            severity="info",
        ),
        AuditActionSpec(
            id="plugin.sftp.credential_revoke",
            audit_module_id="plugin_host_ports",
            module_id="plugin",
            label_key="audit.action.pluginSftpCredentialRevoke",
            severity="info",
            requires_actor=False,
        ),
        AuditActionSpec(
            id="plugin.git.push.credential_issue",
            audit_module_id="plugin_host_ports",
            module_id="plugin",
            label_key="audit.action.pluginGitPushCredentialIssue",
            severity="info",
        ),
    ),
    guard_kinds=(
        build_plugin_delegated_execute_kind(),
    ),
    plugin_services=(APPROVAL_EXECUTION_PLUGIN_SERVICE,),
)
