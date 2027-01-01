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
    SchedulerJobSpec,
)
from src.apps.plugin.approval_execution_service import APPROVAL_EXECUTION_PLUGIN_SERVICE
from src.apps.plugin.guard_delegation import (
    build_plugin_delegated_execute_kind,
)
from src.apps.plugin.permissions import PERMISSION_CATEGORIES, PERMISSIONS
from src.apps.plugin.presets import PERMISSION_PRESETS
from src.apps.plugin.services.gateway.policies import (
    build_gateway_policy_write_guard_kind,
    build_gateway_route_revoke_guard_kind,
)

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
        RouteSpec("plugin_components", "api/plugins/components", methods=("GET",), permission=PermissionRequirement.public("已登录用户读取可见菜单与组件"), admission_class="base"),
        RouteSpec("plugin_runtime_state", "api/plugins/runtime-state", methods=("GET",), permission=PermissionRequirement.public("已登录用户复核插件构建指纹与撤权状态"), admission_class="base"),
        RouteSpec("plugin_runtime_events_ticket", "api/plugins/runtime-events/ticket", methods=("POST",), permission=PermissionRequirement.public("已登录用户签发插件运行时事件流票据")),
        RouteSpec("plugin_devtools", "api/plugins/devtools/", permission=PermissionRequirement.any("plugin.develop", "plugin.manage")),
        RouteSpec("plugin_gateway_policies", "api/plugins/gateway/policies", permission=PermissionRequirement.any("plugin.gateway.view", "plugin.gateway.manage")),
        RouteSpec("plugin_gateway_routes", "api/plugins/gateway/routes", permission=PermissionRequirement.any("plugin.gateway.view", "plugin.gateway.revoke")),
        RouteSpec("plugin_gateway_ticket", "api/plugins/gateway/ticket", methods=("POST",), permission=PermissionRequirement.public("登录后按服务和资源校验访问权限")),
        RouteSpec("plugin_gateway_route_ticket", "api/plugins/gateway/routes/<uuid:route_id>/ticket", methods=("POST",), permission=PermissionRequirement.public("登录后核对入口与访问意图")),
        RouteSpec("plugin_gateway_internal_snapshot", "api/plugins/gateway/internal/snapshot", methods=("GET",), permission=PermissionRequirement.internal("Go 网关内部身份同步")),
        RouteSpec("plugin_gateway_internal_changes", "api/plugins/gateway/internal/changes", methods=("GET",), permission=PermissionRequirement.internal("Go 网关内部身份同步")),
        RouteSpec("plugin_gateway_internal_ack", "api/plugins/gateway/internal/ack", methods=("POST",), permission=PermissionRequirement.internal("Go 网关内部身份同步")),
        RouteSpec("plugin_gateway_internal_endpoints_report", "api/plugins/gateway/internal/endpoints/report", methods=("GET", "POST"), permission=PermissionRequirement.internal("节点端点同步与可信运行时上报")),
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
        AuditActionSpec(
            id="plugin.gateway.policy_create",
            audit_module_id="plugin_host_ports",
            module_id="plugin",
            label_key="audit.action.pluginGatewayPolicyCreate",
            severity="critical",
        ),
        AuditActionSpec(
            id="plugin.gateway.policy_update",
            audit_module_id="plugin_host_ports",
            module_id="plugin",
            label_key="audit.action.pluginGatewayPolicyUpdate",
            severity="critical",
        ),
        AuditActionSpec(
            id="plugin.gateway.admin_route_revoke",
            audit_module_id="plugin_host_ports",
            module_id="plugin",
            label_key="audit.action.pluginGatewayAdminRouteRevoke",
            severity="warn",
        ),
        AuditActionSpec(
            id="plugin.gateway.endpoint_resolve",
            audit_module_id="plugin_host_ports",
            module_id="plugin",
            label_key="audit.action.pluginGatewayEndpointResolve",
            severity="info",
            requires_actor=False,
        ),
        AuditActionSpec(
            id="plugin.gateway.route_register",
            audit_module_id="plugin_host_ports",
            module_id="plugin",
            label_key="audit.action.pluginGatewayRouteRegister",
            severity="info",
            requires_actor=False,
        ),
        AuditActionSpec(
            id="plugin.gateway.route_update",
            audit_module_id="plugin_host_ports",
            module_id="plugin",
            label_key="audit.action.pluginGatewayRouteUpdate",
            severity="info",
            requires_actor=False,
        ),
        AuditActionSpec(
            id="plugin.gateway.route_revoke",
            audit_module_id="plugin_host_ports",
            module_id="plugin",
            label_key="audit.action.pluginGatewayRouteRevoke",
            severity="info",
            requires_actor=False,
        ),
        AuditActionSpec(
            id="plugin.gateway.access_revoke",
            audit_module_id="plugin_host_ports",
            module_id="plugin",
            label_key="audit.action.pluginGatewayAccessRevoke",
            severity="warn",
            requires_actor=False,
        ),
        AuditActionSpec(
            id="plugin.gateway.ticket_issue",
            audit_module_id="plugin_host_ports",
            module_id="plugin",
            label_key="audit.action.pluginGatewayTicketIssue",
            severity="info",
        ),
        AuditActionSpec(
            id="plugin.gateway.ticket_deny",
            audit_module_id="plugin_host_ports",
            module_id="plugin",
            label_key="audit.action.pluginGatewayTicketDeny",
            severity="warn",
        ),
    ),
    scheduler_jobs=(
        SchedulerJobSpec(
            "plugin.install_snapshot.retention",
            PermissionRequirement.internal("run_scheduler"),
            interval_seconds=86400,
            worker_queue="plugin-cleanup",
        ),
        SchedulerJobSpec(
            "plugin.gateway.sweep_expired",
            PermissionRequirement.internal("run_scheduler"),
            interval_seconds=30,
            worker_queue="plugin-cleanup",
        ),
    ),
    guard_kinds=(
        build_plugin_delegated_execute_kind(),
        build_gateway_policy_write_guard_kind(),
        build_gateway_route_revoke_guard_kind(),
    ),
    plugin_services=(APPROVAL_EXECUTION_PLUGIN_SERVICE,),
)
