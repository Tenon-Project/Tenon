"""节点管理模块清单：声明路由、权限、调度任务、审计、消息、Guard 与插件服务。"""
from src.apps.core.contracts.modules import (
    AuditActionSpec,
    AuditModuleSpec,
    MessageCategorySpec,
    MessageTemplateSpec,
    MessageTemplateVariableSpec,
    ModuleManifest,
    PermissionRequirement,
    RouteSpec,
    SchedulerJobSpec,
)
from src.apps.core.guard.contracts import ScopeProviderSpec
from src.apps.core.guard.scopes import group_reviewers, group_viewers
from src.apps.node_manager.guard_handlers import (
    build_cluster_maintenance_run_kind,
    build_node_maintenance_enter_kind,
    build_node_maintenance_preview_kind,
    build_node_maintenance_window_kind,
    build_node_storage_operate_kind,
    build_node_system_management_kind,
)
from src.apps.node_manager.plugin_services import (
    NODE_INSTALL_PLUGIN_SERVICE,
    NODE_MAINTENANCE_PLUGIN_SERVICE,
    NODE_SYSTEM_MANAGEMENT_PLUGIN_SERVICE,
    NODE_SYSTEM_OPERATIONS_PLUGIN_SERVICE,
    NODES_PLUGIN_SERVICE,
)
from src.apps.node_manager.permissions import PERMISSION_CATEGORIES, PERMISSIONS

MODULE_MANIFEST = ModuleManifest(
    module_id="node_manager",
    label="节点管理",
    url_prefix="api/nodes/",
    urls_module="src.apps.node_manager.urls",
    permissions=PERMISSIONS,
    permission_categories=PERMISSION_CATEGORIES,
    routes=(
        RouteSpec("nodes", "api/nodes/", permission=PermissionRequirement.any("node.view", "node.edit")),
        RouteSpec(
            "node-bootstrap-token",
            "api/nodes/<str:node_uuid>/bootstrap-token",
            methods=("POST",),
            permission=PermissionRequirement.any("node.credential.reset"),
        ),
        RouteSpec(
            "node-ws-ticket",
            "api/nodes/<str:node_uuid>/ws-ticket",
            methods=("POST",),
            permission=PermissionRequirement.any("node.view", "node.terminal.connect"),
        ),
    ),
    scheduler_jobs=(
        SchedulerJobSpec(
            "node_manager.alarm_trends",
            PermissionRequirement.internal("run_scheduler"),
        ),
        SchedulerJobSpec(
            "node_manager.advance_maintenance_drains",
            PermissionRequirement.internal("run_scheduler"),
        ),
        SchedulerJobSpec(
            "node_manager.cleanup_stale_import_uploads",
            PermissionRequirement.internal("run_scheduler"),
        ),
        SchedulerJobSpec(
            "node_manager.dispatch_gpu_health_collection",
            PermissionRequirement.internal("run_scheduler"),
        ),
        SchedulerJobSpec(
            "node_manager.expire_agent_upgrades",
            PermissionRequirement.internal("run_scheduler"),
        ),
        SchedulerJobSpec(
            "node_manager.expire_diagnostic_artifacts",
            PermissionRequirement.internal("run_scheduler"),
        ),
        SchedulerJobSpec(
            "node_manager.expire_gpu_alerts",
            PermissionRequirement.internal("run_scheduler"),
        ),
        SchedulerJobSpec(
            "node_manager.expire_maintenance_previews",
            PermissionRequirement.internal("run_scheduler"),
        ),
        SchedulerJobSpec(
            "node_manager.expire_maintenance_windows",
            PermissionRequirement.internal("run_scheduler"),
        ),
        SchedulerJobSpec(
            "node_manager.expire_stalled_network_diagnostics",
            PermissionRequirement.internal("run_scheduler"),
        ),
        SchedulerJobSpec(
            "node_manager.expire_system_log_exports",
            PermissionRequirement.internal("run_scheduler"),
        ),
        SchedulerJobSpec(
            "node_manager.expire_system_log_follows",
            PermissionRequirement.internal("run_scheduler"),
        ),
        SchedulerJobSpec(
            "node_manager.expire_system_management_operations",
            PermissionRequirement.internal("run_scheduler"),
        ),
        SchedulerJobSpec(
            "node_manager.expire_system_operations",
            PermissionRequirement.internal("run_scheduler"),
        ),
        SchedulerJobSpec(
            "node_manager.recover_pending_system_operations",
            PermissionRequirement.internal("run_scheduler"),
        ),
        SchedulerJobSpec(
            "node_manager.retry_system_operation_reservation_releases",
            PermissionRequirement.internal("run_scheduler"),
        ),
        SchedulerJobSpec(
            "node_manager.sweep_stale_online_nodes",
            PermissionRequirement.internal("run_scheduler"),
        ),
        SchedulerJobSpec(
            "node_manager.expire_storage_operations",
            PermissionRequirement.internal("run_scheduler"),
        ),
        SchedulerJobSpec(
            "node_manager.expire_system_user_operations",
            PermissionRequirement.internal("run_scheduler"),
        ),
        SchedulerJobSpec(
            "node_manager.dispatch_storage_inventory_collection",
            PermissionRequirement.internal("run_scheduler"),
        ),
        SchedulerJobSpec(
            "node_manager.expire_storage_health_samples",
            PermissionRequirement.internal("run_scheduler"),
        ),
        SchedulerJobSpec(
            "node_manager.expire_storage_data_root_changes",
            PermissionRequirement.internal("run_scheduler"),
        ),
        SchedulerJobSpec(
            "node_manager.dispatch_docker_builder_prune",
            PermissionRequirement.internal("run_scheduler"),
        ),
    ),
    audit_modules=(
        AuditModuleSpec(
            id="node_manager.install",
            module_id="node_manager",
            label_key="audit.module.nodeInstall",
        ),
        AuditModuleSpec(
            id="node_manager.maintenance",
            module_id="node_manager",
            label_key="audit.module.nodeMaintenance",
        ),
        AuditModuleSpec(
            id="node_manager.system_management",
            module_id="node_manager",
            label_key="audit.module.nodeMaintenance",
        ),
        AuditModuleSpec(
            id="node_manager.diagnostics",
            module_id="node_manager",
            label_key="audit.module.nodeMaintenance",
        ),
        AuditModuleSpec(
            id="node_manager.storage",
            module_id="node_manager",
            label_key="audit.module.nodeStorage",
        ),
        AuditModuleSpec(
            id="node_manager.system_user",
            module_id="node_manager",
            label_key="audit.module.nodeSystemUser",
        ),
    ),
    audit_actions=(
        AuditActionSpec(
            id="node_manager.node.install.repair_command",
            audit_module_id="node_manager.install",
            module_id="node_manager",
            label_key="audit.action.nodeInstallRepairCommand",
            severity="high",
            sensitive=True,
        ),
        AuditActionSpec(
            id="node_manager.node.install.sudo_password",
            audit_module_id="node_manager.install",
            module_id="node_manager",
            label_key="audit.action.nodeInstallSudoPassword",
            severity="high",
            sensitive=True,
        ),
        AuditActionSpec(
            id="node_manager.system_maintenance",
            audit_module_id="node_manager.maintenance",
            module_id="node_manager",
            label_key="audit.action.nodeSystemMaintenance",
            severity="high",
            sensitive=True,
        ),
        AuditActionSpec(
            id="node_manager.system_management",
            audit_module_id="node_manager.system_management",
            module_id="node_manager",
            label_key="audit.action.nodeSystemMaintenance",
            severity="high",
            sensitive=True,
            requires_actor=False,
        ),
        AuditActionSpec(
            id="node_manager.maintenance_window",
            audit_module_id="node_manager.maintenance",
            module_id="node_manager",
            label_key="audit.action.nodeSystemMaintenance",
            severity="high",
            sensitive=True,
        ),
        AuditActionSpec(
            id="node_manager.network_diagnostic",
            audit_module_id="node_manager.diagnostics",
            module_id="node_manager",
            label_key="audit.action.nodeSystemMaintenance",
            severity="high",
            sensitive=True,
        ),
        AuditActionSpec(id="node_manager.diagnostic_package", audit_module_id="node_manager.diagnostics", module_id="node_manager", label_key="audit.action.nodeSystemMaintenance", severity="high", sensitive=True),
        AuditActionSpec(id="node_manager.system_log_query", audit_module_id="node_manager.diagnostics", module_id="node_manager", label_key="audit.action.nodeSystemMaintenance", severity="high", sensitive=True),
        AuditActionSpec(id="node_manager.system_log_export", audit_module_id="node_manager.diagnostics", module_id="node_manager", label_key="audit.action.nodeSystemMaintenance", severity="high", sensitive=True),
        AuditActionSpec(id="node_manager.system_log_follow", audit_module_id="node_manager.diagnostics", module_id="node_manager", label_key="audit.action.nodeSystemMaintenance", severity="high", sensitive=True),
        AuditActionSpec(id="node_manager.maintenance_preview", audit_module_id="node_manager.maintenance", module_id="node_manager", label_key="audit.action.nodeSystemMaintenance", severity="high", sensitive=True),
        AuditActionSpec(id="node_manager.maintenance_protection_rule", audit_module_id="node_manager.maintenance", module_id="node_manager", label_key="audit.action.nodeSystemMaintenance", severity="high", sensitive=True),
        AuditActionSpec(id="node_manager.inventory_collected", audit_module_id="node_manager.diagnostics", module_id="node_manager", label_key="audit.action.nodeSystemMaintenance", severity="high", sensitive=True),
        AuditActionSpec(id="node_manager.gpu_health_collected", audit_module_id="node_manager.diagnostics", module_id="node_manager", label_key="audit.action.nodeGpuHealthCollected", severity="high", sensitive=True),
        AuditActionSpec(id="node_manager.sbom_generated", audit_module_id="node_manager.diagnostics", module_id="node_manager", label_key="audit.action.nodeSystemMaintenance", severity="high", sensitive=True),
        AuditActionSpec(id="node_manager.sbom_downloaded", audit_module_id="node_manager.diagnostics", module_id="node_manager", label_key="audit.action.nodeSystemMaintenance", severity="high", sensitive=True),
        AuditActionSpec(id="node_manager.patch_baseline", audit_module_id="node_manager.diagnostics", module_id="node_manager", label_key="audit.action.nodeSystemMaintenance", severity="high", sensitive=True),
        AuditActionSpec(id="node_manager.patch_assessment", audit_module_id="node_manager.diagnostics", module_id="node_manager", label_key="audit.action.nodeSystemMaintenance", severity="high", sensitive=True),
        AuditActionSpec(id="node_manager.vulnerability_source", audit_module_id="node_manager.diagnostics", module_id="node_manager", label_key="audit.action.nodeSystemMaintenance", severity="high", sensitive=True),
        AuditActionSpec(id="node_manager.vulnerability_scan", audit_module_id="node_manager.diagnostics", module_id="node_manager", label_key="audit.action.nodeSystemMaintenance", severity="high", sensitive=True),
        AuditActionSpec(id="node_manager.cluster_maintenance", audit_module_id="node_manager.maintenance", module_id="node_manager", label_key="audit.action.nodeSystemMaintenance", severity="high", sensitive=True),
        AuditActionSpec(id="node_manager.agent_upgrade", audit_module_id="node_manager.maintenance", module_id="node_manager", label_key="audit.action.nodeSystemMaintenance", severity="high", sensitive=True),
        AuditActionSpec(id="node_manager.storage_collected", audit_module_id="node_manager.storage", module_id="node_manager", label_key="audit.action.nodeStorageCollected", severity="high", sensitive=True),
        AuditActionSpec(id="node_manager.storage_operation", audit_module_id="node_manager.storage", module_id="node_manager", label_key="audit.action.nodeStorageOperation", severity="high", sensitive=True),
        AuditActionSpec(id="node_manager.storage_data_root", audit_module_id="node_manager.storage", module_id="node_manager", label_key="audit.action.nodeStorageDataRoot", severity="high", sensitive=True),
        AuditActionSpec(id="node_manager.storage_credential", audit_module_id="node_manager.storage", module_id="node_manager", label_key="audit.action.nodeStorageCredential", severity="high", sensitive=True),
        AuditActionSpec(id="node_manager.storage_reservation", audit_module_id="node_manager.storage", module_id="node_manager", label_key="audit.action.nodeStorageReservation", severity="high", sensitive=True),
        AuditActionSpec(id="node_manager.system_user_query", audit_module_id="node_manager.system_user", module_id="node_manager", label_key="audit.action.nodeSystemUserQuery", severity="medium", sensitive=True),
        AuditActionSpec(id="node_manager.system_user_manage", audit_module_id="node_manager.system_user", module_id="node_manager", label_key="audit.action.nodeSystemUserManage", severity="high", sensitive=True),
        AuditActionSpec(id="node_manager.terminal_session_closed", audit_module_id="node_manager.diagnostics", module_id="node_manager", label_key="audit.action.nodeTerminalSessionClosed", severity="medium", sensitive=False, requires_actor=False),
        AuditActionSpec(id="node_manager.terminal_command_blocked", audit_module_id="node_manager.diagnostics", module_id="node_manager", label_key="audit.action.nodeTerminalCommandBlocked", severity="high", sensitive=True, requires_actor=False),
    ),
    plugin_services=(NODES_PLUGIN_SERVICE, NODE_INSTALL_PLUGIN_SERVICE, NODE_MAINTENANCE_PLUGIN_SERVICE, NODE_SYSTEM_MANAGEMENT_PLUGIN_SERVICE, NODE_SYSTEM_OPERATIONS_PLUGIN_SERVICE),
    message_categories=(
        MessageCategorySpec(
            id="node.alert",
            module_id="node_manager",
            label_key="messages.categories.nodeAlert",
            icon="mdi-server-network-off",
            color="error",
            order=30,
        ),
    ),
    message_templates=(
        MessageTemplateSpec(
            key="node.offline",
            module_id="node_manager",
            category="node.alert",
            name_key="messages.templates.nodeOffline",
            title_template="节点离线告警: {node_name}",
            content_template="节点 {node_name} (UUID: {node_uuid}) 已离线，请及时检查。",
            default_level="error",
            link_label_template="前往集群工作区",
            variables=(
                MessageTemplateVariableSpec("node_name", example="prod-web-01", required=True),
                MessageTemplateVariableSpec("node_uuid", example="9f8e7d6c-1234", required=True),
            ),
        ),
        MessageTemplateSpec(
            key="node.tags_changed",
            module_id="node_manager",
            category="node.alert",
            name_key="messages.templates.nodeTagsChanged",
            title_template="节点标签变更: {node_name}",
            content_template="节点 {node_name} (UUID: {node_uuid}) 的标签已更新，以下含动态规则的集群可能受影响：{affected_groups}",
            default_level="info",
            variables=(
                MessageTemplateVariableSpec("node_name", example="prod-web-01", required=True),
                MessageTemplateVariableSpec("node_uuid", example="9f8e7d6c-1234", required=True),
                MessageTemplateVariableSpec("affected_groups", example="生产Web集群", required=True),
            ),
        ),
    ),
    guard_scope_providers=(
        ScopeProviderSpec(
            kind="node",
            owner="node_manager",
            reviewers=group_reviewers,
            viewers=group_viewers,
        ),
    ),
    guard_kinds=(
        build_node_system_management_kind(),
        build_node_maintenance_enter_kind(),
        build_node_maintenance_window_kind(),
        build_node_maintenance_preview_kind(),
        build_cluster_maintenance_run_kind(),
        build_node_storage_operate_kind(),
    ),
)
