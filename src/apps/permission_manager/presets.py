"""权限组预设模板声明（支持 LP 通配符与否定节点表达式）。"""

from src.apps.core.contracts.modules import PermissionPresetSpec

from src.apps.permission_manager.permissions import MODULE_ID


PERMISSION_PRESETS = (
    PermissionPresetSpec(
        key="system.read_only",
        module_id=MODULE_ID,
        label_key="permissionManagement.presets.readOnly",
        description_key="permissionManagement.presets.readOnlyDesc",
        risk_levels=("read",),
        nodes=("*.read", "*.*.read", "node.view"),
        icon="mdi-eye-outline",
        order=10,
    ),
    PermissionPresetSpec(
        key="system.node_ops",
        module_id=MODULE_ID,
        label_key="permissionManagement.presets.nodeOps",
        description_key="permissionManagement.presets.nodeOpsDesc",
        permission_prefixes=("node.",),
        nodes=("node.*", "-node.terminal.pivot", "-node.maintenance.protection.manage"),
        icon="mdi-server-security",
        order=20,
    ),
    PermissionPresetSpec(
        key="system.cluster_ops",
        module_id=MODULE_ID,
        label_key="permissionManagement.presets.clusterOps",
        description_key="permissionManagement.presets.clusterOpsDesc",
        permission_prefixes=("cluster.", "playbook.", "drift."),
        nodes=("cluster.*", "playbook.*", "drift.*"),
        icon="mdi-lan",
        order=30,
    ),
    PermissionPresetSpec(
        key="system.security_auditor",
        module_id=MODULE_ID,
        label_key="permissionManagement.presets.securityAuditor",
        description_key="permissionManagement.presets.securityAuditorDesc",
        permission_codes=("permission.read", "permission.inspect", "user.read"),
        permission_prefixes=("audit.",),
        nodes=("audit.*", "permission.read", "permission.inspect", "user.read"),
        icon="mdi-shield-search",
        order=40,
    ),
    PermissionPresetSpec(
        key="system.container_ops",
        module_id=MODULE_ID,
        label_key="permissionManagement.presets.containerOps",
        description_key="permissionManagement.presets.containerOpsDesc",
        permission_prefixes=("container_image.",),
        nodes=("container_image.*",),
        icon="mdi-docker",
        order=50,
    ),
)
