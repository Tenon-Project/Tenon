"""配置漂移检测模块权限定义。"""
from src.apps.core.contracts.modules import PermissionCategorySpec, PermissionSpec
from src.util.permissions import PERM_NODE_DIAGNOSTICS_EXECUTE

MODULE_ID = "drift"
_GROUP_SCOPES = ("global", "node_group")

#: 探针采集会向节点下发命令，目标节点必须具备执行类权限，读权限不足以发起采集
DRIFT_PROBE_NODE_PERMISSION = PERM_NODE_DIAGNOSTICS_EXECUTE

PERMISSION_CATEGORIES = (
    PermissionCategorySpec(id="drift", module_id=MODULE_ID, label_key="permission.category.drift", order=45),
)

PERMISSIONS = (
    PermissionSpec(
        code="drift.read",
        module_id=MODULE_ID,
        label_key="permission.drift.read",
        description_key="permission.drift.read.desc",
        category_id="drift",
        risk_level="read",
        default_roles=("super_admin", "admin"),
        scopes=_GROUP_SCOPES,
        default_resource_roles=("cluster_viewer", "cluster_operator", "cluster_admin"),
    ),
    PermissionSpec(
        code="drift.write",
        module_id=MODULE_ID,
        label_key="permission.drift.write",
        description_key="permission.drift.write.desc",
        category_id="drift",
        risk_level="write",
        default_roles=("super_admin",),
        scopes=_GROUP_SCOPES,
        default_resource_roles=("cluster_operator", "cluster_admin"),
    ),
)
