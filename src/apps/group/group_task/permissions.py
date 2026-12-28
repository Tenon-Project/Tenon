"""集群定时任务模块的权限项声明：任务读取与管理权限码。"""

from src.apps.core.contracts.modules import PermissionCategorySpec, PermissionSpec

MODULE_ID = "group_task"
_GROUP_SCOPES = ("global", "node_group")

PERMISSION_CATEGORIES = (
    PermissionCategorySpec(id="groups.tasks", module_id=MODULE_ID, label_key="permission.category.groups.tasks", parent_id="groups", order=57),
)

PERMISSIONS = (
    PermissionSpec("cluster.task.read", MODULE_ID, "permission.cluster.task.read", "permission.cluster.task.read.desc", "groups.tasks", "read", ("super_admin", "admin", "operator"), scopes=_GROUP_SCOPES, default_resource_roles=("cluster_viewer", "cluster_operator", "cluster_admin")),
    PermissionSpec("cluster.task.manage", MODULE_ID, "permission.cluster.task.manage", "permission.cluster.task.manage.desc", "groups.tasks", "write", ("super_admin", "admin", "operator"), scopes=_GROUP_SCOPES, default_resource_roles=("cluster_operator", "cluster_admin")),
)
