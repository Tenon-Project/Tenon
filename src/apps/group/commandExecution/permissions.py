"""集群命令执行模块的权限项声明：集群动作分类及其权限码。"""

from src.apps.core.contracts.modules import PermissionCategorySpec, PermissionSpec

MODULE_ID = "command_execution"
_GROUP_SCOPES = ("global", "node_group")

PERMISSION_CATEGORIES = (
    PermissionCategorySpec(id="cluster_action", module_id=MODULE_ID, label_key="permission.category.clusterAction", order=55),
)

PERMISSIONS = (
    PermissionSpec("cluster.action.execute", MODULE_ID, "permission.cluster.action.execute", "permission.cluster.action.execute.desc", "cluster_action", "admin", ("super_admin", "admin"), scopes=_GROUP_SCOPES, default_resource_roles=("cluster_operator", "cluster_admin")),
    PermissionSpec("cluster.command.read", MODULE_ID, "permission.cluster.command.read", "permission.cluster.command.read.desc", "cluster_action", "read", ("super_admin", "admin", "operator"), scopes=_GROUP_SCOPES, default_resource_roles=("cluster_viewer", "cluster_operator", "cluster_admin")),
    PermissionSpec("cluster.command.execute", MODULE_ID, "permission.cluster.command.execute", "permission.cluster.command.execute.desc", "cluster_action", "danger", ("super_admin", "admin"), scopes=_GROUP_SCOPES, default_resource_roles=("cluster_operator", "cluster_admin")),
)
