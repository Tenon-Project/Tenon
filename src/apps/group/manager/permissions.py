"""节点组管理模块的权限项声明：组读写、规则、访问控制与联邦权限码。"""

from src.apps.core.contracts.modules import PermissionCategorySpec, PermissionSpec

MODULE_ID = "group_manager"

_GROUP_SCOPES = ("global", "node_group")
_GLOBAL_ONLY = ("global",)

PERMISSION_CATEGORIES = (
    PermissionCategorySpec(id="groups", module_id=MODULE_ID, label_key="permission.category.groups", order=50),
)

PERMISSIONS = (
    PermissionSpec("cluster.group.read", MODULE_ID, "permission.cluster.group.read", "permission.cluster.group.read.desc", "groups", "read", ("super_admin", "admin", "operator", "user"), scopes=_GROUP_SCOPES, default_resource_roles=("cluster_viewer", "cluster_operator", "cluster_admin")),
    PermissionSpec("cluster.group.view_all", MODULE_ID, "permission.cluster.group.view_all", "permission.cluster.group.view_all.desc", "groups", "read", ("super_admin", "admin"), scopes=_GLOBAL_ONLY),
    PermissionSpec("cluster.group.edit", MODULE_ID, "permission.cluster.group.edit", "permission.cluster.group.edit.desc", "groups", "write", ("super_admin", "admin"), scopes=_GROUP_SCOPES, default_resource_roles=("cluster_admin",)),
    PermissionSpec("cluster.group.rule.edit", MODULE_ID, "permission.cluster.group.rule.edit", "permission.cluster.group.rule.edit.desc", "groups", "write", ("super_admin", "admin"), scopes=_GROUP_SCOPES, default_resource_roles=("cluster_admin",)),
    PermissionSpec("cluster.access.manage", MODULE_ID, "permission.cluster.access.manage", "permission.cluster.access.manage.desc", "groups", "danger", ("super_admin", "admin"), scopes=_GROUP_SCOPES, default_resource_roles=("cluster_admin",)),
    PermissionSpec("cluster.federation.read", MODULE_ID, "permission.cluster.federation.read", "permission.cluster.federation.read.desc", "groups", "read", ("super_admin", "admin"), scopes=_GLOBAL_ONLY),
    PermissionSpec("cluster.federation.write", MODULE_ID, "permission.cluster.federation.write", "permission.cluster.federation.write.desc", "groups", "write", ("super_admin", "admin"), scopes=_GLOBAL_ONLY),
    PermissionSpec("cluster.federation.execute", MODULE_ID, "permission.cluster.federation.execute", "permission.cluster.federation.execute.desc", "groups", "write", ("super_admin", "admin"), scopes=_GLOBAL_ONLY),
)
