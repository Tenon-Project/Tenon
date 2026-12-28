"""集群文件分发模块的权限项声明：文件读取与执行权限码。"""

from src.apps.core.contracts.modules import PermissionCategorySpec, PermissionSpec

MODULE_ID = "file_send"
_GROUP_SCOPES = ("global", "node_group")

PERMISSION_CATEGORIES = (
    PermissionCategorySpec(id="groups.files", module_id=MODULE_ID, label_key="permission.category.groups.files", parent_id="groups", order=56),
)

PERMISSIONS = (
    PermissionSpec("cluster.file_send.read", MODULE_ID, "permission.cluster.file_send.read", "permission.cluster.file_send.read.desc", "groups.files", "read", ("super_admin", "admin", "operator"), scopes=_GROUP_SCOPES, default_resource_roles=("cluster_viewer", "cluster_operator", "cluster_admin")),
    PermissionSpec("cluster.file_send.execute", MODULE_ID, "permission.cluster.file_send.execute", "permission.cluster.file_send.execute.desc", "groups.files", "write", ("super_admin", "admin", "operator"), scopes=_GROUP_SCOPES, default_resource_roles=("cluster_operator", "cluster_admin")),
)
