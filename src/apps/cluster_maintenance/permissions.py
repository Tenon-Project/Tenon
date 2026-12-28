"""集群维护模块权限定义：声明权限分类与维护读取、执行、批次释放权限项。"""

from src.apps.core.contracts.modules import PermissionCategorySpec, PermissionSpec

MODULE_ID = "cluster_maintenance"

PERMISSION_CATEGORIES = (
    PermissionCategorySpec(id="cluster.maintenance", module_id=MODULE_ID, label_key="permission.category.cluster.maintenance", order=65),
)

PERMISSIONS = (
    PermissionSpec("cluster.maintenance.read", MODULE_ID, "permission.cluster.maintenance.read", "permission.cluster.maintenance.read.desc", "cluster.maintenance", "read", ("super_admin", "admin", "operator")),
    PermissionSpec("cluster.maintenance.execute", MODULE_ID, "permission.cluster.maintenance.execute", "permission.cluster.maintenance.execute.desc", "cluster.maintenance", "danger", ("super_admin", "admin")),
    PermissionSpec("cluster.maintenance.release", MODULE_ID, "permission.cluster.maintenance.release", "permission.cluster.maintenance.release.desc", "cluster.maintenance", "danger", ("super_admin", "admin")),
)
