"""容器镜像权限定义：声明权限分类与镜像读写、管理、仓库账户等权限项。"""
from src.apps.core.contracts.modules import PermissionCategorySpec, PermissionSpec

MODULE_ID = "container_image"
PERMISSION_CATEGORIES = (
    PermissionCategorySpec(id="container_images", module_id=MODULE_ID, label_key="permission.category.containerImages", order=120),
)
PERMISSIONS = (
    PermissionSpec("container_image.read", MODULE_ID, "permission.container_image.read", "permission.container_image.read.desc", "container_images", "read", ("super_admin", "admin", "operator")),
    PermissionSpec("container_image.write", MODULE_ID, "permission.container_image.write", "permission.container_image.write.desc", "container_images", "write", ("super_admin", "admin", "operator")),
    PermissionSpec("container_image.manage", MODULE_ID, "permission.container_image.manage", "permission.container_image.manage.desc", "container_images", "danger", ("super_admin", "admin")),
    PermissionSpec("container_image.registry.read", MODULE_ID, "permission.container_image.registry.read", "permission.container_image.registry.read.desc", "container_images", "read", ("super_admin", "admin")),
    PermissionSpec("container_image.registry.manage", MODULE_ID, "permission.container_image.registry.manage", "permission.container_image.registry.manage.desc", "container_images", "admin", ("super_admin", "admin")),
)
