"""消息模块权限声明。"""
from src.apps.core.contracts.modules import PermissionCategorySpec, PermissionSpec

MODULE_ID = "message"

PERMISSION_CATEGORIES = (
    PermissionCategorySpec(
        id="message",
        module_id=MODULE_ID,
        label_key="permission.category.message",
        order=85,
    ),
)

PERMISSIONS = (
    PermissionSpec(
        "message.send",
        MODULE_ID,
        "permission.message.send",
        "permission.message.send.desc",
        "message",
        "write",
        ("super_admin", "admin"),
    ),
    PermissionSpec(
        "message.template.manage",
        MODULE_ID,
        "permission.message.template.manage",
        "permission.message.template.manage.desc",
        "message",
        "admin",
        ("super_admin", "admin"),
    ),
)
