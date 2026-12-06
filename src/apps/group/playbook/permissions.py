"""Playbook模块权限定义。"""
from src.apps.core.contracts.modules import PermissionCategorySpec, PermissionSpec

MODULE_ID = "playbook"
_GROUP_SCOPES = ("global", "node_group")

PERMISSION_CATEGORIES = (
    PermissionCategorySpec(id="playbook", module_id=MODULE_ID, label_key="permission.category.playbook", order=40),
)

PERMISSIONS = (
    PermissionSpec(
        code="playbook.read",
        module_id=MODULE_ID,
        label_key="permission.playbook.read",
        description_key="permission.playbook.read.desc",
        category_id="playbook",
        risk_level="read",
        default_roles=("super_admin", "admin"),
        scopes=_GROUP_SCOPES,
        default_resource_roles=("cluster_viewer", "cluster_operator", "cluster_admin"),
    ),
    PermissionSpec(
        code="playbook.edit",
        module_id=MODULE_ID,
        label_key="permission.playbook.edit",
        description_key="permission.playbook.edit.desc",
        category_id="playbook",
        risk_level="write",
        default_roles=("super_admin", "admin"),
        scopes=_GROUP_SCOPES,
        default_resource_roles=("cluster_admin",),
    ),
    PermissionSpec(
        code="playbook.run",
        module_id=MODULE_ID,
        label_key="permission.playbook.run",
        description_key="permission.playbook.run.desc",
        category_id="playbook",
        risk_level="write",
        default_roles=("super_admin", "admin"),
        scopes=_GROUP_SCOPES,
        default_resource_roles=("cluster_operator", "cluster_admin"),
    ),
)
