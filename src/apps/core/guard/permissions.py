"""Guard 权限声明。"""
from __future__ import annotations

from src.apps.core.contracts.modules import PermissionCategorySpec, PermissionSpec

MODULE_ID = "guard"

PERMISSION_CATEGORIES = (
    PermissionCategorySpec(
        id="guard",
        module_id=MODULE_ID,
        label_key="permission.category.guard",
        order=120,
    ),
)

PERMISSIONS = (
    PermissionSpec(
        code="guard.center.access",
        module_id=MODULE_ID,
        label_key="permission.guard.centerAccess",
        description_key="permission.guard.centerAccess.description",
        category_id="guard",
        risk_level="read",
        default_roles=("user",),
    ),
    PermissionSpec(
        code="guard.review",
        module_id=MODULE_ID,
        label_key="permission.guard.review",
        description_key="permission.guard.review.description",
        category_id="guard",
        risk_level="admin",
        default_roles=("admin",),
    ),
    PermissionSpec(
        code="guard.history.read_all",
        module_id=MODULE_ID,
        label_key="permission.guard.historyReadAll",
        description_key="permission.guard.historyReadAll.description",
        category_id="guard",
        risk_level="read",
        default_roles=("super_admin", "admin"),
    ),
    PermissionSpec(
        code="guard.policy.manage",
        module_id=MODULE_ID,
        label_key="permission.guard.policyManage",
        description_key="permission.guard.policyManage.description",
        category_id="guard",
        risk_level="admin",
        default_roles=("super_admin",),
    ),
    PermissionSpec(
        code="guard.grant.manage",
        module_id=MODULE_ID,
        label_key="permission.guard.grantManage",
        description_key="permission.guard.grantManage.description",
        category_id="guard",
        risk_level="admin",
        default_roles=("super_admin", "admin"),
    ),
    PermissionSpec(
        code="guard.review_degraded",
        module_id=MODULE_ID,
        label_key="permission.guard.reviewDegraded",
        description_key="permission.guard.reviewDegraded.description",
        category_id="guard",
        risk_level="read",
        default_roles=("super_admin",),
    ),
    PermissionSpec(
        code="guard.break_glass",
        module_id=MODULE_ID,
        label_key="permission.guard.breakGlass",
        description_key="permission.guard.breakGlass.description",
        category_id="guard",
        risk_level="danger",
        default_roles=("super_admin",),
    ),
)
