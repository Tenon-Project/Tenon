"""API Key 模块权限声明：OpenAPI 凭据的读取与管理权限。"""

from src.apps.core.contracts.modules import PermissionCategorySpec, PermissionSpec

MODULE_ID = "api_key"
MANAGE_OPEN_API = "openapi.key.manage"
READ_OPEN_API = "openapi.key.read"

PERMISSION_CATEGORIES: tuple[PermissionCategorySpec, ...] = (
    PermissionCategorySpec(
        id="api_key",
        module_id=MODULE_ID,
        label_key="permission.category.apiKey",
        order=70,
    ),
)

PERMISSIONS: tuple[PermissionSpec, ...] = (
    PermissionSpec(
        code=READ_OPEN_API,
        module_id=MODULE_ID,
        label_key="permission.openapi.key.read",
        description_key="permission.openapi.key.read.desc",
        category_id="api_key",
        risk_level="read",
    ),
    PermissionSpec(
        code=MANAGE_OPEN_API,
        module_id=MODULE_ID,
        label_key="permission.openapi.key.manage",
        description_key="permission.openapi.key.manage.desc",
        category_id="api_key",
        risk_level="danger",
    ),
)
