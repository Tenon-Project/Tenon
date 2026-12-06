from src.apps.core.contracts.modules import ModuleManifest, PermissionRequirement, RouteSpec
from src.apps.group.manager.permissions import PERMISSION_CATEGORIES, PERMISSIONS

MODULE_MANIFEST = ModuleManifest(
    module_id="group_manager",
    label="节点组",
    url_prefix="api/groups/",
    urls_module="src.apps.group.manager.urls",
    permissions=PERMISSIONS,
    permission_categories=PERMISSION_CATEGORIES,
    routes=(
        RouteSpec(
            "groups.read",
            "api/groups/",
            methods=("GET",),
            permission=PermissionRequirement.any("cluster.group.read", "cluster.group.edit"),
        ),
        RouteSpec(
            "groups.write",
            "api/groups/",
            methods=("POST", "PUT", "DELETE"),
            permission=PermissionRequirement.any("cluster.group.edit"),
        ),
    ),
)
