"""声明系统包代理独立于 PyPI 的路由与权限。"""
from src.apps.core.contracts.modules import (
    ModuleManifest, PermissionCategorySpec, PermissionRequirement, PermissionSpec, RouteSpec, SchedulerJobSpec,
    AuditModuleSpec, AuditActionSpec,
)
from .services.cleanup import SPEC as CLEANUP

MODULE_ID = "os_package_proxy"
ACTIONS = ("read", "configure", "upload_hosted", "freeze", "preheat", "lock", "cleanup", "node_bind")
MODULE_MANIFEST = ModuleManifest(
    module_id=MODULE_ID, label="系统软件包代理", url_prefix="api/os-package-proxy/",
    urls_module="src.apps.os_package_proxy.urls",
    guard_kinds=(CLEANUP,),
    scheduler_jobs=(SchedulerJobSpec("os_package_proxy.maintenance",PermissionRequirement.internal("run_scheduler"),interval_seconds=300,worker_queue="package_index"),),
    audit_modules=(AuditModuleSpec(MODULE_ID,MODULE_ID,"osRepo.title","operation",permission_to_view="os_package_proxy.read"),),
    audit_actions=tuple(AuditActionSpec(id=f"{MODULE_ID}.{action}",audit_module_id=MODULE_ID,module_id=MODULE_ID,
        label_key=f"osRepo.{action}",severity="warn",sensitive=action in ("configure","node_bind","upload_hosted"))
        for action in (*ACTIONS,"session_issue") if action!="read"),
    permission_categories=(PermissionCategorySpec(MODULE_ID, MODULE_ID, "permission.category.osPackageProxy", order=131),),
    permissions=tuple(PermissionSpec(
        f"{MODULE_ID}.{action}", MODULE_ID, f"permission.{MODULE_ID}.{action}", f"permission.{MODULE_ID}.{action}.desc",
        MODULE_ID, "read" if action=="read" else ("danger" if action in ("cleanup","node_bind","upload_hosted") else "write"),
        ("super_admin", "admin", "operator") if action=="read" else ("super_admin", "admin"),
    ) for action in ACTIONS),
    routes=(RouteSpec("os-package-proxy", "api/os-package-proxy/", permission=PermissionRequirement.any(f"{MODULE_ID}.read")),
            *(RouteSpec("osrepo-internal-"+name,"api/os-package-proxy/internal/"+name,methods=("POST",),
                        permission=PermissionRequirement.internal("网关密钥及逐次租约")) for name in ("authorize","resolve-path"))),
)
