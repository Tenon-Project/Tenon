"""pip 中央代理模块的本地声明：路由、权限与审计。

聚合由 ``Tenon/urls.py`` 经 ``urlpatterns_from_manifests()`` 完成；
本文件是本模块唯一的对外注册面，不在全局手写业务路由。
"""

from src.apps.core.contracts.modules import (
    AuditActionSpec,
    AuditModuleSpec,
    ModuleManifest,
    PermissionCategorySpec,
    PermissionSpec,
    PermissionRequirement,
    RouteSpec,
    SchedulerJobSpec,
)

from .services.cleanup import SPEC as CLEANUP_GUARD

MODULE_ID = "package_proxy"

PERMISSION_CATEGORIES = (
    PermissionCategorySpec(
        id="package_proxy",
        module_id=MODULE_ID,
        label_key="permission.category.packageProxy",
        order=130,
    ),
)

# 权限按对象与动作分离（T12 管理 API 验收口径）：
# read（查看配置与统计）/ configure（源组、镜像、规则、直链写入）/
# preheat（预热任务）/ lock（锁定与解锁）/ cleanup（清理）
PERMISSIONS = (
    PermissionSpec(
        "package_proxy.read", MODULE_ID,
        "permission.package_proxy.read",
        "permission.package_proxy.read.desc",
        "package_proxy", "read",
        ("super_admin", "admin", "operator"),
    ),
    PermissionSpec(
        "package_proxy.configure", MODULE_ID,
        "permission.package_proxy.configure",
        "permission.package_proxy.configure.desc",
        "package_proxy", "write",
        ("super_admin", "admin"),
    ),
    PermissionSpec(
        "package_proxy.preheat", MODULE_ID,
        "permission.package_proxy.preheat",
        "permission.package_proxy.preheat.desc",
        "package_proxy", "write",
        ("super_admin", "admin", "operator"),
    ),
    PermissionSpec(
        "package_proxy.lock", MODULE_ID,
        "permission.package_proxy.lock",
        "permission.package_proxy.lock.desc",
        "package_proxy", "write",
        ("super_admin", "admin"),
    ),
    PermissionSpec(
        "package_proxy.cleanup", MODULE_ID,
        "permission.package_proxy.cleanup",
        "permission.package_proxy.cleanup.desc",
        "package_proxy", "danger",
        ("super_admin", "admin"),
    ),
)

AUDIT_MODULES = (
    AuditModuleSpec(
        id="package_proxy",
        module_id=MODULE_ID,
        label_key="audit.module.packageProxy",
        category="operation",
        permission_to_view="package_proxy.read",
    ),
)

AUDIT_ACTIONS = (
    *(AuditActionSpec(
        id=f"package_proxy.{operation}", audit_module_id=MODULE_ID, module_id=MODULE_ID,
        label_key=f"audit.action.{key}", severity="warn",
    ) for operation, key in (
        ("policy.update", "pipPolicy"), ("preheat.create", "pipPreheat"),
        ("preheat.replay", "pipReplay"), ("preheat.cancel", "pipCancel"),
        ("preheat.retry", "pipRetry"), ("lock", "pipLock"),
        ("unlock", "pipUnlock"), ("cleanup", "pipCleanup"),
    )),
    AuditActionSpec(
        id="package_proxy.group.create", audit_module_id=MODULE_ID, module_id=MODULE_ID,
        label_key="audit.action.createPipSourceGroup", severity="critical",
    ),
    AuditActionSpec(
        id="package_proxy.group.update", audit_module_id=MODULE_ID, module_id=MODULE_ID,
        label_key="audit.action.updatePipSourceGroup", severity="critical", sensitive=True,
    ),
    AuditActionSpec(
        id="package_proxy.group.delete", audit_module_id=MODULE_ID, module_id=MODULE_ID,
        label_key="audit.action.deletePipSourceGroup", severity="critical", sensitive=True,
    ),
    AuditActionSpec(
        id="package_proxy.mirror.create", audit_module_id=MODULE_ID, module_id=MODULE_ID,
        label_key="audit.action.createPipMirror", severity="critical", sensitive=True,
    ),
    AuditActionSpec(
        id="package_proxy.mirror.update", audit_module_id=MODULE_ID, module_id=MODULE_ID,
        label_key="audit.action.updatePipMirror", severity="critical", sensitive=True,
    ),
    AuditActionSpec(
        id="package_proxy.mirror.delete", audit_module_id=MODULE_ID, module_id=MODULE_ID,
        label_key="audit.action.deletePipMirror", severity="critical", sensitive=True,
    ),
    AuditActionSpec(
        id="package_proxy.rule.upsert", audit_module_id=MODULE_ID, module_id=MODULE_ID,
        label_key="audit.action.upsertPipSourceRule", severity="warn",
    ),
    AuditActionSpec(
        id="package_proxy.origin.upsert", audit_module_id=MODULE_ID, module_id=MODULE_ID,
        label_key="audit.action.upsertPipAllowedOrigin", severity="critical",
    ),
)

MODULE_MANIFEST = ModuleManifest(
    guard_kinds=(CLEANUP_GUARD,),
    module_id=MODULE_ID,
    label="pip 中央代理",
    url_prefix="api/package-proxy/",
    urls_module="src.apps.package_proxy.urls",
    permissions=PERMISSIONS,
    permission_categories=PERMISSION_CATEGORIES,
    routes=(
        RouteSpec(
            "package-proxy",
            "api/package-proxy/",
            permission=PermissionRequirement.any("package_proxy.read"),
        ),
        # 网关内部桥三端点：调用方为 Go 网关（X-Tenon-Gateway-Secret），
        # 视图层校验密钥；AuthMiddleware 以内部桥判定豁免 JWT
        RouteSpec(
            "package-proxy-bridge-authorize",
            "api/package-proxy/internal/authorize",
            methods=("POST",),
            permission=PermissionRequirement.internal("Go 网关内部密钥校验"),
        ),
        RouteSpec(
            "package-proxy-bridge-project-files",
            "api/package-proxy/internal/project-files",
            methods=("POST",),
            permission=PermissionRequirement.internal("Go 网关内部密钥校验"),
        ),
        RouteSpec(
            "package-proxy-bridge-resolve-file",
            "api/package-proxy/internal/resolve-file",
            methods=("POST",),
            permission=PermissionRequirement.internal("Go 网关内部密钥校验"),
        ),
    ),
    audit_modules=AUDIT_MODULES,
    audit_actions=AUDIT_ACTIONS,
    scheduler_jobs=(
        SchedulerJobSpec(
            "package_proxy.maintenance_cleanup",
            PermissionRequirement.internal("run_scheduler"),
            interval_seconds=60, worker_queue="package_proxy",
        ),
        SchedulerJobSpec(
            "package_proxy.enqueue_recovery",
            PermissionRequirement.internal("run_scheduler"),
            interval_seconds=60, worker_queue="package_proxy",
        ),
    ),
)
