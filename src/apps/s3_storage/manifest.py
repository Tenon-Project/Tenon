"""S3 存储降级模块清单。

``api_prefix`` 挂到全局静态入口（与安装、SSE 同级的非业务路由）：票据
代理端点不需要业务权限（票据自身即凭证），且必须对未认证的浏览器/节点
可达。
"""

from src.apps.core.contracts.modules import ModuleManifest, PermissionRequirement, RouteSpec, SchedulerJobSpec

MODULE_MANIFEST = ModuleManifest(
    module_id="s3_storage",
    label="S3存储降级",
    url_prefix="api/s3/storage/",
    urls_module="src.apps.s3_storage.urls",
    routes=(
        # 票据代理端点免登录（票据即凭证，与预签名 URL 语义对齐）。
        RouteSpec("s3-object-proxy", "api/s3/storage/", permission=PermissionRequirement.public()),
    ),
    scheduler_jobs=(
        # S3 恢复探测与本地对象回迁：降级期写入本地文件系统的对象在
        # S3 恢复后迁回并删除本地文件；未配置 S3（纯本地模式）直接返回。
        SchedulerJobSpec(
            "s3.recovery_migrate",
            PermissionRequirement.internal("run_scheduler"),
        ),
        # 降级登记自愈：扫描本地文件系统补登登记失败的对象、清理本地
        # 已缺失的登记行（仅收敛 DB 与文件系统的不一致，低频即可）。
        SchedulerJobSpec(
            "s3.reconcile_registrations",
            PermissionRequirement.internal("run_scheduler"),
        ),
        # 登记行保留清理：migrated 保留 7 天、failed 保留 30 天，避免
        # 登记表随对象键无界增长。
        SchedulerJobSpec(
            "s3.retention_cleanup",
            PermissionRequirement.internal("run_scheduler"),
        ),
    ),
)
