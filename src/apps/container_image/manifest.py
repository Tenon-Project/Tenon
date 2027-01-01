"""容器镜像模块清单：声明路由、权限、WebSocket 动作、审计模块与审计动作。"""
from src.apps.core.contracts.modules import (
    AuditActionSpec,
    AuditModuleSpec,
    BusinessLogKindSpec,
    ModuleManifest,
    PermissionRequirement,
    RouteSpec,
    SchedulerJobSpec,
    WebSocketActionSpec,
)
from src.apps.container_image.permissions import PERMISSION_CATEGORIES, PERMISSIONS

AUDIT_MODULES = (
    AuditModuleSpec(id="container_image", module_id="container_image", label_key="audit.module.containerImage", category="operation", permission_to_view="container_image.manage"),
)

AUDIT_ACTIONS = (
    AuditActionSpec(id="container_image.image.create", audit_module_id="container_image", module_id="container_image", label_key="audit.action.createImage", severity="critical"),
    AuditActionSpec(id="container_image.image.update", audit_module_id="container_image", module_id="container_image", label_key="audit.action.updateImage", severity="critical"),
    AuditActionSpec(id="container_image.image.delete", audit_module_id="container_image", module_id="container_image", label_key="audit.action.deleteImage", severity="critical", sensitive=True),
    AuditActionSpec(id="container_image.image.publish", audit_module_id="container_image", module_id="container_image", label_key="audit.action.publishImage", severity="critical"),
    AuditActionSpec(id="container_image.image.disable", audit_module_id="container_image", module_id="container_image", label_key="audit.action.disableImage", severity="critical"),
    AuditActionSpec(id="container_image.image.immutable.toggle", audit_module_id="container_image", module_id="container_image", label_key="audit.action.toggleImageImmutable", severity="critical", sensitive=True),
    AuditActionSpec(id="container_image.artifact.upload", audit_module_id="container_image", module_id="container_image", label_key="audit.action.uploadArtifact", severity="warn"),
    AuditActionSpec(id="container_image.s3.sts.issue", audit_module_id="container_image", module_id="container_image", label_key="audit.action.issueS3Sts", severity="critical", sensitive=True),
    AuditActionSpec(id="container_image.push_session.issue", audit_module_id="container_image", module_id="container_image", label_key="audit.action.issueDockerPushSession", severity="critical", sensitive=True),
    AuditActionSpec(id="container_image.push_session.revoke", audit_module_id="container_image", module_id="container_image", label_key="audit.action.revokeDockerPushSession", severity="critical", sensitive=True),
    AuditActionSpec(id="container_image.import.create", audit_module_id="container_image", module_id="container_image", label_key="audit.action.pullImagePublic", severity="critical"),
    AuditActionSpec(id="container_image.import.retry", audit_module_id="container_image", module_id="container_image", label_key="audit.action.retryPullImagePublic", severity="warn"),
    AuditActionSpec(id="container_image.push.sync", audit_module_id="container_image", module_id="container_image", label_key="audit.action.syncDockerPushImage", severity="critical"),
    AuditActionSpec(id="container_image.build.create", audit_module_id="container_image", module_id="container_image", label_key="audit.action.createDockerBuildTask", severity="critical"),
    AuditActionSpec(id="container_image.build.retry", audit_module_id="container_image", module_id="container_image", label_key="audit.action.retryDockerBuildTask", severity="warn"),
    AuditActionSpec(id="container_image.build.cancel", audit_module_id="container_image", module_id="container_image", label_key="audit.action.cancelDockerBuildTask", severity="critical"),
    AuditActionSpec(id="container_image.context.create", audit_module_id="container_image", module_id="container_image", label_key="audit.action.createBuildContext", severity="warn"),
    AuditActionSpec(id="container_image.context.update", audit_module_id="container_image", module_id="container_image", label_key="audit.action.updateBuildContext", severity="warn"),
    AuditActionSpec(id="container_image.context.delete", audit_module_id="container_image", module_id="container_image", label_key="audit.action.deleteBuildContext", severity="critical", sensitive=True),
    AuditActionSpec(id="container_image.context.upload.prepare", audit_module_id="container_image", module_id="container_image", label_key="audit.action.prepareBuildContextDirectoryUpload", severity="warn"),
    AuditActionSpec(id="container_image.context.upload.commit", audit_module_id="container_image", module_id="container_image", label_key="audit.action.commitBuildContextDirectoryUpload", severity="warn"),
    AuditActionSpec(id="container_image.context.editor.commit", audit_module_id="container_image", module_id="container_image", label_key="audit.action.commitBuildContextEditorVersion", severity="warn"),
    AuditActionSpec(id="container_image.context.files.commit", audit_module_id="container_image", module_id="container_image", label_key="audit.action.commitBuildContextFilesVersion", severity="warn"),
    AuditActionSpec(id="container_image.scan.trigger", audit_module_id="container_image", module_id="container_image", label_key="audit.action.triggerImageScan", severity="warn"),
    AuditActionSpec(id="container_image.registry_account.create", audit_module_id="container_image", module_id="container_image", label_key="audit.action.createRegistryAccount", severity="critical", sensitive=True),
    AuditActionSpec(id="container_image.registry_account.update", audit_module_id="container_image", module_id="container_image", label_key="audit.action.updateRegistryAccount", severity="critical", sensitive=True),
    AuditActionSpec(id="container_image.registry_account.delete", audit_module_id="container_image", module_id="container_image", label_key="audit.action.deleteRegistryAccount", severity="critical", sensitive=True),
    AuditActionSpec(id="container_image.registry_account.verify", audit_module_id="container_image", module_id="container_image", label_key="audit.action.verifyRegistryAccount", severity="warn"),
)

MODULE_MANIFEST = ModuleManifest(
    module_id="container_image",
    label="容器镜像",
    url_prefix="api/container-images/",
    urls_module="src.apps.container_image.urls",
    permissions=PERMISSIONS,
    permission_categories=PERMISSION_CATEGORIES,
    routes=(RouteSpec("container-images", "api/container-images/", permission=PermissionRequirement.any("container_image.manage")),),
    scheduler_jobs=(SchedulerJobSpec("container_image.auto_push_reconcile", PermissionRequirement.internal("run_scheduler"), interval_seconds=10, worker_queue="container_image"),),
    websocket_actions=(
        WebSocketActionSpec(
            "node_client",
            "docker:registry:sync",
            "panel_to_node",
            PermissionRequirement.internal("系统同步仓库账户"),
            True,
        ),
    ),
    audit_modules=AUDIT_MODULES,
    audit_actions=AUDIT_ACTIONS,
    business_log_kinds=(
        BusinessLogKindSpec(
            "container_image",
            "build_output",
            "audit.module.containerImage",
            stream_mode="stdout_stderr",
            allowed_streams=("stdout", "stderr"),
            permission_codes=("container_image.manage",),
        ),
    ),
)
