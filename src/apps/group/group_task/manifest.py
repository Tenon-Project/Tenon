"""集群定时任务模块的清单声明：路由、权限、调度任务、审批 kind 与消息模板。"""

from src.apps.core.contracts.modules import (
    MessageCategorySpec,
    MessageTemplateSpec,
    MessageTemplateVariableSpec,
    ModuleManifest,
    PermissionRequirement,
    RouteSpec,
    SchedulerJobSpec,
)
from src.apps.group.group_task.guard_handlers import build_group_task_schedule_kind
from src.apps.group.group_task.permissions import PERMISSION_CATEGORIES, PERMISSIONS

MODULE_MANIFEST = ModuleManifest(
    module_id="group_task",
    label="集群任务",
    url_prefix="api/group-tasks/",
    urls_module="src.apps.group.group_task.urls",
    permissions=PERMISSIONS,
    permission_categories=PERMISSION_CATEGORIES,
    routes=(RouteSpec("group-tasks", "api/group-tasks/", permission=PermissionRequirement.any("cluster.task.manage")),),
    guard_kinds=(build_group_task_schedule_kind(),),
    scheduler_jobs=(
        # 节点自定时任务批次聚合：全部节点审计到终态后 finalize 并发事件，
        # 否则 DAG 下游、失败通知与重叠判定对 cron 任务恒失效。
        SchedulerJobSpec(
            "group_task.sweep_batches",
            PermissionRequirement.internal("run_scheduler"),
        ),
        # 负责人失效巡检：定期暂停负责人被禁用/失去集群权限的计划下发，
        # 避免节点继续执行无人负责的高权限定时任务。
        SchedulerJobSpec(
            "group_task.sweep_owner_validity",
            PermissionRequirement.internal("run_scheduler"),
        ),
    ),
    message_categories=(
        MessageCategorySpec(
            id="cluster.task",
            module_id="group_task",
            label_key="messages.categories.clusterTask",
            icon="mdi-playlist-check",
            color="warning",
            order=40,
        ),
    ),
    message_templates=(
        MessageTemplateSpec(
            key="cluster.task.failed",
            module_id="group_task",
            category="cluster.task",
            name_key="messages.templates.clusterTaskFailed",
            title_template="集群任务执行失败: {task_name}",
            content_template="集群任务 {task_name} 在集群 {group_name} 上执行存在失败（失败节点数: {failed_count}）。请前往任务列表查看。",
            default_level="warning",
            link_label_template="查看任务列表",
            variables=(
                MessageTemplateVariableSpec("task_name", example="日志轮转任务", required=True),
                MessageTemplateVariableSpec("group_name", example="核心生产集群", required=True),
                MessageTemplateVariableSpec("failed_count", example="2", required=True),
            ),
        ),
        MessageTemplateSpec(
            key="cluster.task.owner_suspended",
            module_id="group_task",
            category="cluster.task",
            name_key="messages.templates.clusterTaskOwnerSuspended",
            title_template="定时任务已暂停: {task_name}",
            content_template="集群任务 {task_name} 在集群 {group_name} 上的负责人已失效或计划未获批准，任务已暂停。请重新指定负责人后重新启用。",
            default_level="warning",
            link_label_template="查看任务列表",
            variables=(
                MessageTemplateVariableSpec("task_name", example="日志轮转任务", required=True),
                MessageTemplateVariableSpec("group_name", example="核心生产集群", required=True),
                MessageTemplateVariableSpec("reason", example="owner_invalid"),
            ),
        ),
    ),
)
