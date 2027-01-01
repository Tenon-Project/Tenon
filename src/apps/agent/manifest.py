"""Agent 模块清单。

声明 URL 前缀、权限、路由、审计动作、WebSocket 动作与调度任务。
这是宿主唯一的注册入口——`apps/core/modules/loader.py` 从这里读，再聚合到
`Tenon/urls.py`。
"""
from __future__ import annotations

from src.apps.agent.guard_handlers import build_agent_tool_call_kind
from src.apps.core.contracts.modules import (
    AuditActionSpec,
    AuditCategorySpec,
    AuditModuleSpec,
    ModuleManifest,
    PermissionRequirement,
    RouteSpec,
    SchedulerJobSpec,
    WebSocketActionSpec,
)
from src.apps.agent.permissions import PERMISSION_CATEGORIES, PERMISSIONS
from src.apps.agent.plugin_services import AGENT_TOOLS_PLUGIN_SERVICE


MODULE_MANIFEST = ModuleManifest(
    module_id="agent",
    label="AI Agent",
    url_prefix="api/agent/",
    urls_module="src.apps.agent.urls",
    permissions=PERMISSIONS,
    permission_categories=PERMISSION_CATEGORIES,
    routes=(
        RouteSpec("agent-session-actions","api/agent/sessions/<int:session_id>/actions",methods=("POST",),permission=PermissionRequirement.any("agent.use")),
        RouteSpec("agent-session-shares","api/agent/sessions/<int:session_id>/shares",methods=("GET","POST"),permission=PermissionRequirement.any("agent.use")),
        RouteSpec("agent-share-revoke","api/agent/shares/<uuid:share_id>/revoke",methods=("POST",),permission=PermissionRequirement.any("agent.use")),
        RouteSpec("agent-share-read","api/agent/shared/<uuid:share_id>",methods=("GET",),permission=PermissionRequirement.all()),
        RouteSpec("agent-subagent-profile-options","api/agent/subagent-profiles/options",methods=("GET",),permission=PermissionRequirement.any("agent.use")),
        RouteSpec("agent-subagent-profiles","api/agent/subagent-profiles",methods=("GET","POST"),permission=PermissionRequirement.any("agent.use")),
        RouteSpec("agent-subagent-profile-detail","api/agent/subagent-profiles/<str:profile_id>",methods=("GET","PUT","DELETE"),permission=PermissionRequirement.any("agent.use")),
        RouteSpec("agent-instructions","api/agent/instructions/<str:scope>",methods=("GET","PUT"),permission=PermissionRequirement.any("agent.use")),
        RouteSpec("agent-user-preferences","api/agent/user-preferences",methods=("GET","PUT"),permission=PermissionRequirement.any("agent.use")),
        RouteSpec("agent-tool-catalog","api/agent/tools",methods=("GET",),permission=PermissionRequirement.any("agent.use","agent.manage","agent.skill.manage")),
        RouteSpec("agent-session-workflow","api/agent/sessions/<int:session_id>/workflow",methods=("GET","POST"),permission=PermissionRequirement.any("agent.use")),
        RouteSpec(
            "agent-sessions",
            "api/agent/sessions",
            methods=("GET", "POST"),
            permission=PermissionRequirement.any("agent.use"),
        ),
        RouteSpec(
            "agent-session-detail",
            "api/agent/sessions/<str:session_id>",
            methods=("GET", "PATCH", "DELETE"),
            permission=PermissionRequirement.any("agent.use"),
        ),
        RouteSpec(
            "agent-session-messages",
            "api/agent/sessions/<str:session_id>/messages",
            methods=("GET",),
            permission=PermissionRequirement.any("agent.use"),
        ),
        RouteSpec(
            "agent-session-workspace",
            "api/agent/sessions/<str:session_id>/workspace",
            methods=("GET", "DELETE"),
            permission=PermissionRequirement.any("agent.use"),
        ),
        RouteSpec(
            "agent-session-audits",
            "api/agent/sessions/<str:session_id>/audits",
            methods=("GET",),
            permission=PermissionRequirement.any("agent.use"),
        ),
        RouteSpec(
            "agent-search",
            "api/agent/search",
            methods=("GET",),
            permission=PermissionRequirement.any("agent.use"),
        ),
        RouteSpec(
            "agent-models",
            "api/agent/models",
            methods=("GET",),
            permission=PermissionRequirement.any("agent.use"),
        ),
        # 工具卡动作：停止任务需要执行权限，视图内逐动作校验；
        # 路由声明取最宽的 useAgent，避免只读用户连"查询状态"都被拦。
        RouteSpec(
            "agent-tool-actions",
            "api/agent/tool-actions",
            methods=("POST",),
            permission=PermissionRequirement.any("agent.use"),
        ),
        RouteSpec(
            "agent-artifacts",
            "api/agent/artifacts",
            methods=("GET", "POST"),
            permission=PermissionRequirement.any("agent.use"),
        ),
        RouteSpec(
            "agent-artifact-detail",
            "api/agent/artifacts/<str:artifact_uuid>",
            methods=("GET", "DELETE"),
            permission=PermissionRequirement.any("agent.use"),
        ),
        RouteSpec(
            "agent-artifact-complete",
            "api/agent/artifacts/<str:artifact_uuid>/complete",
            methods=("POST",),
            permission=PermissionRequirement.any("agent.use"),
        ),
        RouteSpec(
            "agent-skills",
            "api/agent/skills",
            methods=("GET",),
            permission=PermissionRequirement.any("agent.use", "agent.skill.use"),
        ),
        RouteSpec(
            "agent-skills-manage",
            "api/agent/skills/manage",
            methods=("GET", "POST"),
            permission=PermissionRequirement.any("agent.use", "agent.skill.manage"),
        ),
        RouteSpec(
            "agent-skill-detail",
            "api/agent/skills/manage/<str:skill_id>",
            methods=("GET", "PUT", "PATCH", "DELETE"),
            permission=PermissionRequirement.any("agent.use", "agent.skill.manage"),
        ),
        RouteSpec(
            "agent-extension-installs",
            "api/agent/extension-installs",
            methods=("GET", "POST"),
            permission=PermissionRequirement.any("agent.use"),
        ),
        RouteSpec(
            "agent-extension-install-detail",
            "api/agent/extension-installs/<str:job_id>",
            methods=("GET", "DELETE"),
            permission=PermissionRequirement.any("agent.use"),
        ),
        RouteSpec(
            "agent-mcp-servers",
            "api/agent/mcp/servers",
            methods=("GET", "POST"),
            permission=PermissionRequirement.any("agent.use", "agent.mcp.manage"),
        ),
        RouteSpec(
            "agent-mcp-server-detail",
            "api/agent/mcp/servers/<str:server_id>",
            methods=("GET", "PUT", "PATCH", "DELETE"),
            permission=PermissionRequirement.any("agent.use", "agent.mcp.manage"),
        ),
        RouteSpec(
            "agent-mcp-discovery",
            "api/agent/mcp/servers/<str:server_id>/discovery",
            methods=("GET", "POST"),
            permission=PermissionRequirement.any("agent.use", "agent.mcp.manage"),
        ),
        RouteSpec(
            "agent-mcp-tools",
            "api/agent/mcp/tools",
            methods=("GET",),
            permission=PermissionRequirement.any("agent.use", "agent.mcp.invoke"),
        ),
        RouteSpec(
            "agent-queue-status",
            "api/agent/queue/status",
            methods=("GET",),
            permission=PermissionRequirement.any("agent.manage"),
        ),
        RouteSpec(
            "agent-audits",
            "api/agent/audits",
            methods=("GET",),
            permission=PermissionRequirement.any("agent.manage"),
        ),
        RouteSpec(
            "agent-activities",
            "api/agent/usage/activities",
            methods=("GET",),
            permission=PermissionRequirement.any("agent.use"),
        ),
        RouteSpec(
            # 审计正文：一次请求的请求/响应体（内容寻址存储里读回）。
            # 与用量明细同权限——正文是"我自己发出去的内容"，不扩大作用域。
            "agent-activity-body",
            "api/agent/usage/activities/<str:activity_id>/body",
            methods=("GET",),
            permission=PermissionRequirement.any("agent.use"),
        ),
        RouteSpec(
            "agent-usage-summary",
            "api/agent/usage/summary",
            methods=("GET",),
            permission=PermissionRequirement.any("agent.use"),
        ),
        RouteSpec(
            "agent-tool-cards",
            "api/agent/tool-cards",
            methods=("GET",),
            permission=PermissionRequirement.any("agent.use"),
        ),
        # 供应商是宿主级共享配置：列表也要 manageAgent，避免普通用户看到
        # 内部端点地址。凭据永不进入响应。
        RouteSpec(
            "agent-providers",
            "api/agent/providers",
            methods=("GET", "POST"),
            permission=PermissionRequirement.any("agent.manage"),
        ),
        RouteSpec(
            # 固定路径必须排在 <provider_id> 之前，否则会被详情路由吞掉（405）
            "agent-provider-test-config",
            "api/agent/providers/test-config",
            methods=("POST",),
            permission=PermissionRequirement.any("agent.manage"),
        ),
        RouteSpec(
            "agent-provider-detail",
            "api/agent/providers/<str:provider_id>",
            methods=("GET", "PUT", "PATCH", "DELETE"),
            permission=PermissionRequirement.any("agent.manage"),
        ),
        RouteSpec(
            "agent-provider-test",
            "api/agent/providers/<str:provider_id>/test",
            methods=("POST",),
            permission=PermissionRequirement.any("agent.manage"),
        ),
        RouteSpec(
            "agent-model-grants",
            "api/agent/model-grants",
            methods=("GET", "POST"),
            permission=PermissionRequirement.any("agent.manage"),
        ),
        RouteSpec(
            "agent-model-grant-detail",
            "api/agent/model-grants/<str:grant_id>",
            methods=("DELETE",),
            permission=PermissionRequirement.any("agent.manage"),
        ),
    ),
    websocket_actions=(
        WebSocketActionSpec(
            namespace="agent",
            action="command",
            direction="inbound",
            permission=PermissionRequirement.any("agent.use"),
        ),
        WebSocketActionSpec(
            namespace="agent",
            action="event",
            direction="outbound",
            permission=PermissionRequirement.internal("仅服务端下发"),
        ),
    ),
    audit_categories=(
        AuditCategorySpec(id="agent", label_key="audit.category.agent", order=60),
    ),
    audit_modules=(
        AuditModuleSpec(
            id="agent.session",
            module_id="agent",
            label_key="audit.module.agentSession",
            category="agent",
            permission_to_view="agent.manage",
        ),
    ),
    audit_actions=(
        AuditActionSpec(id="agent.session.manage",audit_module_id="agent.session",module_id="agent",label_key="agent.sessions.manageAudit",severity="info",message_key="agent.sessions.manageAuditContent",message_params_schema=("action",)),
        AuditActionSpec(id="agent.config.change",audit_module_id="agent.session",module_id="agent",label_key="agent.settings.auditAction",severity="info",message_key="agent.settings.auditContent",message_params_schema=("kind","scope")),
        # 工具执行审计记录在 AgentToolCall 表。
    ),
    # 插件贡献工具的唯一入口：插件在 plugin.yaml 的 system_services 里声明
    # 使用 agent_tools，宿主按调用身份投影成 LLM 可见工具。
    plugin_services=(AGENT_TOOLS_PLUGIN_SERVICE,),
    scheduler_jobs=(
        SchedulerJobSpec("agent.trigger_tick", PermissionRequirement.internal("run_scheduler"),
                         interval_seconds=15, worker_queue="mcp"),
        # 小时折 rollup：把明细聚合成趋势图用的桶。
        SchedulerJobSpec(
            "agent.rollup_usage_hourly",
            PermissionRequirement.internal("run_scheduler"),
        ),
        # 收敛超时未完成的运行，避免永远显示"生成中"。
        SchedulerJobSpec(
            "agent.reclaim_stale_runs",
            PermissionRequirement.internal("run_scheduler"),
        ),
        # 卡死的个人扩展安装任务收敛：worker 在下载期崩溃会让 AgentJob
        # 永远停在 queued/running，只收敛为 failed（安装非幂等，不自动重派）。
        SchedulerJobSpec(
            "agent.reclaim_stale_extension_installs",
            PermissionRequirement.internal("run_scheduler"),
        ),
        # 审计正文留存清理：删块、递减引用计数、按预算淘汰。
        SchedulerJobSpec(
            "agent.purge_audit_bodies",
            PermissionRequirement.internal("run_scheduler"),
        ),
        # 过期产物清理（对象 + 行）。
        SchedulerJobSpec(
            "agent.purge_artifacts",
            PermissionRequirement.internal("run_scheduler"),
        ),
        # MCP 沙箱孤儿容器清扫：执行进程 kill -9 后容器由 daemon 保留。
        SchedulerJobSpec(
            "agent.sweep_orphan_mcp_containers",
            PermissionRequirement.internal("run_scheduler"),
        ),
    ),
    guard_kinds=(build_agent_tool_call_kind(),),
)
