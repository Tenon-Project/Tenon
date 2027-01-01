"""Agent URL 路由。

路由前缀: /api/agent/

路由顺序说明：`skills/manage` 必须排在 `skills/manage/<id>` 之前吗？
不需要——Django 按 pattern 匹配，`skills/manage` 与
`skills/manage/<str:skill_id>` 的路径段数不同，不会互相吞掉。这里仍然
把短路径写在前面，便于阅读。
"""
from __future__ import annotations

from django.urls import path

from src.apps.agent import views


urlpatterns = [
    path("sessions/<int:session_id>/actions",views.AgentSessionActionAPIView.as_view(),name="agent-session-actions"),
    path("sessions/<int:session_id>/shares",views.AgentSessionSharesAPIView.as_view(),name="agent-session-shares"),
    path("shares/<uuid:share_id>/revoke",views.AgentShareRevokeAPIView.as_view(),name="agent-share-revoke"),
    path("shared/<uuid:share_id>",views.AgentShareReadAPIView.as_view(),name="agent-share-read"),
    path("subagent-profiles",views.AgentSubagentProfilesAPIView.as_view(),name="agent-subagent-profiles"),
    path("subagent-profiles/options",views.AgentSubagentProfileOptionsAPIView.as_view(),name="agent-subagent-profile-options"),
    path("subagent-profiles/<str:profile_id>",views.AgentSubagentProfileDetailAPIView.as_view(),name="agent-subagent-profile-detail"),
    path("instructions/<str:scope>",views.AgentInstructionDocumentAPIView.as_view(),name="agent-instructions"),
    path("user-preferences",views.AgentUserPreferenceAPIView.as_view(),name="agent-user-preferences"),
    # 会话
    path("sessions", views.AgentSessionListCreateAPIView.as_view(), name="agent-sessions"),
    path("sessions/<str:session_id>", views.AgentSessionDetailAPIView.as_view(), name="agent-session-detail"),
    path(
        "sessions/<str:session_id>/messages",
        views.AgentSessionMessagesAPIView.as_view(),
        name="agent-session-messages",
    ),
    path(
        "sessions/<str:session_id>/audits",
        views.AgentSessionAuditsAPIView.as_view(),
        name="agent-session-audits",
    ),
    path(
        "sessions/<str:session_id>/workspace",
        views.AgentSessionWorkspaceAPIView.as_view(),
        name="agent-session-workspace",
    ),
    path("search", views.AgentSearchAPIView.as_view(), name="agent-search"),
    path("tools",views.AgentToolCatalogAPIView.as_view(),name="agent-tool-catalog"),
    path("sessions/<int:session_id>/workflow",views.AgentSessionWorkflowAPIView.as_view(),name="agent-session-workflow"),
    path("models", views.AgentModelsAPIView.as_view(), name="agent-models"),
    # 工具动作
    path("tool-actions", views.AgentToolActionsAPIView.as_view(), name="agent-tool-actions"),
    # 产物
    path("artifacts", views.AgentArtifactListCreateAPIView.as_view(), name="agent-artifacts"),
    path(
        "artifacts/<str:artifact_uuid>",
        views.AgentArtifactDetailAPIView.as_view(),
        name="agent-artifact-detail",
    ),
    path(
        "artifacts/<str:artifact_uuid>/complete",
        views.AgentArtifactCompleteAPIView.as_view(),
        name="agent-artifact-complete",
    ),
    # 技能
    path("skills", views.AgentSkillsAPIView.as_view(), name="agent-skills"),
    path("skills/manage", views.AgentSkillsManageAPIView.as_view(), name="agent-skills-manage"),
    path(
        "skills/manage/<str:skill_id>",
        views.AgentSkillDetailAPIView.as_view(),
        name="agent-skill-detail",
    ),
    # 个人扩展安装任务（来源校验 + worker 执行）
    path(
        "extension-installs",
        views.AgentExtensionInstallsAPIView.as_view(),
        name="agent-extension-installs",
    ),
    path(
        "extension-installs/<str:job_id>",
        views.AgentExtensionInstallDetailAPIView.as_view(),
        name="agent-extension-install-detail",
    ),
    # MCP 连接
    path("mcp/servers/<str:server_id>/discovery", views.AgentMcpDiscoveryAPIView.as_view(), name="agent-mcp-discovery"),
    path("mcp/servers", views.AgentMcpServersAPIView.as_view(), name="agent-mcp-servers"),
    path(
        "mcp/servers/<str:server_id>",
        views.AgentMcpServerDetailAPIView.as_view(),
        name="agent-mcp-server-detail",
    ),
    path("mcp/tools", views.AgentMcpToolsAPIView.as_view(), name="agent-mcp-tools"),
    # 队列 / 审计 / 用量
    path("queue/status", views.AgentQueueStatusAPIView.as_view(), name="agent-queue-status"),
    path("audits", views.AgentAuditsAPIView.as_view(), name="agent-audits"),
    path("usage/activities", views.AgentActivitiesAPIView.as_view(), name="agent-activities"),
    path(
        "usage/activities/<str:activity_id>",
        views.AgentActivityDetailAPIView.as_view(),
        name="agent-activity-detail",
    ),
    # 审计正文（按需读取）：动宾路径挂在 activities 详情下，避免与列表混淆。
    path(
        "usage/activities/<str:activity_id>/body",
        views.AgentAuditBodyAPIView.as_view(),
        name="agent-activity-body",
    ),
    path("usage/summary", views.AgentUsageSummaryAPIView.as_view(), name="agent-usage-summary"),
    # 工具卡元数据
    path("tool-cards", views.AgentToolCardsAPIView.as_view(), name="agent-tool-cards"),
    # LLM 供应商（宿主级共享配置，被 Agent 与其它 LLM 调用方共用）
    path("providers", views.AgentProvidersAPIView.as_view(), name="agent-providers"),
    path("model-grants", views.AgentModelGrantsAPIView.as_view(), name="agent-model-grants"),
    path("model-grants/<str:grant_id>", views.AgentModelGrantDetailAPIView.as_view(), name="agent-model-grant-detail"),
    path(
        # 固定路径必须排在 <provider_id> 之前，否则会被详情路由吞掉（405）
        "providers/test-config",
        views.AgentProviderTestConfigAPIView.as_view(),
        name="agent-provider-test-config",
    ),
    path(
        "providers/<str:provider_id>",
        views.AgentProviderDetailAPIView.as_view(),
        name="agent-provider-detail",
    ),
    path(
        "providers/<str:provider_id>/test",
        views.AgentProviderTestAPIView.as_view(),
        name="agent-provider-test",
    ),
]
