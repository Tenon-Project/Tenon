"""审计模块 URL 路由：审计事件、注册表、导出与终端会话审计接口。"""
from django.urls import path
from src.apps.audit import views
from src.apps.node_manager import views as node_views
from src.apps.node_manager.services.terminal_audit_live import TerminalAuditLiveTicketAPIView,TerminalAuditLiveSSEView

urlpatterns = [
    path('events', views.AuditEventsAPIView.as_view(), name='audit-events'),
    path('events/<str:event_id>', views.AuditEventsAPIView.as_view(), name='audit-event-detail'),
    path('registry', views.AuditRegistryAPIView.as_view(), name='audit-registry'),
    path('registry/', views.AuditRegistryAPIView.as_view(), name='audit-registry-slash'),
    path('operations', views.AuditOperationsAPIView.as_view(), name='audit-operations'),
    path('access', views.AuditAccessAPIView.as_view(), name='audit-access'),
    path('file-changes', views.AuditFileChangesAPIView.as_view(), name='audit-file-changes'),
    path('system', views.AuditSystemAPIView.as_view(), name='audit-system'),
    path('user-sessions', views.AuditUserSessionsAPIView.as_view(), name='audit-user-sessions'),
    path('node-sessions', views.AuditNodeSessionsAPIView.as_view(), name='audit-node-sessions'),
    path('export', views.AuditExportAPIView.as_view(), name='audit-export'),
    path('export/', views.AuditExportAPIView.as_view(), name='audit-export-slash'),
    path('terminal-records/live/ticket', TerminalAuditLiveTicketAPIView.as_view(), name='audit-terminal-live-ticket'),
    path('terminal-records/live/sse', TerminalAuditLiveSSEView.as_view(), name='audit-terminal-live-sse'),
    path('terminal-records/nodes', node_views.TerminalRecordNodesAPIView.as_view(), name='audit-terminal-nodes'),
    path('terminal-records/users', node_views.TerminalRecordUsersAPIView.as_view(), name='audit-terminal-users'),
    path('terminal-records/sessions', node_views.TerminalRecordSessionsAPIView.as_view(), name='audit-terminal-sessions'),
    path('terminal-records/download', node_views.TerminalRecordDownloadAPIView.as_view(), name='audit-terminal-download'),
    path('terminal-records/<str:session_uuid>/cast', node_views.TerminalSessionCastAPIView.as_view(), name='audit-terminal-session-cast'),
    path('terminal-records/<str:session_uuid>/commands', node_views.TerminalSessionCommandsAPIView.as_view(), name='audit-terminal-session-commands'),
    path('terminal-records/<str:session_uuid>/analysis', node_views.TerminalSessionAnalysisAPIView.as_view(), name='audit-terminal-session-analysis'),
    path('terminal-records/<str:session_uuid>/analyze', node_views.TerminalSessionAnalyzeAPIView.as_view(), name='audit-terminal-session-analyze'),
    path('terminal-records/<str:session_uuid>/ask', node_views.TerminalSessionAskAPIView.as_view(), name='audit-terminal-session-ask'),
]
