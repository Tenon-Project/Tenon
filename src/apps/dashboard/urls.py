"""仪表盘 URL 路由：SSE 数据流、配置管理与统计概览接口。"""

from django.urls import path
from src.apps.dashboard import views
from src.apps.dashboard.event_stream import DashboardStreamSSEView

urlpatterns = [
    path('stream', DashboardStreamSSEView.as_view(), name='dashboard-stream-sse'),
    path('configs', views.DashboardConfigsAPIView.as_view(), name='dashboard-configs'),
    path('configs/<int:config_id>', views.DashboardConfigDetailAPIView.as_view(), name='dashboard-config-detail'),
    path('configs/<int:config_id>/activate', views.DashboardConfigActivateAPIView.as_view(), name='dashboard-config-activate'),
    path('configs/<int:config_id>/data', views.DashboardConfigDataAPIView.as_view(), name='dashboard-config-data'),
    path('data', views.DashboardConfigDataAPIView.as_view(), name='dashboard-active-config-data'),
    path('overview', views.DashboardOverviewAPIView.as_view(), name='dashboard-overview'),
    path('nodes', views.DashboardNodesAPIView.as_view(), name='dashboard-nodes'),
    path('statistics', views.DashboardStatisticsAPIView.as_view(), name='dashboard-statistics'),
    path('quick-stats', views.DashboardQuickStatsAPIView.as_view(), name='dashboard-quick-stats'),
    path('tasks', views.DashboardTasksAPIView.as_view(), name='dashboard-tasks'),
]
