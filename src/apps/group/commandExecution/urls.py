"""集群命令执行模块的 URL 路由表。"""

from django.urls import path
from src.apps.group.commandExecution import views

urlpatterns = [
    path('', views.ExecuteListCreateAPIView.as_view(), name='execute-list-create'),
    # 集群动作 API 必须放在 <str:task_uuid> 前，避免 actions 被当作任务 UUID 匹配。
    path('actions', views.ClusterActionsListAPIView.as_view(), name='cluster-actions-list'),
    path('actions/<str:action_id>/execute', views.ClusterActionExecuteAPIView.as_view(), name='cluster-action-execute'),
    path('<str:task_uuid>', views.ExecuteDetailAPIView.as_view(), name='execute-detail'),
    path('<str:task_uuid>/results', views.ExecuteNodeResultsAPIView.as_view(), name='execute-node-results'),
    path('<str:task_uuid>/result', views.ExecuteResultAPIView.as_view(), name='execute-result'),
    path('<str:task_uuid>/download', views.ExecuteDownloadAPIView.as_view(), name='execute-download'),
    path('<str:task_uuid>/abort', views.ExecuteAbortAPIView.as_view(), name='execute-abort'),
    path('<str:task_uuid>/progress', views.ExecuteProgressAPIView.as_view(), name='execute-progress'),
    path('<str:task_uuid>/retry-failed', views.ExecuteRetryFailedAPIView.as_view(), name='execute-retry-failed'),
    path('<str:task_uuid>/stream', views.ExecuteStreamAPIView.as_view(), name='execute-stream'),
]
