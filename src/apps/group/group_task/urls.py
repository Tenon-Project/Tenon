"""集群定时任务模块的 URL 路由表。"""

from django.urls import path
from src.apps.group.group_task import views

urlpatterns = [
    path('', views.GroupTaskListCreateAPIView.as_view(), name='group-task-list-create'),
    path('names', views.GroupTaskNamesAPIView.as_view(), name='group-task-names'),
    path('nodes', views.GroupTaskNodesAPIView.as_view(), name='group-task-nodes'),
    path('results', views.GroupTaskResultsAPIView.as_view(), name='group-task-results'),
    path('results/detail', views.GroupTaskResultDetailAPIView.as_view(), name='group-task-result-detail'),
    path('command-legal', views.GroupTaskCommandLegalAPIView.as_view(), name='group-task-command-legal'),
    path('<str:task_uuid>', views.GroupTaskDetailAPIView.as_view(), name='group-task-detail'),
    path('<str:task_uuid>/detail', views.GroupTaskDetailedAPIView.as_view(), name='group-task-detailed'),
    path('<str:task_uuid>/enable', views.GroupTaskEnableAPIView.as_view(), name='group-task-enable'),
    path('<str:task_uuid>/trend', views.GroupTaskTrendAPIView.as_view(), name='group-task-trend'),
    path('<str:task_uuid>/dependencies', views.TaskDependencyAPIView.as_view(), name='group-task-dependencies'),
    path('<str:task_uuid>/dag', views.TaskDAGAPIView.as_view(), name='group-task-dag'),
    path('batches/<str:batch_id>/diff', views.GroupTaskBatchDiffAPIView.as_view(), name='group-task-batch-diff'),
]
