"""集群文件分发模块的 URL 路由表。"""

from django.urls import path
from src.apps.group.file_send import views

urlpatterns = [
    path('upload/presign', views.FileUploadPresignAPIView.as_view(), name='file-upload-presign'),
    path('upload/complete', views.FileUploadCompleteAPIView.as_view(), name='file-upload-complete'),
    path('tasks', views.FileTasksAPIView.as_view(), name='file-tasks'),
    path('tasks/<str:task_id>', views.FileTaskDetailAPIView.as_view(), name='file-task-detail'),
    path('tasks/<str:task_id>/retry-failed', views.FileTaskRetryFailedAPIView.as_view(), name='file-task-retry-failed'),
    path('tasks/<str:task_id>/progress', views.FileTaskProgressSSEView.as_view(), name='file-task-progress'),
    path('tasks-v2', views.FileTasksV2APIView.as_view(), name='file-tasks-v2'),
    path('tasks-v2/<str:task_id>', views.FileTaskDetailV2APIView.as_view(), name='file-task-detail-v2'),
    path('tasks-v2/<str:task_id>/retry-failed', views.FileTaskRetryFailedV2APIView.as_view(), name='file-task-retry-failed-v2'),
    path('tasks-v2/<str:task_id>/progress', views.FileTaskProgressV2SSEView.as_view(), name='file-task-progress-v2'),
    path('download', views.FileDownloadAPIView.as_view(), name='file-download'),
    path('node/download', views.FileDownloadAPIView.as_view(), name='node-file-download'),
]
