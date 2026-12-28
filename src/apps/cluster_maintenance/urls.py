"""集群维护模块的 URL 路由表：维护运行列表、详情、时间线、SSE 流、取消与批次手动释放接口。"""

from django.urls import path
from src.apps.cluster_maintenance import views
from src.apps.cluster_maintenance.event_stream import ClusterMaintenanceRunStreamSSEView

urlpatterns = [
    path('', views.RunListCreateAPIView.as_view(), name='cluster-maintenance-runs'),
    path('<uuid:run_id>/', views.RunDetailAPIView.as_view(), name='cluster-maintenance-run-detail'),
    path('<uuid:run_id>/timeline/', views.RunTimelineAPIView.as_view(), name='cluster-maintenance-run-timeline'),
    path('<uuid:run_id>/stream/sse', ClusterMaintenanceRunStreamSSEView.as_view(), name='cluster-maintenance-run-stream'),
    path('<uuid:run_id>/cancel/', views.RunCancelAPIView.as_view(), name='cluster-maintenance-run-cancel'),
    path('<uuid:run_id>/batches/<uuid:batch_id>/manual-release/', views.BatchManualReleaseAPIView.as_view(), name='cluster-maintenance-batch-manual-release'),
]
