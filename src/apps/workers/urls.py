from django.urls import path

from src.apps.workers import api

urlpatterns = [
    path("stats/", api.WorkerStatsAPIView.as_view(), name="worker-stats"),
    path("dlq/", api.WorkerDLQListAPIView.as_view(), name="worker-dlq-list"),
    path("dlq/<str:task_id>/", api.WorkerDLQDetailAPIView.as_view(), name="worker-dlq-detail"),
    path("dlq/<str:task_id>/retry/", api.WorkerDLQRetryAPIView.as_view(), name="worker-dlq-retry"),
    path("dlq/<str:task_id>/ack/", api.WorkerDLQAckAPIView.as_view(), name="worker-dlq-ack"),
]
