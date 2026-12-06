"""审批工作流 URL 路由。

路由前缀: /api/approval/
"""
from django.urls import path

from src.apps.core.approval import views


urlpatterns = [
    path("requests", views.list_requests, name="approval-list"),
    path("requests/pending", views.pending_requests, name="approval-pending"),
    path("requests/<str:request_id>", views.get_request, name="approval-detail"),
    path("requests/<str:request_id>/approve", views.approve_request, name="approval-approve"),
    path("requests/<str:request_id>/reject", views.reject_request, name="approval-reject"),
]