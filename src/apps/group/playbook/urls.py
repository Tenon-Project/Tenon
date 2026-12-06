"""Playbook模块URL路由。"""
from django.urls import path

from src.apps.group.playbook import views

urlpatterns = [
    # 命令模板
    path('templates/', views.TemplateListCreateAPIView.as_view(), name='playbook-template-list-create'),
    path('templates/<str:template_uuid>', views.TemplateDetailAPIView.as_view(), name='playbook-template-detail'),
    # Playbook
    path('', views.PlaybookListCreateAPIView.as_view(), name='playbook-list-create'),
    path('<str:playbook_uuid>', views.PlaybookDetailAPIView.as_view(), name='playbook-detail'),
    path('<str:playbook_uuid>/run', views.PlaybookRunAPIView.as_view(), name='playbook-run'),
    # 运行记录
    path('runs/', views.PlaybookRunListAPIView.as_view(), name='playbook-run-list'),
    path('runs/<str:run_uuid>', views.PlaybookRunDetailAPIView.as_view(), name='playbook-run-detail'),
]
