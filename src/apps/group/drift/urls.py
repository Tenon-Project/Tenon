"""配置漂移检测 URL 路由。"""
from django.urls import path

from src.apps.group.drift import views

urlpatterns = [
    # 配置管理
    path('profiles/', views.ProfileListCreateAPIView.as_view(), name='drift-profile-list-create'),
    path('profiles/orphaned/', views.OrphanedProfileListView.as_view(), name='drift-profile-orphaned'),
    path('profiles/<str:profile_uuid>/', views.ProfileDetailAPIView.as_view(), name='drift-profile-detail'),

    # 探针管理
    path('profiles/<str:profile_uuid>/probes/', views.ProbeListCreateAPIView.as_view(), name='drift-probe-list-create'),
    path('probes/<str:probe_uuid>/', views.ProbeDetailAPIView.as_view(), name='drift-probe-detail'),

    # 基线
    path('baseline/request/', views.BaselineRequestAPIView.as_view(), name='drift-baseline-request'),

    # 运行
    path('runs/', views.RunListAPIView.as_view(), name='drift-run-list'),
    path('runs/trigger/', views.RunTriggerAPIView.as_view(), name='drift-run-trigger'),
    path('runs/<str:run_uuid>/', views.RunDetailAPIView.as_view(), name='drift-run-detail'),

    # 发现
    path('findings/', views.FindingListAPIView.as_view(), name='drift-finding-list'),
]
