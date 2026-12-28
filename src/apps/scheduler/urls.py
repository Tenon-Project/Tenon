"""调度器模块 URL 路由：声明调度器概览接口路径。"""

from django.urls import path

from src.apps.scheduler import api

urlpatterns = [
    path("overview/", api.SchedulerOverviewAPIView.as_view(), name="scheduler-overview"),
]
