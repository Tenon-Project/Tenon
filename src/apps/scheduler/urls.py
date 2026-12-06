from django.urls import path

from src.apps.scheduler import api

urlpatterns = [
    path("overview/", api.SchedulerOverviewAPIView.as_view(), name="scheduler-overview"),
]
