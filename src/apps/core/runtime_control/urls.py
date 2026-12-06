from django.urls import path

from .views import runtime_event, runtime_host_heartbeat


urlpatterns = [
    path("events", runtime_event, name="runtime-event"),
    path(
        "hosts/heartbeat",
        runtime_host_heartbeat,
        name="runtime-host-heartbeat",
    ),
]
