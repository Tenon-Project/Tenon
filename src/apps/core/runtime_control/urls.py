"""通用 Runtime 控制面的 URL 路由（事件流与主机心跳）。"""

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
