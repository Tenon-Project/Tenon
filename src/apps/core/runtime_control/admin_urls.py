"""Runtime 控制面管理端 URL 路由：主机注册、状态管理与资源池管理端点。"""
from django.urls import path

from .admin_views import (
    create_runtime_host,
    create_runtime_pool,
    drain_runtime_host,
    drain_runtime_pool,
    enroll_runtime_host,
    execute_host_force_release,
    get_runtime_host,
    get_runtime_pool,
    list_runtime_hosts,
    list_runtime_placement_targets,
    list_runtime_ready_images,
    list_runtime_pools,
    issue_runtime_host_enrollment,
    request_host_force_release,
    revoke_runtime_host,
    update_runtime_host,
    update_runtime_pool,
)


urlpatterns = [
    path("enroll", enroll_runtime_host, name="runtime-host-enroll"),
    path(
        "placement-targets",
        list_runtime_placement_targets,
        name="runtime-placement-targets",
    ),
    path(
        "ready-images",
        list_runtime_ready_images,
        name="runtime-ready-images",
    ),
    path("hosts", list_runtime_hosts, name="runtime-host-list"),
    path("hosts/create", create_runtime_host, name="runtime-host-create"),
    path(
        "hosts/<uuid:host_id>",
        get_runtime_host,
        name="runtime-host-detail",
    ),
    path(
        "hosts/<uuid:host_id>/drain",
        drain_runtime_host,
        name="runtime-host-drain",
    ),
    path(
        "hosts/<uuid:host_id>/update",
        update_runtime_host,
        name="runtime-host-update",
    ),
    path(
        "hosts/<uuid:host_id>/enrollment-token",
        issue_runtime_host_enrollment,
        name="runtime-host-enrollment-token",
    ),
    path(
        "hosts/<uuid:host_id>/revoke",
        revoke_runtime_host,
        name="runtime-host-revoke",
    ),
    path(
        "hosts/<uuid:host_id>/force-release",
        request_host_force_release,
        name="runtime-host-force-release-request",
    ),
    path(
        "host-force-releases/<uuid:operation_id>/execute",
        execute_host_force_release,
        name="runtime-host-force-release-execute",
    ),
    path("pools", list_runtime_pools, name="runtime-pool-list"),
    path("pools/create", create_runtime_pool, name="runtime-pool-create"),
    path(
        "pools/<uuid:pool_id>",
        get_runtime_pool,
        name="runtime-pool-detail",
    ),
    path(
        "pools/<uuid:pool_id>/update",
        update_runtime_pool,
        name="runtime-pool-update",
    ),
    path(
        "pools/<uuid:pool_id>/drain",
        drain_runtime_pool,
        name="runtime-pool-drain",
    ),
]
