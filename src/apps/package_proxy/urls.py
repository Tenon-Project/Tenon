"""pip 中央代理路由表（T12 管理 API）。

前缀由 manifest 声明为 ``api/package-proxy/``；聚合经
``Tenon/urls.py`` 的 ``urlpatterns_from_manifests()``。
"""

from django.urls import path

from src.apps.package_proxy.api import gateway_bridge, views

urlpatterns = [
    path("match", views.MatchView.as_view(), name="package-proxy-match"),
    path("artifacts", views.ArtifactsView.as_view(), name="package-proxy-artifacts"),
    path("groups", views.GroupsView.as_view(), name="package-proxy-groups"),
    path("groups/<str:group_id>", views.GroupDetailView.as_view(), name="package-proxy-group-detail"),
    path("groups/<str:group_id>/mirrors", views.MirrorsView.as_view(), name="package-proxy-mirrors"),
    path("rules", views.RulesView.as_view(), name="package-proxy-rules"),
    path("origins", views.OriginsView.as_view(), name="package-proxy-origins"),
    path("policy", views.PolicyView.as_view(), name="package-proxy-policy"),
    path("preheats", views.PreheatsView.as_view(), name="package-proxy-preheats"),
    path("preheats/<str:job_id>", views.PreheatDetailView.as_view(), name="package-proxy-preheat-detail"),
    path("artifacts/<str:artifact_id>/locks", views.LocksView.as_view(), name="package-proxy-locks"),
    path("cleanup", views.CleanupView.as_view(), name="package-proxy-cleanup"),
    path("usage", views.UsageView.as_view(), name="package-proxy-usage"),
    # 网关内部桥（X-Tenon-Gateway-Secret 鉴权，不走 JWT）：
    # AuthMiddleware 以 INTERNAL_HMAC_PATHS 豁免，视图自行校验密钥
    path(
        "internal/authorize",
        gateway_bridge.GatewayInternalAuthorize.as_view(),
        name="package-proxy-bridge-authorize",
    ),
    path(
        "internal/project-files",
        gateway_bridge.GatewayInternalProjectFiles.as_view(),
        name="package-proxy-bridge-project-files",
    ),
    path(
        "internal/resolve-file",
        gateway_bridge.GatewayInternalResolveFile.as_view(),
        name="package-proxy-bridge-resolve-file",
    ),
]
