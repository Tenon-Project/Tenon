"""系统软件源管理路由。"""
from django.urls import path
from .views import GroupsView, PresetsView
from .bridge import GatewayEndpoint
from . import admin_api as admin
urlpatterns = [
    path("usage",admin.Usage.as_view()),
    path("nodes",admin.Nodes.as_view()),
    path("nodes/<uuid:uid>/binding",admin.NodeActions.as_view()),
    path("nodes/<uuid:uid>/advisories",admin.Advisory.as_view()),
    path("repositories",admin.Repositories.as_view()),
    path("repositories/<uuid:repo>",admin.RepoConfig.as_view()),
    path("repositories/<uuid:repo>/mirrors",admin.Mirrors.as_view()),
    path("repositories/<uuid:repo>/uploads",admin.Uploads.as_view()),
    path("uploads/<uuid:uid>",admin.Upload.as_view()),
    path("uploads/<uuid:uid>/parts/<int:position>",admin.Upload.as_view()),
    path("groups/configure",admin.GroupOptions.as_view()),
    path("groups/<uuid:group>/rules",admin.Rules.as_view()),
    path("groups/<uuid:group>/freeze",admin.Freeze.as_view()),
    path("artifacts",admin.Artifacts.as_view()),
    path("artifacts/<uuid:artifact>/lock",admin.Lock.as_view()),
    path("preheats",admin.Preheats.as_view()),
    path("preheats/<uuid:uid>/cancel",admin.PreheatCancel.as_view()),
    path("cleanup",admin.Clean.as_view()),
    path("internal/authorize", GatewayEndpoint.as_view(), {"decision":"authorize"}, name="osrepo-bridge-authorize"),
    path("internal/resolve-path", GatewayEndpoint.as_view(), {"decision":"resolve"}, name="osrepo-bridge-resolve"),
    path("groups", GroupsView.as_view(), name="osrepo-groups"),
    path("presets", PresetsView.as_view(), name="osrepo-presets"),
]
