"""权限管理模块 URL 路由：权限目录、权限组、资源授权与权限轨迹接口。"""
from django.urls import path
from src.apps.permission_manager import views
from src.apps.permission_manager.api import resource_grants

urlpatterns = [
    path("catalog", views.PermissionCatalogAPIView.as_view(), name="permission-catalog"),
    path("contexts", views.PermissionContextsAPIView.as_view(), name="permission-contexts"),
    path("presets", views.PermissionPresetListAPIView.as_view(), name="permission-presets"),
    path("resource-grants", resource_grants.ResourceGrantListCreateAPIView.as_view(), name="permission-resource-grants"),
    path("resource-grants/simulate", resource_grants.ResourceGrantSimulateAPIView.as_view(), name="permission-resource-grants-simulate"),
    path("resource-grants/<uuid:grant_id>", resource_grants.ResourceGrantDetailAPIView.as_view(), name="permission-resource-grant-detail"),
    path("resource-role-templates", resource_grants.ResourceRoleTemplateListCreateAPIView.as_view(), name="permission-resource-role-templates"),
    path("resource-role-templates/<str:key>", resource_grants.ResourceRoleTemplateDetailAPIView.as_view(), name="permission-resource-role-template-detail"),
    path("resource-scopes/catalog", resource_grants.ResourceScopeCatalogAPIView.as_view(), name="permission-resource-scope-catalog"),
    path("groups", views.PermissionGroupListCreateAPIView.as_view(), name="permission-groups"),
    path("groups/graph", views.PermissionGroupGraphAPIView.as_view(), name="permission-groups-graph"),
    path("groups/<int:group_id>", views.PermissionGroupDetailAPIView.as_view(), name="permission-group-detail"),
    path("groups/<int:group_id>/nodes", views.PermissionGroupNodesAPIView.as_view(), name="permission-group-nodes"),
    path("groups/<int:group_id>/parents", views.PermissionGroupParentsAPIView.as_view(), name="permission-group-parents"),
    path("users/<int:user_id>", views.UserPermissionDetailAPIView.as_view(), name="permission-user-detail"),
    path("users/<int:user_id>/groups", views.UserPermissionGroupsAPIView.as_view(), name="permission-user-groups"),
    path("users/<int:user_id>/nodes", views.UserPermissionNodesAPIView.as_view(), name="permission-user-nodes"),
    path("check", views.PermissionCheckAPIView.as_view(), name="permission-check"),
    path("tracks", views.PermissionTrackListCreateAPIView.as_view(), name="permission-tracks"),
    path("tracks/<int:track_id>", views.PermissionTrackDetailAPIView.as_view(), name="permission-track-detail"),
    path("tracks/<int:track_id>/promote", views.PermissionTrackPromoteAPIView.as_view(), name="permission-track-promote"),
    path("tracks/<int:track_id>/demote", views.PermissionTrackDemoteAPIView.as_view(), name="permission-track-demote"),
]
