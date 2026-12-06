"""LP 权限管理 DRF APIView 入口。"""
from __future__ import annotations

from src.apps.permission_manager.api import permission
from src.apps.permission_manager.serializers import (
    GroupCreateSerializer,
    GroupDeleteSerializer,
    GroupNodesPatchSerializer,
    GroupParentsUpdateSerializer,
    GroupUpdateSerializer,
    PermissionCheckSerializer,
    PermissionGroupListQuerySerializer,
    TrackCreateSerializer,
    TrackMoveUserSerializer,
    TrackUpdateSerializer,
    UserBundleUpdateSerializer,
    UserGroupsUpdateSerializer,
    UserNodesPatchSerializer,
)
from src.util.drf_views import SerializerAPIView


class PermissionCatalogAPIView(SerializerAPIView):
    def get(self, request):
        return permission.get_permission_catalog(request)


class PermissionContextsAPIView(SerializerAPIView):
    def get(self, request):
        return permission.get_permission_contexts(request)


class PermissionPresetListAPIView(SerializerAPIView):
    def get(self, request):
        return permission.get_permission_presets(request)


class PermissionGroupListCreateAPIView(SerializerAPIView):
    query_serializer_classes = {"get": PermissionGroupListQuerySerializer}
    request_serializer_classes = {"post": GroupCreateSerializer}

    def get(self, request):
        return permission.list_groups(request)

    def post(self, request):
        return permission.create_group_api(request)


class PermissionGroupDetailAPIView(SerializerAPIView):
    request_serializer_classes = {
        "patch": GroupUpdateSerializer,
        "put": GroupUpdateSerializer,
        "delete": GroupDeleteSerializer,
    }

    def get(self, request, group_id):
        return permission.get_group_detail_api(request, group_id=group_id)

    def patch(self, request, group_id):
        return permission.update_group_api(request, group_id=group_id)

    def put(self, request, group_id):
        return permission.update_group_api(request, group_id=group_id)

    def delete(self, request, group_id):
        return permission.delete_group_api(request, group_id=group_id)


class PermissionGroupNodesAPIView(SerializerAPIView):
    request_serializer_classes = {"put": GroupNodesPatchSerializer}

    def put(self, request, group_id):
        return permission.update_group_nodes_api(request, group_id=group_id)


class PermissionGroupParentsAPIView(SerializerAPIView):
    request_serializer_classes = {"put": GroupParentsUpdateSerializer}

    def put(self, request, group_id):
        return permission.update_group_parents_api(request, group_id=group_id)


class PermissionGroupGraphAPIView(SerializerAPIView):
    def get(self, request):
        return permission.get_groups_graph_api(request)


class UserPermissionDetailAPIView(SerializerAPIView):
    request_serializer_classes = {"put": UserBundleUpdateSerializer}

    def get(self, request, user_id):
        return permission.get_user_permissions_api(request, user_id=user_id)

    def put(self, request, user_id):
        return permission.update_user_bundle_api(request, user_id=user_id)


class UserPermissionGroupsAPIView(SerializerAPIView):
    request_serializer_classes = {"put": UserGroupsUpdateSerializer}

    def put(self, request, user_id):
        return permission.update_user_groups_api(request, user_id=user_id)


class UserPermissionNodesAPIView(SerializerAPIView):
    request_serializer_classes = {"put": UserNodesPatchSerializer}

    def put(self, request, user_id):
        return permission.update_user_nodes_api(request, user_id=user_id)


class PermissionCheckAPIView(SerializerAPIView):
    request_serializer_classes = {"post": PermissionCheckSerializer}

    def post(self, request):
        return permission.check_permission_api(request)


class PermissionTrackListCreateAPIView(SerializerAPIView):
    request_serializer_classes = {"post": TrackCreateSerializer}

    def get(self, request):
        return permission.list_tracks_api(request)

    def post(self, request):
        return permission.create_track_api(request)


class PermissionTrackDetailAPIView(SerializerAPIView):
    request_serializer_classes = {"put": TrackUpdateSerializer, "patch": TrackUpdateSerializer}

    def put(self, request, track_id):
        return permission.update_track_api(request, track_id=track_id)

    def patch(self, request, track_id):
        return permission.update_track_api(request, track_id=track_id)

    def delete(self, request, track_id):
        return permission.delete_track_api(request, track_id=track_id)


class PermissionTrackPromoteAPIView(SerializerAPIView):
    request_serializer_classes = {"post": TrackMoveUserSerializer}

    def post(self, request, track_id):
        return permission.promote_user_api(request, track_id=track_id)


class PermissionTrackDemoteAPIView(SerializerAPIView):
    request_serializer_classes = {"post": TrackMoveUserSerializer}

    def post(self, request, track_id):
        return permission.demote_user_api(request, track_id=track_id)
