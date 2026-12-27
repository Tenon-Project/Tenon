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
    """获取权限目录的 API 视图。"""

    def get(self, request):
        """返回启用中的权限目录。

        Args:
            request: DRF 请求对象。

        Returns:
            包含权限目录条目的 API 响应。
        """
        return permission.get_permission_catalog(request)


class PermissionContextsAPIView(SerializerAPIView):
    """列出已注册权限上下文的 API 视图。"""

    def get(self, request):
        """返回全部已注册的内置与插件权限上下文。

        Args:
            request: DRF 请求对象。

        Returns:
            包含上下文规范列表的 API 响应。
        """
        return permission.get_permission_contexts(request)


class PermissionPresetListAPIView(SerializerAPIView):
    """列出权限组预设模板的 API 视图。"""

    def get(self, request):
        """返回聚合后的核心与插件权限预设模板。

        Args:
            request: DRF 请求对象。

        Returns:
            包含权限预设定义的 API 响应。
        """
        return permission.get_permission_presets(request)


class PermissionGroupListCreateAPIView(SerializerAPIView):
    """权限组列表查询与创建的 API 视图。"""

    query_serializer_classes = {"get": PermissionGroupListQuerySerializer}
    request_serializer_classes = {"post": GroupCreateSerializer}

    def get(self, request):
        """按筛选条件分页列出权限组。

        Args:
            request: DRF 请求对象。

        Returns:
            包含权限组摘要分页数据的 API 响应。
        """
        return permission.list_groups(request)

    def post(self, request):
        """创建新的权限组。

        Args:
            request: DRF 请求对象。

        Returns:
            包含新创建权限组详情的 API 响应。
        """
        return permission.create_group_api(request)


class PermissionGroupDetailAPIView(SerializerAPIView):
    """单个权限组详情、更新与删除的 API 视图。"""

    request_serializer_classes = {
        "patch": GroupUpdateSerializer,
        "put": GroupUpdateSerializer,
        "delete": GroupDeleteSerializer,
    }

    def get(self, request, group_id):
        """获取指定权限组详情。

        Args:
            request: DRF 请求对象。
            group_id: 目标权限组 ID。

        Returns:
            包含权限组详情及生效权限的 API 响应。
        """
        return permission.get_group_detail_api(request, group_id=group_id)

    def patch(self, request, group_id):
        """原子部分更新指定权限组。

        Args:
            request: DRF 请求对象。
            group_id: 目标权限组 ID。

        Returns:
            包含更新后权限组详情的 API 响应。
        """
        return permission.update_group_api(request, group_id=group_id)

    def put(self, request, group_id):
        """原子更新指定权限组。

        Args:
            request: DRF 请求对象。
            group_id: 目标权限组 ID。

        Returns:
            包含更新后权限组详情的 API 响应。
        """
        return permission.update_group_api(request, group_id=group_id)

    def delete(self, request, group_id):
        """校验 OTP 后删除指定权限组。

        Args:
            request: DRF 请求对象。
            group_id: 目标权限组 ID。

        Returns:
            删除结果或错误信息的 API 响应。
        """
        return permission.delete_group_api(request, group_id=group_id)


class PermissionGroupNodesAPIView(SerializerAPIView):
    """更新权限组节点的 API 视图。"""

    request_serializer_classes = {"put": GroupNodesPatchSerializer}

    def put(self, request, group_id):
        """替换或增量更新指定权限组的节点。

        Args:
            request: DRF 请求对象。
            group_id: 目标权限组 ID。

        Returns:
            包含更新后权限组详情的 API 响应。
        """
        return permission.update_group_nodes_api(request, group_id=group_id)


class PermissionGroupParentsAPIView(SerializerAPIView):
    """更新权限组父级继承关系的 API 视图。"""

    request_serializer_classes = {"put": GroupParentsUpdateSerializer}

    def put(self, request, group_id):
        """替换指定权限组的父级继承关系。

        Args:
            request: DRF 请求对象。
            group_id: 目标权限组 ID。

        Returns:
            包含更新后权限组详情的 API 响应。
        """
        return permission.update_group_parents_api(request, group_id=group_id)


class PermissionGroupGraphAPIView(SerializerAPIView):
    """获取权限组继承拓扑图的 API 视图。"""

    def get(self, request):
        """返回权限组继承 DAG 的节点与边。

        Args:
            request: DRF 请求对象。

        Returns:
            包含拓扑图节点与继承边的 API 响应。
        """
        return permission.get_groups_graph_api(request)


class UserPermissionDetailAPIView(SerializerAPIView):
    """查询与原子更新用户权限的 API 视图。"""

    request_serializer_classes = {"put": UserBundleUpdateSerializer}

    def get(self, request, user_id):
        """获取用户的权限组成员、直授节点与生效权限。

        Args:
            request: DRF 请求对象。
            user_id: 目标用户 ID。

        Returns:
            包含用户权限详情的 API 响应。
        """
        return permission.get_user_permissions_api(request, user_id=user_id)

    def put(self, request, user_id):
        """原子更新用户的权限组成员关系和/或直授节点。

        Args:
            request: DRF 请求对象。
            user_id: 目标用户 ID。

        Returns:
            包含更新后用户权限详情的 API 响应。
        """
        return permission.update_user_bundle_api(request, user_id=user_id)


class UserPermissionGroupsAPIView(SerializerAPIView):
    """替换用户权限组成员关系的 API 视图。"""

    request_serializer_classes = {"put": UserGroupsUpdateSerializer}

    def put(self, request, user_id):
        """替换指定用户所属的权限组列表。

        Args:
            request: DRF 请求对象。
            user_id: 目标用户 ID。

        Returns:
            包含更新后用户权限详情的 API 响应。
        """
        return permission.update_user_groups_api(request, user_id=user_id)


class UserPermissionNodesAPIView(SerializerAPIView):
    """更新用户直授权限节点的 API 视图。"""

    request_serializer_classes = {"put": UserNodesPatchSerializer}

    def put(self, request, user_id):
        """替换或增量更新指定用户的直授权限节点。

        Args:
            request: DRF 请求对象。
            user_id: 目标用户 ID。

        Returns:
            包含更新后用户权限详情的 API 响应。
        """
        return permission.update_user_nodes_api(request, user_id=user_id)


class PermissionCheckAPIView(SerializerAPIView):
    """检查用户生效权限及溯源信息的 API 视图。"""

    request_serializer_classes = {"post": PermissionCheckSerializer}

    def post(self, request):
        """执行权限裁决并返回命中溯源信息。

        Args:
            request: DRF 请求对象。

        Returns:
            包含权限裁决结果与规则溯源链的 API 响应。
        """
        return permission.check_permission_api(request)


class PermissionTrackListCreateAPIView(SerializerAPIView):
    """晋升轨道列表查询与创建的 API 视图。"""

    request_serializer_classes = {"post": TrackCreateSerializer}

    def get(self, request):
        """列出全部权限晋升轨道。

        Args:
            request: DRF 请求对象。

        Returns:
            包含轨道列表及有序步骤的 API 响应。
        """
        return permission.list_tracks_api(request)

    def post(self, request):
        """创建新的权限晋升轨道。

        Args:
            request: DRF 请求对象。

        Returns:
            包含新建轨道详情的 API 响应。
        """
        return permission.create_track_api(request)


class PermissionTrackDetailAPIView(SerializerAPIView):
    """更新与删除晋升轨道的 API 视图。"""

    request_serializer_classes = {"put": TrackUpdateSerializer, "patch": TrackUpdateSerializer}

    def put(self, request, track_id):
        """更新指定晋升轨道。

        Args:
            request: DRF 请求对象。
            track_id: 目标晋升轨道 ID。

        Returns:
            包含更新后轨道详情的 API 响应。
        """
        return permission.update_track_api(request, track_id=track_id)

    def patch(self, request, track_id):
        """部分更新指定晋升轨道。

        Args:
            request: DRF 请求对象。
            track_id: 目标晋升轨道 ID。

        Returns:
            包含更新后轨道详情的 API 响应。
        """
        return permission.update_track_api(request, track_id=track_id)

    def delete(self, request, track_id):
        """删除非内置晋升轨道。

        Args:
            request: DRF 请求对象。
            track_id: 目标晋升轨道 ID。

        Returns:
            删除结果或错误信息的 API 响应。
        """
        return permission.delete_track_api(request, track_id=track_id)


class PermissionTrackPromoteAPIView(SerializerAPIView):
    """沿轨道晋升用户的 API 视图。"""

    request_serializer_classes = {"post": TrackMoveUserSerializer}

    def post(self, request, track_id):
        """将用户晋升到指定轨道的下一个权限组。

        Args:
            request: DRF 请求对象。
            track_id: 目标晋升轨道 ID。

        Returns:
            包含变更结果的 API 响应。
        """
        return permission.promote_user_api(request, track_id=track_id)


class PermissionTrackDemoteAPIView(SerializerAPIView):
    """沿轨道降级用户的 API 视图。"""

    request_serializer_classes = {"post": TrackMoveUserSerializer}

    def post(self, request, track_id):
        """将用户降级到指定轨道的上一个权限组。

        Args:
            request: DRF 请求对象。
            track_id: 目标晋升轨道 ID。

        Returns:
            包含变更结果的 API 响应。
        """
        return permission.demote_user_api(request, track_id=track_id)
