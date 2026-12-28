"""LP 权限管理 API 序列化器（默认拒绝未知字段）。"""
from __future__ import annotations

from rest_framework import serializers

from src.util.pageUtils import DEFAULT_MAX_PAGE_SIZE


class _StrictSerializer(serializers.Serializer):
    """默认拒绝未知字段的基类序列化器。"""

    def to_internal_value(self, data):
        """反序列化前校验输入中不存在未声明字段。

        Args:
            data: 原始请求载荷。

        Returns:
            反序列化后的内部值字典。

        Raises:
            serializers.ValidationError: 输入包含未在 ``self.fields`` 中声明的键时抛出。
        """
        if isinstance(data, dict):
            unknown = set(data.keys()) - set(self.fields.keys())
            if unknown:
                raise serializers.ValidationError({k: ["不允许的未知字段"] for k in sorted(unknown)})
        return super().to_internal_value(data)


class PermissionGroupListQuerySerializer(_StrictSerializer):
    """权限组列表查询参数序列化器。"""
    page = serializers.IntegerField(required=False, default=1, min_value=1)
    pageSize = serializers.IntegerField(required=False, default=20, min_value=1, max_value=DEFAULT_MAX_PAGE_SIZE)
    search = serializers.CharField(required=False, allow_blank=True, default="")
    status = serializers.ChoiceField(choices=("all", "enabled", "disabled"), required=False, default="all")
    builtin = serializers.ChoiceField(choices=("all", "builtin", "custom"), required=False, default="all")


class PermissionNodeInputSerializer(_StrictSerializer):
    """新增或更新权限节点条目的输入序列化器。"""
    node = serializers.CharField(required=True, max_length=180)
    value = serializers.BooleanField(required=False, default=True)
    contexts = serializers.DictField(child=serializers.CharField(), required=False, default=dict)
    expiresAt = serializers.CharField(required=False, allow_blank=True, allow_null=True, default=None)
    remark = serializers.CharField(required=False, allow_blank=True, default="", max_length=255)


class PermissionNodeRemoveSerializer(_StrictSerializer):
    """标识待删除权限节点条目的输入序列化器。"""
    id = serializers.IntegerField(required=False, allow_null=True)
    node = serializers.CharField(required=False, allow_blank=True, max_length=180)
    contexts = serializers.DictField(child=serializers.CharField(), required=False, default=dict)


class GroupParentEntrySerializer(_StrictSerializer):
    """单条父级继承关系的输入序列化器。"""
    parentId = serializers.IntegerField(required=True, min_value=1)
    contexts = serializers.DictField(child=serializers.CharField(), required=False, default=dict)
    expiresAt = serializers.CharField(required=False, allow_blank=True, allow_null=True, default=None)


class GroupCreateSerializer(_StrictSerializer):
    """创建新权限组的输入序列化器。"""
    name = serializers.CharField(required=True, max_length=120)
    key = serializers.CharField(required=False, allow_blank=True, default="", max_length=120)
    description = serializers.CharField(required=False, allow_blank=True, default="", max_length=500)
    weight = serializers.IntegerField(required=False, default=100, min_value=0, max_value=100000)
    badgeColor = serializers.CharField(required=False, allow_blank=True, default="", max_length=32)
    disable = serializers.BooleanField(required=False, default=False)
    parentIds = serializers.ListField(child=serializers.IntegerField(min_value=1), required=False, default=list)
    parents = GroupParentEntrySerializer(many=True, required=False, allow_null=True, default=None)
    nodes = PermissionNodeInputSerializer(many=True, required=False, default=list)


class GroupUpdateSerializer(_StrictSerializer):
    """权限组原子更新（元数据 / 父级继承 / 权限节点可任选其一或全部）。"""

    name = serializers.CharField(required=False, allow_blank=False, max_length=120)
    description = serializers.CharField(required=False, allow_blank=True, max_length=500)
    weight = serializers.IntegerField(required=False, min_value=0, max_value=100000)
    badgeColor = serializers.CharField(required=False, allow_blank=True, max_length=32)
    disable = serializers.BooleanField(required=False)
    parents = GroupParentEntrySerializer(many=True, required=False)
    nodes = PermissionNodeInputSerializer(many=True, required=False)
    expectedUpdatedAt = serializers.CharField(required=False, allow_blank=False)
    expectedRevision = serializers.IntegerField(required=False, min_value=1)


class GroupDeleteSerializer(_StrictSerializer):
    """携带 OTP 令牌删除权限组的输入序列化器。"""
    code = serializers.CharField(required=False, allow_blank=True, allow_null=True)


class GroupNodesPatchSerializer(_StrictSerializer):
    """替换或增量更新权限组节点的输入序列化器。"""
    replaceAll = serializers.BooleanField(required=False, default=False)
    upsert = PermissionNodeInputSerializer(many=True, required=False, default=list)
    remove = PermissionNodeRemoveSerializer(many=True, required=False, default=list)
    expectedRevision = serializers.IntegerField(required=False, min_value=1)


class GroupParentsUpdateSerializer(_StrictSerializer):
    """替换权限组父级继承关系的输入序列化器。"""
    parents = GroupParentEntrySerializer(many=True, required=True)
    expectedRevision = serializers.IntegerField(required=False, min_value=1)


class UserGroupMembershipEntrySerializer(_StrictSerializer):
    """单条用户权限组成员关系的输入序列化器。"""
    groupId = serializers.IntegerField(required=True, min_value=1)
    contexts = serializers.DictField(child=serializers.CharField(), required=False, default=dict)
    expiresAt = serializers.CharField(required=False, allow_blank=True, allow_null=True, default=None)


class UserGroupsUpdateSerializer(_StrictSerializer):
    """替换用户权限组成员关系的输入序列化器。"""
    groups = UserGroupMembershipEntrySerializer(many=True, required=True)
    expectedRevision = serializers.IntegerField(required=False, min_value=1)


class UserNodesPatchSerializer(_StrictSerializer):
    """替换或增量更新用户直授权限节点的输入序列化器。"""
    replaceAll = serializers.BooleanField(required=False, default=False)
    upsert = PermissionNodeInputSerializer(many=True, required=False, default=list)
    remove = PermissionNodeRemoveSerializer(many=True, required=False, default=list)
    expectedRevision = serializers.IntegerField(required=False, min_value=1)


class UserBundleUpdateSerializer(_StrictSerializer):
    """用户权限原子更新（权限组与个人节点可任选其一或全部）。"""

    groups = UserGroupMembershipEntrySerializer(many=True, required=False)
    nodes = PermissionNodeInputSerializer(many=True, required=False)
    expectedRevision = serializers.IntegerField(required=False, min_value=1)


class PermissionCheckSerializer(_StrictSerializer):
    """检查用户生效权限裁决结果的输入序列化器。"""
    userId = serializers.IntegerField(required=True, min_value=1)
    permission = serializers.CharField(required=True, max_length=180)
    contexts = serializers.DictField(child=serializers.CharField(), required=False, default=dict)


class TrackCreateSerializer(_StrictSerializer):
    """创建晋升轨道的输入序列化器。"""
    name = serializers.CharField(required=True, max_length=120)
    key = serializers.CharField(required=False, allow_blank=True, default="", max_length=120)
    description = serializers.CharField(required=False, allow_blank=True, default="", max_length=500)
    groupIds = serializers.ListField(child=serializers.IntegerField(min_value=1), required=False, default=list)


class TrackUpdateSerializer(_StrictSerializer):
    """更新晋升轨道的输入序列化器。"""
    name = serializers.CharField(required=False, max_length=120)
    description = serializers.CharField(required=False, allow_blank=True, max_length=500)
    groupIds = serializers.ListField(child=serializers.IntegerField(min_value=1), required=False)


class TrackMoveUserSerializer(_StrictSerializer):
    """在晋升轨道上晋升或降级用户的输入序列化器。"""
    userId = serializers.IntegerField(required=True, min_value=1)
    contexts = serializers.DictField(child=serializers.CharField(), required=False, default=dict)
    expectedRevision = serializers.IntegerField(required=False, min_value=1)
