"""资源作用域授权（ResourceGrant / ResourceRoleTemplate）严格类型化校验器。"""
from __future__ import annotations

from datetime import time as dt_time
from uuid import UUID

from django.utils import timezone
from rest_framework import serializers

from src.apps.permission_manager.engine.matcher import InvalidPermissionNodeError, validate_node_pattern
from src.apps.permission_manager.models import ResourceGrant, ResourceRoleTemplate


def _is_valid_node(expr: str) -> bool:
    """判断 ``expr`` 是否为语法合法的 LP 权限节点表达式。

    Args:
        expr: 待校验的权限节点表达式。

    Returns:
        合法返回 True，否则返回 False。
    """
    try:
        validate_node_pattern(expr)
        return True
    except InvalidPermissionNodeError:
        return False


def validate_scope_id(scope_type: str, scope_id: str) -> str:
    """校验并规范化资源作用域 ID。

    ``node`` 作用域必须为合法 UUID，``node_group`` / ``node_tag`` 必须为正整数。

    Args:
        scope_type: 作用域类型（``node``、``node_group`` 或 ``node_tag``）。
        scope_id: 待校验的原始作用域 ID。

    Returns:
        规范化后的作用域 ID 字符串。

    Raises:
        serializers.ValidationError: 作用域 ID 为空或格式不合法时抛出。
    """
    raw = str(scope_id or "").strip()
    if not raw:
        raise serializers.ValidationError({"scopeId": "作用域 ID 不能为空"})
    if scope_type == "node":
        try:
            return str(UUID(raw))
        except (ValueError, TypeError, AttributeError) as exc:
            raise serializers.ValidationError({"scopeId": "node 作用域 ID 必须是合法 UUID"}) from exc
    if not raw.isdigit() or int(raw) <= 0 or len(raw) > 18:
        raise serializers.ValidationError({"scopeId": f"{scope_type} 作用域 ID 必须是正整数"})
    return str(int(raw))


class StrictModelMixin:
    """拒绝未知字段的混入类，遵守输入边界约束。"""

    def to_internal_value(self, data):
        """在委托 DRF 序列化器前拒绝未声明的未知键。

        Args:
            data: 原始请求载荷。

        Returns:
            反序列化后的内部值字典。

        Raises:
            serializers.ValidationError: 输入包含未声明键时抛出。
        """
        if isinstance(data, dict):
            unknown = set(data.keys()) - set(self.fields.keys())
            if unknown:
                raise serializers.ValidationError(
                    {key: "不允许的未知字段" for key in sorted(unknown)}
                )
        return super().to_internal_value(data)


class ResourceRoleTemplateInputSerializer(StrictModelMixin, serializers.Serializer):
    """创建资源角色模板的输入序列化器。"""

    key = serializers.RegexField(regex=r"^[a-z][a-z0-9_.-]{1,79}$", required=True)
    name = serializers.CharField(max_length=120, required=True)
    description = serializers.CharField(max_length=500, required=False, allow_blank=True, default="")
    scopeKind = serializers.ChoiceField(choices=["node", "node_group"], required=True)
    permissionCodes = serializers.ListField(
        child=serializers.CharField(max_length=160),
        required=False,
        default=list,
        max_length=200,
    )
    impliedNodeRoleKey = serializers.CharField(max_length=80, required=False, allow_blank=True, default="")
    includePluginRoleHooks = serializers.BooleanField(required=False, default=True)

    def validate_permissionCodes(self, value: list[str]) -> list[str]:
        """校验并去重权限节点表达式列表。

        Args:
            value: 原始权限节点表达式列表。

        Returns:
            校验并去重后的权限节点字符串列表。

        Raises:
            serializers.ValidationError: 任一条目为空或格式非法时抛出。
        """
        cleaned: list[str] = []
        for raw in value:
            code = str(raw or "").strip()
            if not code or not _is_valid_node(code):
                raise serializers.ValidationError(f"非法的权限节点表达式: {raw}")
            if code not in cleaned:
                cleaned.append(code)
        return cleaned

    def validate(self, attrs):
        """校验 ``scopeKind`` 与 ``impliedNodeRoleKey`` 的一致性。

        Args:
            attrs: 字段级校验后的属性字典。

        Returns:
            校验通过的属性字典。

        Raises:
            serializers.ValidationError: 节点角色设置了隐含成员角色或引用的模板不存在时抛出。
        """
        if attrs["scopeKind"] == "node" and attrs.get("impliedNodeRoleKey"):
            raise serializers.ValidationError({"impliedNodeRoleKey": "节点角色模板不支持隐含成员节点角色"})
        if attrs.get("impliedNodeRoleKey"):
            if not ResourceRoleTemplate.objects.filter(key=attrs["impliedNodeRoleKey"], scope_kind="node").exists():
                raise serializers.ValidationError({"impliedNodeRoleKey": "指定的成员节点角色模板不存在"})
        return attrs


class ResourceRoleTemplatePatchSerializer(StrictModelMixin, serializers.Serializer):
    """部分更新资源角色模板的输入序列化器。"""

    name = serializers.CharField(max_length=120, required=False)
    description = serializers.CharField(max_length=500, required=False, allow_blank=True)
    permissionCodes = serializers.ListField(
        child=serializers.CharField(max_length=160),
        required=False,
        max_length=200,
    )
    impliedNodeRoleKey = serializers.CharField(max_length=80, required=False, allow_blank=True)
    includePluginRoleHooks = serializers.BooleanField(required=False)

    def validate_permissionCodes(self, value: list[str]) -> list[str]:
        """校验并去重权限节点表达式列表。

        Args:
            value: 原始权限节点表达式列表。

        Returns:
            校验并去重后的权限节点字符串列表。

        Raises:
            serializers.ValidationError: 任一条目为空或格式非法时抛出。
        """
        cleaned: list[str] = []
        for raw in value:
            code = str(raw or "").strip()
            if not code or not _is_valid_node(code):
                raise serializers.ValidationError(f"非法的权限节点表达式: {raw}")
            if code not in cleaned:
                cleaned.append(code)
        return cleaned

    def validate(self, attrs):
        """结合上下文中的模板作用域类型校验 ``impliedNodeRoleKey``。

        Args:
            attrs: 字段级校验后的属性字典。

        Returns:
            校验通过的属性字典。

        Raises:
            serializers.ValidationError: 节点模板设置了隐含角色或引用的模板不存在时抛出。
        """
        if "impliedNodeRoleKey" in attrs:
            role_key = str(attrs["impliedNodeRoleKey"] or "").strip()
            attrs["impliedNodeRoleKey"] = role_key
            scope_kind = str(self.context.get("scope_kind") or "")
            if scope_kind == "node" and role_key:
                raise serializers.ValidationError({"impliedNodeRoleKey": "节点角色模板不支持隐含成员节点角色"})
            if role_key and not ResourceRoleTemplate.objects.filter(key=role_key, scope_kind="node").exists():
                raise serializers.ValidationError({"impliedNodeRoleKey": "指定的成员节点角色模板不存在"})
        return attrs


class ResourceGrantCreateSerializer(StrictModelMixin, serializers.Serializer):
    """创建资源作用域授权的输入序列化器。"""

    principalType = serializers.ChoiceField(choices=["user", "permission_group"], required=True)
    principalId = serializers.IntegerField(min_value=1, required=True)
    scopeType = serializers.ChoiceField(choices=["node", "node_group", "node_tag"], required=True)
    scopeId = serializers.CharField(max_length=64, required=True)
    effect = serializers.ChoiceField(choices=["allow", "deny"], required=False, default="allow")
    roleTemplateKey = serializers.CharField(max_length=80, required=False, allow_blank=True, allow_null=True, default="")
    permissionCodes = serializers.ListField(
        child=serializers.CharField(max_length=160),
        required=False,
        default=list,
        max_length=200,
    )
    scheduleEnabled = serializers.BooleanField(required=False, default=False)
    weekdays = serializers.IntegerField(min_value=0, max_value=127, required=False, default=127)
    startTime = serializers.TimeField(required=False, allow_null=True, default=None)
    endTime = serializers.TimeField(required=False, allow_null=True, default=None)
    expiresAt = serializers.DateTimeField(required=False, allow_null=True, default=None)
    note = serializers.CharField(max_length=256, required=False, allow_blank=True, default="")

    def validate_permissionCodes(self, value: list[str]) -> list[str]:
        """校验并去重权限节点表达式列表。

        Args:
            value: 原始权限节点表达式列表。

        Returns:
            校验并去重后的权限节点字符串列表。

        Raises:
            serializers.ValidationError: 任一条目为空或格式非法时抛出。
        """
        cleaned: list[str] = []
        for raw in value:
            code = str(raw or "").strip()
            if not code or not _is_valid_node(code):
                raise serializers.ValidationError(f"非法的权限节点表达式: {raw}")
            if code not in cleaned:
                cleaned.append(code)
        return cleaned

    def validate(self, attrs):
        """校验作用域 ID 格式、角色/权限组合、时间窗与过期时间。

        Args:
            attrs: 字段级校验后的属性字典。

        Returns:
            校验并规范化后的属性字典。

        Raises:
            serializers.ValidationError: 授权组合约束不合法时抛出。
        """
        scope_type = attrs["scopeType"]
        attrs["scopeId"] = validate_scope_id(scope_type, str(attrs["scopeId"] or ""))

        role_key = str(attrs.get("roleTemplateKey") or "").strip()
        perm_codes = attrs.get("permissionCodes") or []
        if not role_key and not perm_codes:
            raise serializers.ValidationError("必须指定 roleTemplateKey 或至少一个 permissionCodes")
        attrs["roleTemplateKey"] = role_key

        if attrs.get("scheduleEnabled"):
            if int(attrs.get("weekdays", 0)) == 0:
                raise serializers.ValidationError({"weekdays": "启用时间窗时至少需选择一天"})
            st: dt_time | None = attrs.get("startTime")
            et: dt_time | None = attrs.get("endTime")
            if (st is None) != (et is None):
                raise serializers.ValidationError("开始时间与结束时间必须同时提供或同时留空")

        expires_at = attrs.get("expiresAt")
        if expires_at is not None and expires_at <= timezone.now():
            raise serializers.ValidationError({"expiresAt": "过期时间必须晚于当前时间"})
        return attrs


class ResourceGrantPatchSerializer(StrictModelMixin, serializers.Serializer):
    """部分更新资源作用域授权的输入序列化器。"""

    effect = serializers.ChoiceField(choices=["allow", "deny"], required=False)
    roleTemplateKey = serializers.CharField(max_length=80, required=False, allow_blank=True, allow_null=True)
    permissionCodes = serializers.ListField(
        child=serializers.CharField(max_length=160),
        required=False,
        max_length=200,
    )
    scheduleEnabled = serializers.BooleanField(required=False)
    weekdays = serializers.IntegerField(min_value=0, max_value=127, required=False)
    startTime = serializers.TimeField(required=False, allow_null=True)
    endTime = serializers.TimeField(required=False, allow_null=True)
    expiresAt = serializers.DateTimeField(required=False, allow_null=True)
    note = serializers.CharField(max_length=256, required=False, allow_blank=True)

    def validate_permissionCodes(self, value: list[str]) -> list[str]:
        """校验并去重权限节点表达式列表。

        Args:
            value: 原始权限节点表达式列表。

        Returns:
            校验并去重后的权限节点字符串列表。

        Raises:
            serializers.ValidationError: 任一条目为空或格式非法时抛出。
        """
        cleaned: list[str] = []
        for raw in value:
            code = str(raw or "").strip()
            if not code or not _is_valid_node(code):
                raise serializers.ValidationError(f"非法的权限节点表达式: {raw}")
            if code not in cleaned:
                cleaned.append(code)
        return cleaned


class ResourceGrantQuerySerializer(StrictModelMixin, serializers.Serializer):
    """查询资源作用域授权列表的查询参数序列化器。"""

    scopeType = serializers.ChoiceField(choices=["node", "node_group", "node_tag"], required=False)
    scopeId = serializers.CharField(max_length=64, required=False, allow_blank=False)
    principalType = serializers.ChoiceField(choices=["user", "permission_group"], required=False)
    principalId = serializers.IntegerField(min_value=1, required=False)
    includeInherited = serializers.BooleanField(required=False, default=False)

    def validate(self, attrs):
        """确保 ``scopeType`` 与 ``scopeId`` 成对提供并规范化 ``scopeId``。

        Args:
            attrs: 字段级校验后的属性字典。

        Returns:
            校验并规范化后的查询参数字典。

        Raises:
            serializers.ValidationError: 仅提供了 ``scopeType`` 或 ``scopeId`` 其中之一时抛出。
        """
        scope_type = attrs.get("scopeType")
        scope_id = attrs.get("scopeId")
        if bool(scope_type) != bool(scope_id):
            raise serializers.ValidationError({"scopeId": "scopeType 与 scopeId 必须同时提供"})
        if scope_type and scope_id:
            attrs["scopeId"] = validate_scope_id(scope_type, scope_id)
        return attrs


class ResourceGrantSimulateSerializer(StrictModelMixin, serializers.Serializer):
    """模拟用户资源作用域权限裁决的输入序列化器。"""

    userId = serializers.IntegerField(min_value=1, required=True)
    scopeType = serializers.ChoiceField(choices=["node", "node_group"], required=True)
    scopeId = serializers.CharField(max_length=64, required=True)
    permissionCode = serializers.CharField(max_length=160, required=False, allow_blank=True, default="")

    def validate(self, attrs):
        """根据 ``scopeType`` 校验并规范化 ``scopeId``。

        Args:
            attrs: 字段级校验后的属性字典。

        Returns:
            包含规范化 ``scopeId`` 的属性字典。
        """
        attrs["scopeId"] = validate_scope_id(attrs["scopeType"], attrs["scopeId"])
        return attrs


def serialize_role_template(tpl: ResourceRoleTemplate) -> dict:
    """将 ``ResourceRoleTemplate`` 实例序列化为 API 响应字典。

    Args:
        tpl: 资源角色模板模型实例。

    Returns:
        驼峰命名的角色模板字典。
    """
    return {
        "id": tpl.id,
        "key": tpl.key,
        "name": tpl.name,
        "nameKey": tpl.name_key,
        "description": tpl.description,
        "scopeKind": tpl.scope_kind,
        "permissionCodes": list(tpl.permission_codes or []),
        "impliedNodeRoleKey": tpl.implied_node_role_key,
        "includePluginRoleHooks": tpl.include_plugin_role_hooks,
        "builtin": tpl.builtin,
        "createdAt": tpl.created_at.isoformat() if tpl.created_at else None,
        "updatedAt": tpl.updated_at.isoformat() if tpl.updated_at else None,
    }


def serialize_resource_grant(grant: ResourceGrant, *, principal_name: str = "", scope_name: str = "") -> dict:
    """将 ``ResourceGrant`` 实例序列化为 API 响应字典。

    Args:
        grant: 资源授权模型实例。
        principal_name: 已解析的主体显示名称。
        scope_name: 已解析的目标资源作用域显示名称。

    Returns:
        驼峰命名的资源授权字典。
    """
    return {
        "id": str(grant.id),
        "principalType": grant.principal_type,
        "principalId": grant.principal_id,
        "principalName": principal_name,
        "scopeType": grant.scope_type,
        "scopeId": grant.scope_id,
        "scopeName": scope_name,
        "effect": grant.effect,
        "roleTemplateKey": grant.role_template.key if grant.role_template else "",
        "roleTemplateName": grant.role_template.name if grant.role_template else "",
        "permissionCodes": list(grant.permission_codes or []),
        "scheduleEnabled": grant.schedule_enabled,
        "weekdays": grant.weekdays,
        "startTime": grant.start_time.strftime("%H:%M") if grant.start_time else None,
        "endTime": grant.end_time.strftime("%H:%M") if grant.end_time else None,
        "expiresAt": grant.expires_at.isoformat() if grant.expires_at else None,
        "note": grant.note,
        "createdById": grant.created_by_id,
        "createdAt": grant.created_at.isoformat() if grant.created_at else None,
        "updatedAt": grant.updated_at.isoformat() if grant.updated_at else None,
    }
