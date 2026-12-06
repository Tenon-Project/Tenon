"""资源作用域授权（ResourceGrant / ResourceRoleTemplate）严格类型化校验器。"""
from __future__ import annotations

from datetime import time as dt_time
from uuid import UUID

from django.utils import timezone
from rest_framework import serializers

from src.apps.permission_manager.engine.matcher import InvalidPermissionNodeError, validate_node_pattern
from src.apps.permission_manager.models import ResourceGrant, ResourceRoleTemplate


def _is_valid_node(expr: str) -> bool:
    try:
        validate_node_pattern(expr)
        return True
    except InvalidPermissionNodeError:
        return False


def validate_scope_id(scope_type: str, scope_id: str) -> str:
    """校验并规范化资源作用域 ID。

    ``node`` 作用域必须为合法 UUID，``node_group`` / ``node_tag`` 必须为正整数。

    :param scope_type: 作用域类型（node / node_group / node_tag）
    :param scope_id: 待校验的作用域 ID
    :return: 规范化后的作用域 ID
    :raises serializers.ValidationError: 类型或取值不合法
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
    """拒绝未知字段，遵守 AGENTS.md 输入边界约束。"""

    def to_internal_value(self, data):
        if isinstance(data, dict):
            unknown = set(data.keys()) - set(self.fields.keys())
            if unknown:
                raise serializers.ValidationError(
                    {key: "不允许的未知字段" for key in sorted(unknown)}
                )
        return super().to_internal_value(data)


class ResourceRoleTemplateInputSerializer(StrictModelMixin, serializers.Serializer):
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
        cleaned: list[str] = []
        for raw in value:
            code = str(raw or "").strip()
            if not code or not _is_valid_node(code):
                raise serializers.ValidationError(f"非法的权限节点表达式: {raw}")
            if code not in cleaned:
                cleaned.append(code)
        return cleaned

    def validate(self, attrs):
        if attrs["scopeKind"] == "node" and attrs.get("impliedNodeRoleKey"):
            raise serializers.ValidationError({"impliedNodeRoleKey": "节点角色模板不支持隐含成员节点角色"})
        if attrs.get("impliedNodeRoleKey"):
            if not ResourceRoleTemplate.objects.filter(key=attrs["impliedNodeRoleKey"], scope_kind="node").exists():
                raise serializers.ValidationError({"impliedNodeRoleKey": "指定的成员节点角色模板不存在"})
        return attrs


class ResourceRoleTemplatePatchSerializer(StrictModelMixin, serializers.Serializer):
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
        cleaned: list[str] = []
        for raw in value:
            code = str(raw or "").strip()
            if not code or not _is_valid_node(code):
                raise serializers.ValidationError(f"非法的权限节点表达式: {raw}")
            if code not in cleaned:
                cleaned.append(code)
        return cleaned

    def validate(self, attrs):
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
        cleaned: list[str] = []
        for raw in value:
            code = str(raw or "").strip()
            if not code or not _is_valid_node(code):
                raise serializers.ValidationError(f"非法的权限节点表达式: {raw}")
            if code not in cleaned:
                cleaned.append(code)
        return cleaned

    def validate(self, attrs):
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
        cleaned: list[str] = []
        for raw in value:
            code = str(raw or "").strip()
            if not code or not _is_valid_node(code):
                raise serializers.ValidationError(f"非法的权限节点表达式: {raw}")
            if code not in cleaned:
                cleaned.append(code)
        return cleaned


class ResourceGrantQuerySerializer(StrictModelMixin, serializers.Serializer):
    scopeType = serializers.ChoiceField(choices=["node", "node_group", "node_tag"], required=False)
    scopeId = serializers.CharField(max_length=64, required=False, allow_blank=False)
    principalType = serializers.ChoiceField(choices=["user", "permission_group"], required=False)
    principalId = serializers.IntegerField(min_value=1, required=False)
    includeInherited = serializers.BooleanField(required=False, default=False)

    def validate(self, attrs):
        scope_type = attrs.get("scopeType")
        scope_id = attrs.get("scopeId")
        if bool(scope_type) != bool(scope_id):
            raise serializers.ValidationError({"scopeId": "scopeType 与 scopeId 必须同时提供"})
        if scope_type and scope_id:
            attrs["scopeId"] = validate_scope_id(scope_type, scope_id)
        return attrs


class ResourceGrantSimulateSerializer(StrictModelMixin, serializers.Serializer):
    userId = serializers.IntegerField(min_value=1, required=True)
    scopeType = serializers.ChoiceField(choices=["node", "node_group"], required=True)
    scopeId = serializers.CharField(max_length=64, required=True)
    permissionCode = serializers.CharField(max_length=160, required=False, allow_blank=True, default="")

    def validate(self, attrs):
        attrs["scopeId"] = validate_scope_id(attrs["scopeType"], attrs["scopeId"])
        return attrs


def serialize_role_template(tpl: ResourceRoleTemplate) -> dict:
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
