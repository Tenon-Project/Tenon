from __future__ import annotations

import json
import os
from functools import lru_cache
from typing import Any

from django.apps import apps
from django.db import OperationalError, ProgrammingError

from src.apps.command_tool.output_format import format_command_result
from src.apps.command_tool.permission_catalog import list_permission_catalog


LIGHT_SETTINGS_MODULE = "Tenon.admin_query_settings"


class LightAdminCLIError(ValueError):
    """轻量管理 CLI 输入或执行错误。"""


def format_light_admin_command_result(result: dict[str, Any], *, json_output: bool = False) -> str:
    return format_command_result(result, json_output=json_output)


def _bootstrap_django() -> None:
    if apps.ready:
        return

    os.environ["DJANGO_SETTINGS_MODULE"] = LIGHT_SETTINGS_MODULE
    os.environ.setdefault("SKIP_READY_DB_ACCESS", "1")

    from src.util.logger import Log

    Log.disable("src.apps.user_manager")
    Log.disable("src.apps.permission_manager")

    import django

    django.setup()


@lru_cache(maxsize=1)
def _models() -> dict[str, Any]:
    _bootstrap_django()
    return {
        "User": apps.get_model("user_manager", "User"),
        "PermissionCode": apps.get_model("permission_manager", "PermissionCode"),
        "PermissionGroup": apps.get_model("permission_manager", "PermissionGroup"),
        "UserGroupMembership": apps.get_model("permission_manager", "UserGroupMembership"),
    }


def _resolve_user(user_ref: Any):
    if user_ref is None or user_ref == "":
        return None
    User = _models()["User"]
    if isinstance(user_ref, int):
        return User.objects.filter(id=user_ref).first()
    text = str(user_ref).strip()
    if not text:
        return None
    if text.isdigit():
        user = User.objects.filter(id=int(text)).first()
        if user is not None:
            return user
    return User.objects.filter(userName=text).first()


def _resolve_role(role_ref: Any):
    if role_ref is None or role_ref == "":
        return None
    PermissionGroup = _models()["PermissionGroup"]
    if isinstance(role_ref, int):
        return PermissionGroup.objects.filter(id=role_ref).first()
    text = str(role_ref).strip()
    if not text:
        return None
    if text.isdigit():
        role = PermissionGroup.objects.filter(id=int(text)).first()
        if role is not None:
            return role
    return PermissionGroup.objects.filter(key=text).first()


def _serialize_user(user) -> dict[str, Any]:
    UserGroupMembership = _models()["UserGroupMembership"]
    membership = (
        UserGroupMembership.objects.filter(user=user, group__disable=False)
        .select_related("group")
        .order_by("-group__weight", "group_id")
        .first()
    )
    return {
        "id": user.id,
        "userName": user.userName,
        "realName": user.realName,
        "email": user.email,
        "disable": user.disable,
        "isNewUser": user.isNewUser,
        "maxLoginDevices": user.maxLoginDevices,
        "createdAt": user.createdAt,
        "lastLoginTime": user.lastLoginTime,
        "lastLoginIP": user.lastLoginIP,
        "roleId": membership.group_id if membership else None,
        "roleKey": membership.group.key if membership else None,
        "roleName": membership.group.name if membership else None,
    }


def _serialize_role(role) -> dict[str, Any]:
    permissions = list(
        role.permission_nodes.filter(value=True)
        .order_by("node")
        .values_list("node", flat=True)
        .distinct()
    )
    return {
        "id": role.id,
        "key": role.key,
        "name": role.name,
        "nameKey": role.name_key,
        "weight": role.weight,
        "disable": role.disable,
        "builtin": role.builtin,
        "creator": role.creator.userName if role.creator else None,
        "creatorId": role.creator_id,
        "createdAt": role.created_at,
        "updatedAt": role.updated_at,
        "permissions": permissions,
    }


def _serialize_permission(permission) -> dict[str, Any]:
    return {
        "code": permission.code,
        "moduleId": permission.module_id,
        "categoryId": permission.category_id,
        "labelKey": permission.label_key,
        "descriptionKey": permission.description_key,
        "riskLevel": permission.risk_level,
        "active": permission.active,
        "createdAt": permission.created_at,
        "updatedAt": permission.updated_at,
    }


def _translate_db_error(exc: Exception) -> LightAdminCLIError:
    message = str(exc)
    if "no such column" in message or "no such table" in message:
        return LightAdminCLIError("数据库结构未同步，请先执行 python manage.py migrate")
    return LightAdminCLIError(message)


def _users_list(search: str = "") -> dict[str, Any]:
    User = _models()["User"]
    qs = User.objects.all().order_by("id")
    if search:
        qs = qs.filter(userName__icontains=search)
    items = [_serialize_user(item) for item in qs]
    return {"data": {"count": len(items), "items": items}}


def _users_get(user_ref: Any) -> dict[str, Any]:
    user = _resolve_user(user_ref)
    if user is None:
        raise LightAdminCLIError("用户不存在")
    return {"data": {"item": _serialize_user(user)}}


def _roles_list(search: str = "") -> dict[str, Any]:
    PermissionGroup = _models()["PermissionGroup"]
    qs = PermissionGroup.objects.select_related("creator").all().order_by("id")
    if search:
        qs = qs.filter(name__icontains=search)
    items = [_serialize_role(item) for item in qs]
    return {"data": {"count": len(items), "items": items}}


def _roles_get(role_ref: Any) -> dict[str, Any]:
    role = _resolve_role(role_ref)
    if role is None:
        raise LightAdminCLIError("角色不存在")
    return {"data": {"item": _serialize_role(role)}}


def _permissions_list(search: str = "") -> dict[str, Any]:
    _models()
    items = list_permission_catalog(search=search)
    return {"data": {"count": len(items), "items": items}}


def _parse_args(argv: list[str]) -> tuple[str, str, dict[str, Any]]:
    if len(argv) < 2:
        raise LightAdminCLIError("用法: admin <resource> <action>")

    resource = argv[0]
    action = argv[1]
    options: dict[str, Any] = {}

    index = 2
    while index < len(argv):
        key = argv[index]
        if key == "--json":
            options["json"] = True
            index += 1
            continue
        if key not in {"--search", "--id", "--username", "--key"}:
            raise LightAdminCLIError(f"未知参数: {key}")
        if index + 1 >= len(argv):
            raise LightAdminCLIError(f"{key} 缺少值")
        value = argv[index + 1]
        options[key.lstrip("-").replace("-", "_")] = value
        index += 2

    return resource, action, options


def execute_light_admin_command(argv: list[str]) -> dict[str, Any]:
    try:
        resource, action, options = _parse_args(argv)
        if resource == "users":
            if action == "list":
                return _users_list(search=str(options.get("search", "")).strip())
            if action == "get":
                user_ref = options.get("id") if options.get("id") is not None else options.get("username")
                return _users_get(user_ref)
            raise LightAdminCLIError(f"不支持的 users 操作: {action}")
        if resource == "roles":
            if action == "list":
                return _roles_list(search=str(options.get("search", "")).strip())
            if action == "get":
                role_ref = options.get("id") if options.get("id") is not None else options.get("key")
                return _roles_get(role_ref)
            raise LightAdminCLIError(f"不支持的 roles 操作: {action}")
        if resource == "permissions":
            if action == "list":
                return _permissions_list(search=str(options.get("search", "")).strip())
            raise LightAdminCLIError(f"不支持的 permissions 操作: {action}")
        raise LightAdminCLIError(f"不支持的资源: {resource}")
    except (OperationalError, ProgrammingError) as exc:
        raise _translate_db_error(exc) from exc
