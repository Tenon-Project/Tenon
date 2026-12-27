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
    """将轻量管理 CLI 结果格式化为 JSON 或文本。

    Args:
        result: 命令结果字典。
        json_output: 是否输出 JSON 格式。

    Returns:
        格式化后的输出字符串。
    """
    return format_command_result(result, json_output=json_output)


def _bootstrap_django() -> None:
    """在 Django 尚未就绪时使用轻量查询配置完成初始化。"""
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
    """初始化 Django 并返回只读查询所需的缓存模型类。

    Returns:
        模型名称到 Django 模型类的映射字典。
    """
    _bootstrap_django()
    return {
        "User": apps.get_model("user_manager", "User"),
        "PermissionCode": apps.get_model("permission_manager", "PermissionCode"),
        "PermissionGroup": apps.get_model("permission_manager", "PermissionGroup"),
        "UserGroupMembership": apps.get_model("permission_manager", "UserGroupMembership"),
    }


def _resolve_user(user_ref: Any):
    """按数字 ID 或用户名解析用户。

    Args:
        user_ref: 用户 ID（整数或数字字符串）或用户名字符串。

    Returns:
        匹配的 User 实例；未找到或为空时返回 None。
    """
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
    """按数字 ID 或 key 解析权限组。

    Args:
        role_ref: 角色 ID（整数或数字字符串）或角色 key 字符串。

    Returns:
        匹配的 PermissionGroup 实例；未找到或为空时返回 None。
    """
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
    """序列化 User 实例及其生效的角色成员关系。

    Args:
        user: User 模型实例。

    Returns:
        用于 CLI 输出的用户字典。
    """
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
    """序列化 PermissionGroup 实例及其已授予的权限编码。

    Args:
        role: PermissionGroup 模型实例。

    Returns:
        用于 CLI 输出的角色字典。
    """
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
    """序列化 PermissionCode 实例供 CLI 输出。

    Args:
        permission: PermissionCode 模型实例。

    Returns:
        权限记录的字典表示。
    """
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
    """将数据库表结构异常转换为可操作的 CLI 错误。

    Args:
        exc: 查询执行期间捕获的数据库异常。

    Returns:
        包含原始信息或迁移提示的 LightAdminCLIError。
    """
    message = str(exc)
    if "no such column" in message or "no such table" in message:
        return LightAdminCLIError("数据库结构未同步，请先执行 python manage.py migrate")
    return LightAdminCLIError(message)


def _users_list(search: str = "") -> dict[str, Any]:
    """列出用户，可选按用户名子串过滤。

    Args:
        search: 忽略大小写的用户名过滤关键字。

    Returns:
        包含 ``count`` 和序列化 ``items`` 的结果载荷。
    """
    User = _models()["User"]
    qs = User.objects.all().order_by("id")
    if search:
        qs = qs.filter(userName__icontains=search)
    items = [_serialize_user(item) for item in qs]
    return {"data": {"count": len(items), "items": items}}


def _users_get(user_ref: Any) -> dict[str, Any]:
    """按 ID 或用户名获取单个序列化用户。

    Args:
        user_ref: 用户 ID 或用户名。

    Returns:
        包含序列化用户 ``item`` 的结果载荷。

    Raises:
        LightAdminCLIError: 当匹配用户不存在时抛出。
    """
    user = _resolve_user(user_ref)
    if user is None:
        raise LightAdminCLIError("用户不存在")
    return {"data": {"item": _serialize_user(user)}}


def _roles_list(search: str = "") -> dict[str, Any]:
    """列出角色，可选按名称子串过滤。

    Args:
        search: 忽略大小写的角色名过滤关键字。

    Returns:
        包含 ``count`` 和序列化 ``items`` 的结果载荷。
    """
    PermissionGroup = _models()["PermissionGroup"]
    qs = PermissionGroup.objects.select_related("creator").all().order_by("id")
    if search:
        qs = qs.filter(name__icontains=search)
    items = [_serialize_role(item) for item in qs]
    return {"data": {"count": len(items), "items": items}}


def _roles_get(role_ref: Any) -> dict[str, Any]:
    """按 ID 或 key 获取单个序列化角色。

    Args:
        role_ref: 角色 ID 或 key。

    Returns:
        包含序列化角色 ``item`` 的结果载荷。

    Raises:
        LightAdminCLIError: 当匹配角色不存在时抛出。
    """
    role = _resolve_role(role_ref)
    if role is None:
        raise LightAdminCLIError("角色不存在")
    return {"data": {"item": _serialize_role(role)}}


def _permissions_list(search: str = "") -> dict[str, Any]:
    """列出合并了模块清单与数据库记录的权限目录。

    Args:
        search: 可选的忽略大小写搜索关键字。

    Returns:
        包含 ``count`` 和目录 ``items`` 的结果载荷。
    """
    _models()
    items = list_permission_catalog(search=search)
    return {"data": {"count": len(items), "items": items}}


def _parse_args(argv: list[str]) -> tuple[str, str, dict[str, Any]]:
    """在不启动完整 Django 环境的情况下解析轻量管理 CLI 参数。

    Args:
        argv: 跟在 ``admin`` 之后的命令参数列表。

    Returns:
        ``(resource, action, options)`` 三元组。

    Raises:
        LightAdminCLIError: 当参数缺失、未知或缺少取值时抛出。
    """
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
    """执行只读轻量管理 CLI 命令。

    Args:
        argv: 跟在 ``admin`` 之后的命令参数列表。

    Returns:
        包含 ``data`` 的命令结果字典。

    Raises:
        LightAdminCLIError: 当资源、操作、参数无效或数据库查询失败时抛出。
    """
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
