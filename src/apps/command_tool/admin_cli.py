"""
管理 CLI 主入口。

辅助函数、常量、序列化器已拆分至 admin_cli_helpers.py，
本文件仅保留 AdminCLI 类、命令分发函数及结果格式化。
"""
from __future__ import annotations

import copy
import hashlib
import base64
import secrets
from typing import Any, Iterable

from src.apps.node_manager.utils.nodeUtil import encrypt_node_token_secret
from django.apps import apps
from django.core.cache import cache
from django.db import transaction

from src.apps.core.audit.publisher import default_audit_publisher
from src.apps.core.modules.registry import ModuleManifestRegistry
from src.apps.node_manager.models import Node
from src.apps.node_manager.repositories.node_repository import NodeRepository
from src.apps.node_manager.utils.nodeUtil import init_node_alarm_setting
from src.apps.permission_manager.models import (
    GroupPermissionNode,
    PermissionCode,
    PermissionGroup,
    UserGroupMembership,
)
from src.apps.permission_manager.services import PermissionSeedService
from src.apps.permission_manager.services.group_service import (
    _acquire_inheritance_graph_lock,
    _bump_group_revision,
)
from src.apps.permission_manager.services.user_permission_service import _bump_user_revision
from src.apps.command_tool.permission_catalog import list_permission_catalog
from src.apps.plugin.core.definitions import update_plugin_settings
from src.apps.setting.entity.Config import ConfigItem, _BaseConfigGroup
from src.apps.setting.util.Config import dictToConfig, loadConfig as load_setting_config, saveConfig as save_setting_config
from src.apps.screen.utils import screenUtil
from src.apps.user_manager.models import User
from src.apps.user_manager.util.userUtils import (
    email_exists,
    real_name_exists,
    username_exists,
    write_user_new_password_to_database,
)
from src.util.passwordUtils import encrypt_password, verifyPasswordRules

# 从拆分后的辅助模块导入所有共享定义
from src.apps.command_tool.admin_cli_helpers import (  # noqa: F401
    AdminCLIError,
    NODE_AUTH_METHODS,
    NODE_AUTH_METHOD_ALIASES,
    NODE_TOKEN_CACHE_TTL_SECONDS,
    _json_dump,
    _load_json_file,
    _json_source_from_options,
    _option_is_provided,
    _apply_user_role_override,
    _build_user_create_payload,
    _build_user_update_payload,
    _build_role_create_payload,
    _build_role_update_payload,
    _format_validation_error,
    _validate_user_instance,
    _iter_config_sections,
    _iter_config_items,
    _collect_core_readonly_keys,
    _core_config_schema,
    _core_config_values,
    _plugin_settings_schema,
    _plugin_settings_values,
    _resolve_role,
    _resolve_user,
    _resolve_node,
    _resolve_default_actor,
    _derive_role_key,
    _is_immutable_role,
    _expand_permission_codes,
    _ensure_permissions_synced,
    _normalize_str_list,
    _parse_positive_int,
    _parse_bool,
    _normalize_auth_method,
    _extract_node_auth,
    _serialize_user,
    _serialize_role,
    _serialize_permission,
    _serialize_node,
    _settings_unknown_field_error,
    _validate_settings_payload,
    _settings_diff,
    _normalize_plugin_update_preview,
)
from src.apps.command_tool.output_format import format_command_result


def _write_cli_system_log(module: str, content: str, *, level: int = 1) -> None:
    """发布一条来源标记为管理 CLI 的系统审计日志。

    Args:
        module: 审计日志记录的模块名称。
        content: 描述操作的日志内容。
        level: 传递给审计发布器的日志级别。
    """
    default_audit_publisher.write_system_log(
        level,
        module,
        content,
        content_key="audit.content.adminCliOperation",
        content_params={"source": "admin_cli", "message": content},
    )


def _clear_new_user_flag(user: Any) -> None:
    """管理员设定密码后清除首次登录标记。

    ``isNewUser=True`` 会让前端把用户重定向到 /init_user 要求重新设置密码。
    管理员已经给出密码，用户刚用它登录成功却被要求「再设一次密码」，只能
    理解成系统出错。CLI 与 Web 后台必须行为一致。

    Args:
        user: 若 ``isNewUser`` 为 True 则更新的用户模型实例。
    """
    if user.isNewUser:
        user.isNewUser = False
        user.save(update_fields=["isNewUser"])


def _lock_cli_role(role_id: int, *, mutable: bool = True) -> PermissionGroup:
    """在权限图锁内取得 CLI 写入的权限组行锁。

    Args:
        role_id: 待加锁权限组的主键 ID。
        mutable: 是否拒绝不可修改的内置角色。

    Returns:
        已加锁的 PermissionGroup 实例。

    Raises:
        AdminCLIError: 当角色不存在，或 ``mutable`` 为 True 且角色不可修改时抛出。
    """
    _acquire_inheritance_graph_lock()
    role = PermissionGroup.objects.select_for_update().filter(id=role_id).first()
    if role is None:
        raise AdminCLIError("角色不存在")
    if mutable and _is_immutable_role(role):
        raise AdminCLIError("内置角色不允许修改")
    return role


def _lock_cli_user(user_id: int) -> User:
    """在权限图锁内取得 CLI 写入的用户行锁。

    Args:
        user_id: 待加锁用户的主键 ID。

    Returns:
        已加锁的 User 实例。

    Raises:
        AdminCLIError: 当用户不存在时抛出。
    """
    _acquire_inheritance_graph_lock()
    user = User.objects.select_for_update().filter(id=user_id).first()
    if user is None:
        raise AdminCLIError("用户不存在")
    return user


class AdminCLI:
    """实现 Tenon 管理 CLI 各项操作的服务类。"""

    def __init__(self, *, dry_run: bool = False, yes: bool = False):
        """初始化管理 CLI 执行器。

        Args:
            dry_run: 为 True 时仅校验并预览变更，不写入数据库。
            yes: 为 True 时确认执行删除或重置 Token 等危险操作。
        """
        self.dry_run = dry_run
        self.yes = yes

    def settings_get(self) -> dict[str, Any]:
        """返回当前核心配置与插件设置的值。

        Returns:
            ``data`` 映射为合并后设置值的结果载荷。
        """
        config = load_setting_config()
        data = _core_config_values(config)
        data.update(_plugin_settings_values())
        return {"data": data}

    def settings_schema(self) -> dict[str, Any]:
        """返回核心配置与插件设置的合并 schema 定义。

        Returns:
            ``data`` 映射为设置 schema 元数据的结果载荷。
        """
        data = _core_config_schema()
        data.update(_plugin_settings_schema())
        return {"data": data}

    def settings_set(self, payload: dict[str, Any]) -> dict[str, Any]:
        """校验并应用核心配置与插件设置的更新。

        Args:
            payload: 分组键到字段更新字典的映射。

        Returns:
            包含 ``coreChanges`` 与 ``pluginChanges`` 的结果载荷；启用
            ``dry_run`` 时额外包含预览内容。

        Raises:
            AdminCLIError: 当校验失败、尝试修改只读配置或插件设置更新失败时抛出。
        """
        core_payload, plugin_payload = _validate_settings_payload(payload)
        with transaction.atomic():
            current_config = load_setting_config()
            current_values = _core_config_values(current_config)
            readonly_keys = _collect_core_readonly_keys()

            validated_config, validation_errors = dictToConfig(core_payload)
            if validation_errors:
                raise AdminCLIError("; ".join(str(error) for error in validation_errors))

            preview_config = copy.deepcopy(current_config)
            for section_key, section_data in core_payload.items():
                for field, _value in section_data.items():
                    item = preview_config.get_item(f"{section_key}.{field}")
                    validated_item = validated_config.get_item(f"{section_key}.{field}")
                    item.set(validated_item.value)

            preview_core = _core_config_values(preview_config)
            core_changes = _settings_diff(current_values, preview_core)
            plugin_preview, plugin_changes = _normalize_plugin_update_preview(plugin_payload)

            for change in core_changes:
                key = change["key"]
                if key in readonly_keys and change["before"] != change["after"]:
                    raise AdminCLIError(f"配置项 {key} 不允许修改")

            if not core_changes and not plugin_changes and not self.dry_run:
                return {"data": {"coreChanges": [], "pluginChanges": []}}

            if self.dry_run:
                return {
                    "dryRun": True,
                    "data": {
                        "coreChanges": core_changes,
                        "pluginChanges": plugin_changes,
                        "preview": {
                            **preview_core,
                            **plugin_preview,
                        },
                    },
                }

            saved_config = save_setting_config(preview_config)
            if plugin_payload:
                try:
                    update_plugin_settings(plugin_payload, user=None, require_enabled=False)
                except Exception as exc:
                    raise AdminCLIError(str(exc)) from exc

            app_setting = apps.get_app_config("setting")
            transaction.on_commit(lambda: app_setting.update_config(saved_config))
            if core_changes or plugin_changes:
                changed_keys = ", ".join(change["key"] for change in core_changes + plugin_changes)
                transaction.on_commit(lambda: _write_cli_system_log("系统设置", f"管理员CLI更新设置: {changed_keys}"))

            return {
                "data": {
                    "coreChanges": core_changes,
                    "pluginChanges": plugin_changes,
                }
            }

    def permissions_validate(self) -> dict[str, Any]:
        """校验模块清单中的权限与注册表冲突。

        Returns:
            包含 ``valid`` 标志与 ``violations`` 列表的结果载荷。
        """
        registry = ModuleManifestRegistry()
        violations = registry.validate()
        return {
            "data": {
                "valid": not violations,
                "violations": [
                    {"code": item.code, "message": item.message, "moduleId": item.module_id}
                    for item in violations
                ],
            }
        }

    def permissions_sync(self) -> dict[str, Any]:
        """将 manifest 权限与默认权限组同步到数据库。

        Returns:
            包含权限数与角色数的结果载荷；启用 ``dry_run`` 时额外包含校验信息。

        Raises:
            AdminCLIError: 当执行写入时模块清单校验存在冲突。
        """
        registry = ModuleManifestRegistry()
        violations = registry.validate()
        if self.dry_run:
            return {
                "dryRun": True,
                "data": {
                    "valid": not violations,
                    "violations": [
                        {"code": item.code, "message": item.message, "moduleId": item.module_id}
                        for item in violations
                    ],
                    "permissionCount": PermissionCode.objects.count(),
                    "roleCount": PermissionGroup.objects.count(),
                },
            }
        with transaction.atomic():
            if violations:
                raise AdminCLIError("模块清单校验失败，请先修复冲突")
            seed_service = PermissionSeedService()
            seed_service.sync_tables(apply_default_groups=True)
            transaction.on_commit(seed_service.invalidate_all_permission_cache)
            transaction.on_commit(lambda: _write_cli_system_log("用户权限管理", "管理员CLI同步权限表"))
        return {
            "data": {
                "permissionCount": PermissionCode.objects.count(),
                "roleCount": PermissionGroup.objects.count(),
            }
        }

    def permissions_list(self, search: str = "") -> dict[str, Any]:
        """列出合并了模块清单与数据库记录的权限目录。

        Args:
            search: 可选的忽略大小写搜索关键字。

        Returns:
            包含 ``count`` 和 ``items`` 的结果载荷。
        """
        items = list_permission_catalog(search=search)
        return {"data": {"count": len(items), "items": items}}

    def roles_list(self, search: str = "") -> dict[str, Any]:
        """列出权限组，可选按名称子串过滤。

        Args:
            search: 可选的忽略大小写名称过滤关键字。

        Returns:
            包含 ``count`` 和序列化 ``items`` 的结果载荷。
        """
        qs = PermissionGroup.objects.all().order_by("id")
        if search:
            qs = qs.filter(name__icontains=search)
        items = [_serialize_role(item) for item in qs]
        return {"data": {"count": len(items), "items": items}}

    def roles_get(self, *, role_ref: Any) -> dict[str, Any]:
        """按 ID 或 key 获取单个角色。

        Args:
            role_ref: 角色 ID 或 key。

        Returns:
            包含序列化角色 ``item`` 的结果载荷。

        Raises:
            AdminCLIError: 当角色不存在时抛出。
        """
        role = _resolve_role(role_ref)
        if role is None:
            raise AdminCLIError("角色不存在")
        return {"data": {"item": _serialize_role(role)}}

    def roles_create(self, payload: dict[str, Any]) -> dict[str, Any]:
        """创建新权限组并可选初始化授权。

        Args:
            payload: 角色字段，包含 ``name`` 及可选的 ``key``、``nameKey``、
                ``disable`` 和 ``permissions``。

        Returns:
            包含已创建或预览角色 ``item`` 的结果载荷。

        Raises:
            AdminCLIError: 当必填字段缺失、名称/键冲突或存在未知权限编码时抛出。
        """
        name = str(payload.get("name") or "").strip()
        if not name:
            raise AdminCLIError("name 不能为空")
        key = str(payload.get("key") or "").strip() or _derive_role_key(name)
        name_key = str(payload.get("nameKey") or payload.get("name_key") or "").strip()
        disable = _parse_bool(payload.get("disable", False), "disable")
        permissions = payload.get("permissions", [])
        permissions = _normalize_str_list(permissions, "permissions")
        _ensure_permissions_synced()
        permissions = _expand_permission_codes(permissions)

        if PermissionGroup.objects.filter(name=name).exists():
            raise AdminCLIError("角色名已存在")

        existing_role = PermissionGroup.objects.filter(key=key).first()
        if existing_role is not None:
            raise AdminCLIError("角色 key 已存在，请使用 roles grant 为已有角色授权")

        permission_items = list(PermissionCode.objects.filter(code__in=permissions))
        if len(permission_items) != len(set(permissions)):
            known_codes = {item.code for item in permission_items}
            unknown = [code for code in permissions if code not in known_codes]
            raise AdminCLIError(f"未知权限编码: {', '.join(unknown)}")

        actor = _resolve_default_actor()
        if self.dry_run:
            return {
                "dryRun": True,
                "data": {
                    "wouldCreate": True,
                    "item": {
                        "id": None,
                        "key": key,
                        "name": name,
                        "nameKey": name_key,
                        "disable": disable,
                        "builtin": False,
                        "creator": actor.userName if actor else None,
                        "creatorId": actor.id if actor else None,
                        "permissions": permissions,
                    },
                },
            }
        with transaction.atomic():
            _acquire_inheritance_graph_lock()
            if PermissionGroup.objects.filter(name=name).exists():
                raise AdminCLIError("角色名已存在")
            if PermissionGroup.objects.filter(key=key).exists():
                raise AdminCLIError("角色 key 已存在，请使用 roles grant 为已有角色授权")
            role = PermissionGroup.objects.create(
                key=key,
                name=name,
                name_key=name_key,
                creator=actor,
                disable=disable,
                builtin=False,
            )
            for permission in permission_items:
                GroupPermissionNode.objects.update_or_create(group=role, node=permission.code, context_hash="global", defaults={"value": True, "contexts": {}})
            transaction.on_commit(lambda: _write_cli_system_log("用户权限管理", f"管理员CLI创建角色: {role.name}"))

        return {"data": {"item": _serialize_role(role)}}

    def roles_update(self, *, role_ref: Any, payload: dict[str, Any]) -> dict[str, Any]:
        """更新角色属性，并可选整体替换其权限列表。

        Args:
            role_ref: 目标角色 ID 或 key。
            payload: 待更新的部分角色字段。

        Returns:
            包含更新后或预览角色 ``item`` 及 ``changedFields`` 的结果载荷。

        Raises:
            AdminCLIError: 当角色不存在、不可修改、名称冲突或存在未知权限编码时抛出。
        """
        role = _resolve_role(role_ref)
        if role is None:
            raise AdminCLIError("角色不存在")
        if _is_immutable_role(role):
            raise AdminCLIError("内置角色不允许修改")

        changed = []
        name = payload.get("name")
        if name is not None:
            name = str(name).strip()
            if not name:
                raise AdminCLIError("name 不能为空")
            if name != role.name:
                if PermissionGroup.objects.exclude(id=role.id).filter(name=name).exists():
                    raise AdminCLIError("角色名已存在")
                role.name = name
                changed.append("name")

        name_key = payload.get("nameKey", payload.get("name_key"))
        if name_key is not None:
            name_key = str(name_key).strip()
            if name_key != role.name_key:
                role.name_key = name_key
                changed.append("name_key")

        if "disable" in payload:
            disable = _parse_bool(payload.get("disable"), "disable")
            if disable != role.disable:
                role.disable = disable
                changed.append("disable")

        permissions_present = "permissions" in payload
        if permissions_present:
            permissions = _normalize_str_list(payload.get("permissions", []), "permissions")
            _ensure_permissions_synced()
            permissions = _expand_permission_codes(permissions)
            permission_items = list(PermissionCode.objects.filter(code__in=permissions))
            if len(permission_items) != len(set(permissions)):
                known_codes = {item.code for item in permission_items}
                unknown = [code for code in permissions if code not in known_codes]
                raise AdminCLIError(f"未知权限编码: {', '.join(unknown)}")

        if self.dry_run:
            preview = _serialize_role(role)
            if name is not None and name.strip() and name.strip() != role.name:
                preview["name"] = name.strip()
            if name_key is not None:
                preview["nameKey"] = name_key
            if "disable" in payload:
                preview["disable"] = _parse_bool(payload.get("disable"), "disable")
            if permissions_present:
                preview["permissions"] = permissions
            return {"dryRun": True, "data": {"wouldUpdate": True, "item": preview, "changedFields": changed + (["permissions"] if permissions_present else [])}}

        with transaction.atomic():
            _lock_cli_role(role.id)
            if "name" in changed and PermissionGroup.objects.exclude(id=role.id).filter(name=role.name).exists():
                raise AdminCLIError("角色名已存在")
            if changed:
                role.save(update_fields=changed)
            if permissions_present:
                role.permission_nodes.all().delete()
                for permission in permission_items:
                    GroupPermissionNode.objects.update_or_create(group=role, node=permission.code, context_hash="global", defaults={"value": True, "contexts": {}})
            if changed or permissions_present:
                _bump_group_revision(role.id)
                role.refresh_from_db()
            transaction.on_commit(PermissionSeedService().invalidate_all_permission_cache)
            transaction.on_commit(lambda: _write_cli_system_log("用户权限管理", f"管理员CLI更新角色: {role.name}"))

        return {"data": {"item": _serialize_role(role), "changedFields": changed}}

    def roles_delete(self, *, role_ref: Any, force: bool = False) -> dict[str, Any]:
        """删除权限组，可选级联移除用户成员关系。

        Args:
            role_ref: 目标角色 ID 或 key。
            force: 为 True 时在删除前移除关联的用户角色分配。

        Returns:
            描述已删除或预览角色的结果载荷。

        Raises:
            AdminCLIError: 当角色不存在、不可修改、未确认或仍被引用且未指定 ``force`` 时抛出。
        """
        role = _resolve_role(role_ref)
        if role is None:
            raise AdminCLIError("角色不存在")
        if self.dry_run:
            return {"dryRun": True, "data": {"wouldDelete": True, "item": _serialize_role(role)}}
        if not self.yes:
            raise AdminCLIError("删除角色需要加 --yes")
        if _is_immutable_role(role):
            raise AdminCLIError("内置角色不允许删除")
        if UserGroupMembership.objects.filter(group=role).exists():
            if not force:
                raise AdminCLIError("角色正在被用户使用，无法删除（加 --force 级联删除）")

        role_name = role.name
        role_id = role.id
        with transaction.atomic():
            role = _lock_cli_role(role_id)
            if not force and UserGroupMembership.objects.filter(group=role).exists():
                raise AdminCLIError("角色正在被用户使用，无法删除（加 --force 级联删除）")
            if force:
                UserGroupMembership.objects.filter(group=role).delete()
            role.delete()
            transaction.on_commit(PermissionSeedService().invalidate_all_permission_cache)
            transaction.on_commit(lambda: _write_cli_system_log("用户权限管理", f"管理员CLI删除角色: {role_name}"))

        return {"data": {"deleted": True, "roleId": role_id, "roleName": role_name}}

    def roles_grant(self, *, role_ref: Any, permissions: Iterable[str]) -> dict[str, Any]:
        """向可变角色授予一个或多个权限。

        Args:
            role_ref: 目标角色 ID 或 key。
            permissions: 待授予的权限编码可迭代对象。

        Returns:
            包含更新后或预览角色 ``item`` 的结果载荷。

        Raises:
            AdminCLIError: 当角色不存在、不可修改或存在未知权限编码时抛出。
        """
        role = _resolve_role(role_ref)
        if role is None:
            raise AdminCLIError("角色不存在")
        if _is_immutable_role(role):
            raise AdminCLIError("内置角色不允许修改")
        permission_codes = _normalize_str_list(list(permissions), "permissions")
        _ensure_permissions_synced()
        permission_codes = _expand_permission_codes(permission_codes)
        permission_items = list(PermissionCode.objects.filter(code__in=permission_codes))
        if len(permission_items) != len(set(permission_codes)):
            known_codes = {item.code for item in permission_items}
            unknown = [code for code in permission_codes if code not in known_codes]
            raise AdminCLIError(f"未知权限编码: {', '.join(unknown)}")

        if self.dry_run:
            preview = _serialize_role(role)
            preview_permissions = list(preview["permissions"])
            for permission in permission_codes:
                if permission not in preview_permissions:
                    preview_permissions.append(permission)
            preview["permissions"] = sorted(preview_permissions)
            return {"dryRun": True, "data": {"wouldGrant": True, "item": preview}}

        with transaction.atomic():
            role = _lock_cli_role(role.id)
            for permission in permission_items:
                GroupPermissionNode.objects.update_or_create(group=role, node=permission.code, context_hash="global", defaults={"value": True, "contexts": {}})
            _bump_group_revision(role.id)
            role.refresh_from_db()
            transaction.on_commit(PermissionSeedService().invalidate_all_permission_cache)
            transaction.on_commit(lambda: _write_cli_system_log("用户权限管理", f"管理员CLI为角色授权: {role.name}"))

        return {"data": {"item": _serialize_role(role)}}

    def roles_revoke(self, *, role_ref: Any, permissions: Iterable[str]) -> dict[str, Any]:
        """从可变角色撤销一个或多个权限。

        Args:
            role_ref: 目标角色 ID 或 key。
            permissions: 待撤销的权限编码可迭代对象。

        Returns:
            包含更新后或预览角色 ``item`` 的结果载荷。

        Raises:
            AdminCLIError: 当角色不存在或不可修改时抛出。
        """
        role = _resolve_role(role_ref)
        if role is None:
            raise AdminCLIError("角色不存在")
        if _is_immutable_role(role):
            raise AdminCLIError("内置角色不允许修改")
        permission_codes = _normalize_str_list(list(permissions), "permissions")
        if self.dry_run:
            preview = _serialize_role(role)
            preview["permissions"] = [code for code in preview["permissions"] if code not in set(permission_codes)]
            return {"dryRun": True, "data": {"wouldRevoke": True, "item": preview}}
        with transaction.atomic():
            role = _lock_cli_role(role.id)
            GroupPermissionNode.objects.filter(group=role, node__in=permission_codes).delete()
            _bump_group_revision(role.id)
            role.refresh_from_db()
            transaction.on_commit(PermissionSeedService().invalidate_all_permission_cache)
            transaction.on_commit(lambda: _write_cli_system_log("用户权限管理", f"管理员CLI撤销角色权限: {role.name}"))

        return {"data": {"item": _serialize_role(role)}}

    def users_list(self, search: str = "") -> dict[str, Any]:
        """列出用户，可选按用户名子串过滤。

        Args:
            search: 可选的忽略大小写用户名过滤关键字。

        Returns:
            包含 ``count`` 和序列化 ``items`` 的结果载荷。
        """
        qs = User.objects.all().order_by("id")
        if search:
            qs = qs.filter(userName__icontains=search)
        items = [_serialize_user(item) for item in qs]
        return {"data": {"count": len(items), "items": items}}

    def users_get(self, *, user_ref: Any) -> dict[str, Any]:
        """按 ID 或用户名获取单个用户。

        Args:
            user_ref: 用户 ID 或用户名。

        Returns:
            包含序列化用户 ``item`` 的结果载荷。

        Raises:
            AdminCLIError: 当用户不存在时抛出。
        """
        user = _resolve_user(user_ref)
        if user is None:
            raise AdminCLIError("用户不存在")
        return {"data": {"item": _serialize_user(user)}}

    def users_create(self, payload: dict[str, Any]) -> dict[str, Any]:
        """创建用户账户并可选分配初始角色。

        Args:
            payload: 用户属性字典，包含 ``userName``、``password`` 以及可选的
                资料字段和角色引用。

        Returns:
            包含已创建或预览用户 ``item`` 的结果载荷。

        Raises:
            AdminCLIError: 当校验失败、唯一字段冲突或角色不存在时抛出。
        """
        user_name = str(payload.get("userName") or payload.get("user_name") or "").strip()
        real_name = payload.get("realName", payload.get("real_name"))
        email = payload.get("email")
        password = str(payload.get("password") or "").strip()
        disable = _parse_bool(payload.get("disable", False), "disable")
        max_login_devices = _parse_positive_int(payload.get("maxLoginDevices", 3), "maxLoginDevices", max_value=50)
        role_ref = payload.get("roleId")
        if role_ref in (None, "", 0, "0"):
            role_ref = payload.get("role_id")
        if role_ref in (None, "", 0, "0"):
            role_ref = payload.get("roleKey")
        if role_ref in (None, "", 0, "0"):
            role_ref = payload.get("role_key")

        if not user_name:
            raise AdminCLIError("userName 不能为空")
        if not password:
            raise AdminCLIError("password 不能为空")
        if username_exists(user_name):
            raise AdminCLIError("用户已存在")
        if real_name is not None:
            real_name = str(real_name).strip() or None
            if real_name and real_name_exists(real_name):
                raise AdminCLIError("真实姓名已被使用")
        if email is not None:
            email = str(email).strip() or None
            if email and email_exists(email):
                raise AdminCLIError("邮箱已被使用")
        if max_login_devices is None:
            max_login_devices = 3

        password_level = int(apps.get_app_config("setting").get_config().security.password_level)
        ok, rule = verifyPasswordRules(password, password_level)
        if not ok:
            raise AdminCLIError(f"密码不符合安全要求（{rule}）")
        hashed_password, salt = encrypt_password(password)

        role = _resolve_role(role_ref)
        if role_ref not in (None, "", 0, "0") and role is None:
            raise AdminCLIError("角色不存在")

        user = User(
            userName=user_name,
            realName=real_name,
            email=email,
            password=hashed_password,
            passwordSalt=salt,
            disable=disable,
            maxLoginDevices=max_login_devices,
        )
        _validate_user_instance(user)

        if self.dry_run:
            preview = {
                "id": None,
                "userName": user_name,
                "realName": real_name,
                "email": email,
                "disable": disable,
                "isNewUser": True,
                "maxLoginDevices": max_login_devices,
                "roleId": role.id if role else None,
                "roleKey": role.key if role else None,
                "roleName": role.name if role else None,
            }
            return {"dryRun": True, "data": {"wouldCreate": True, "item": preview}}

        with transaction.atomic():
            _acquire_inheritance_graph_lock()
            if role is not None:
                role = _lock_cli_role(role.id, mutable=False)
            user.save()
            if role is not None:
                UserGroupMembership.objects.filter(user=user).delete()
                UserGroupMembership.objects.get_or_create(user=user, group=role, context_hash="global", defaults={"contexts": {}})
            _bump_user_revision(user.id)
            transaction.on_commit(PermissionSeedService().invalidate_all_permission_cache)
            transaction.on_commit(screenUtil.new_user)
            transaction.on_commit(lambda: _write_cli_system_log("用户管理", f"管理员CLI创建用户: {user.userName}"))

        return {"data": {"item": _serialize_user(user)}}

    def users_update(self, *, user_ref: Any, payload: dict[str, Any]) -> dict[str, Any]:
        """更新用户资料字段、密码、启用状态或角色成员关系。

        Args:
            user_ref: 目标用户 ID 或用户名。
            payload: 待更新的部分用户字段。

        Returns:
            包含更新后或预览用户 ``item`` 及 ``changedFields`` 的结果载荷。

        Raises:
            AdminCLIError: 当用户或角色不存在、校验失败或尝试禁用 ID 为 1 的账户时抛出。
        """
        user = _resolve_user(user_ref)
        if user is None:
            raise AdminCLIError("用户不存在")

        changed = []
        password_to_write = None
        if "userName" in payload or "user_name" in payload:
            new_user_name = str(payload.get("userName", payload.get("user_name")) or "").strip()
            if not new_user_name:
                raise AdminCLIError("userName 不能为空")
            if new_user_name != user.userName:
                if username_exists(new_user_name):
                    raise AdminCLIError("用户已存在")
                user.userName = new_user_name
                changed.append("userName")

        if "realName" in payload or "real_name" in payload:
            new_real_name = payload.get("realName", payload.get("real_name"))
            new_real_name = None if new_real_name in (None, "") else str(new_real_name).strip() or None
            if new_real_name != user.realName:
                if new_real_name and real_name_exists(new_real_name):
                    raise AdminCLIError("真实姓名已被使用")
                user.realName = new_real_name
                changed.append("realName")

        if "email" in payload:
            new_email = payload.get("email")
            new_email = None if new_email in (None, "") else str(new_email).strip() or None
            if new_email != user.email:
                if new_email and email_exists(new_email):
                    raise AdminCLIError("邮箱已被使用")
                user.email = new_email
                changed.append("email")

        if "password" in payload:
            password = str(payload.get("password") or "").strip()
            if not password:
                raise AdminCLIError("password 不能为空")
            password_level = int(apps.get_app_config("setting").get_config().security.password_level)
            ok, rule = verifyPasswordRules(password, password_level)
            if not ok:
                raise AdminCLIError(f"密码不符合安全要求（{rule}）")
            password_to_write = password
            changed.append("password")

        if "disable" in payload:
            disable = _parse_bool(payload.get("disable"), "disable")
            if user.id == 1 and disable:
                raise AdminCLIError("不能禁用 id 为 1 的账户")
            if disable != user.disable:
                user.disable = disable
                changed.append("disable")

        if "maxLoginDevices" in payload:
            max_login_devices = _parse_positive_int(payload.get("maxLoginDevices"), "maxLoginDevices", max_value=50)
            if max_login_devices is None:
                raise AdminCLIError("maxLoginDevices 不能为空")
            if max_login_devices != user.maxLoginDevices:
                user.maxLoginDevices = max_login_devices
                changed.append("maxLoginDevices")

        role_present = any(key in payload for key in ("roleId", "role_id", "roleKey", "role_key"))
        new_role = None
        if role_present:
            role_ref = payload.get("roleId")
            if role_ref in (None, "", 0, "0"):
                role_ref = payload.get("role_id")
            if role_ref in (None, "", 0, "0"):
                role_ref = payload.get("roleKey")
            if role_ref in (None, "", 0, "0"):
                role_ref = payload.get("role_key")
            new_role = _resolve_role(role_ref)
            if role_ref not in (None, "", 0, "0") and new_role is None:
                raise AdminCLIError("角色不存在")

        _validate_user_instance(user)

        if self.dry_run:
            preview = _serialize_user(user)
            if "userName" in payload or "user_name" in payload:
                preview["userName"] = str(payload.get("userName", payload.get("user_name")) or "").strip()
            if "realName" in payload or "real_name" in payload:
                preview["realName"] = None if payload.get("realName", payload.get("real_name")) in (None, "") else str(payload.get("realName", payload.get("real_name"))).strip()
            if "email" in payload:
                preview["email"] = None if payload.get("email") in (None, "") else str(payload.get("email")).strip()
            if "disable" in payload:
                preview["disable"] = _parse_bool(payload.get("disable"), "disable")
            if "maxLoginDevices" in payload:
                preview["maxLoginDevices"] = _parse_positive_int(payload.get("maxLoginDevices"), "maxLoginDevices", max_value=50)
            if role_present:
                preview["roleId"] = new_role.id if new_role else None
                preview["roleKey"] = new_role.key if new_role else None
                preview["roleName"] = new_role.name if new_role else None
            return {"dryRun": True, "data": {"wouldUpdate": True, "item": preview, "changedFields": changed + (["role"] if role_present else [])}}

        with transaction.atomic():
            _acquire_inheritance_graph_lock()
            if new_role is not None:
                new_role = _lock_cli_role(new_role.id, mutable=False)
            _lock_cli_user(user.id)
            if changed:
                user.save(update_fields=changed)
            if password_to_write:
                write_user_new_password_to_database(user, password_to_write)
                _clear_new_user_flag(user)
            if role_present:
                UserGroupMembership.objects.filter(user=user).delete()
                if new_role is not None:
                    UserGroupMembership.objects.get_or_create(user=user, group=new_role, context_hash="global", defaults={"contexts": {}})
                _bump_user_revision(user.id)
                changed.append("role")
            transaction.on_commit(PermissionSeedService().invalidate_all_permission_cache)
            transaction.on_commit(lambda: cache.delete(f"user_disabled:{user.id}"))
            transaction.on_commit(lambda: _write_cli_system_log("用户管理", f"管理员CLI更新用户: {user.userName}"))

        return {"data": {"item": _serialize_user(user), "changedFields": changed}}

    def users_set_password(self, *, user_ref: Any, password: str) -> dict[str, Any]:
        """重置用户密码并清除首次登录标记。

        Args:
            user_ref: 目标用户 ID 或用户名。
            password: 需通过安全策略校验的新明文密码。

        Returns:
            包含更新后或预览用户 ``item`` 的结果载荷。

        Raises:
            AdminCLIError: 当用户不存在或密码不符合安全策略时抛出。
        """
        user = _resolve_user(user_ref)
        if user is None:
            raise AdminCLIError("用户不存在")
        password = str(password or "").strip()
        if not password:
            raise AdminCLIError("password 不能为空")
        password_level = int(apps.get_app_config("setting").get_config().security.password_level)
        ok, rule = verifyPasswordRules(password, password_level)
        if not ok:
            raise AdminCLIError(f"密码不符合安全要求（{rule}）")
        if self.dry_run:
            return {"dryRun": True, "data": {"wouldChangePassword": True, "item": _serialize_user(user)}}
        with transaction.atomic():
            user = _lock_cli_user(user.id)
            write_user_new_password_to_database(user, password)
            _clear_new_user_flag(user)
            transaction.on_commit(PermissionSeedService().invalidate_all_permission_cache)
            transaction.on_commit(lambda: _write_cli_system_log("用户管理", f"管理员CLI重置用户密码: {user.userName}"))
        return {"data": {"item": _serialize_user(user)}}

    def users_assign_role(self, *, user_ref: Any, role_ref: Any) -> dict[str, Any]:
        """将用户的权限组成员关系替换为指定角色。

        Args:
            user_ref: 目标用户 ID 或用户名。
            role_ref: 目标角色 ID 或 key。

        Returns:
            包含更新后或预览用户 ``item`` 的结果载荷。

        Raises:
            AdminCLIError: 当用户或角色不存在时抛出。
        """
        user = _resolve_user(user_ref)
        if user is None:
            raise AdminCLIError("用户不存在")
        role = _resolve_role(role_ref)
        if role is None:
            raise AdminCLIError("角色不存在")
        if self.dry_run:
            preview = _serialize_user(user)
            preview["roleId"] = role.id
            preview["roleKey"] = role.key
            preview["roleName"] = role.name
            return {"dryRun": True, "data": {"wouldAssign": True, "item": preview}}
        with transaction.atomic():
            role = _lock_cli_role(role.id, mutable=False)
            user = _lock_cli_user(user.id)
            UserGroupMembership.objects.filter(user=user).delete()
            UserGroupMembership.objects.get_or_create(user=user, group=role, context_hash="global", defaults={"contexts": {}})
            _bump_user_revision(user.id)
            transaction.on_commit(PermissionSeedService().invalidate_all_permission_cache)
            transaction.on_commit(lambda: _write_cli_system_log("用户管理", f"管理员CLI修改用户角色: {user.userName} -> {role.name}"))
        return {"data": {"item": _serialize_user(user)}}

    def users_revoke_role(self, *, user_ref: Any, role_ref: Any) -> dict[str, Any]:
        """移除用户的指定角色成员关系。

        Args:
            user_ref: 目标用户 ID 或用户名。
            role_ref: 待撤销的角色 ID 或 key。

        Returns:
            包含更新后或预览用户 ``item`` 的结果载荷。

        Raises:
            AdminCLIError: 当用户或角色不存在时抛出。
        """
        user = _resolve_user(user_ref)
        if user is None:
            raise AdminCLIError("用户不存在")
        role = _resolve_role(role_ref)
        if role is None:
            raise AdminCLIError("角色不存在")
        if self.dry_run:
            preview = _serialize_user(user)
            preview["roleId"] = None
            preview["roleKey"] = None
            preview["roleName"] = None
            return {"dryRun": True, "data": {"wouldRevoke": True, "item": preview}}
        with transaction.atomic():
            role = _lock_cli_role(role.id, mutable=False)
            user = _lock_cli_user(user.id)
            UserGroupMembership.objects.filter(user=user, group=role).delete()
            _bump_user_revision(user.id)
            transaction.on_commit(PermissionSeedService().invalidate_all_permission_cache)
            transaction.on_commit(lambda: _write_cli_system_log("用户管理", f"管理员CLI撤销用户角色: {user.userName} - {role.name}"))
        return {"data": {"item": _serialize_user(user)}}

    def users_delete(self, *, user_ref: Any) -> dict[str, Any]:
        """删除非受保护的用户账户。

        Args:
            user_ref: 目标用户 ID 或用户名。

        Returns:
            描述已删除或预览用户的结果载荷。

        Raises:
            AdminCLIError: 当用户不存在、未确认、ID 为 1 或拥有 ``super_admin`` 角色时抛出。
        """
        user = _resolve_user(user_ref)
        if user is None:
            raise AdminCLIError("用户不存在")
        if self.dry_run:
            return {"dryRun": True, "data": {"wouldDelete": True, "item": _serialize_user(user)}}
        if not self.yes:
            raise AdminCLIError("删除用户需要加 --yes")
        if user.id == 1:
            raise AdminCLIError("不能删除 id 为 1 的账户")
        if UserGroupMembership.objects.filter(user=user, group__key="super_admin").exists():
            raise AdminCLIError("不能删除拥有 super_admin 角色的用户")

        user_id = user.id
        user_name = user.userName
        with transaction.atomic():
            user = _lock_cli_user(user_id)
            if UserGroupMembership.objects.filter(user=user, group__key="super_admin").exists():
                raise AdminCLIError("不能删除拥有 super_admin 角色的用户")
            user.delete()
            transaction.on_commit(PermissionSeedService().invalidate_all_permission_cache)
            transaction.on_commit(screenUtil.remove_user)
            transaction.on_commit(lambda: _write_cli_system_log("用户管理", f"管理员CLI删除用户: {user_name}"))
        return {"data": {"deleted": True, "userId": user_id, "userName": user_name}}

    def nodes_list(self, search: str = "") -> dict[str, Any]:
        """列出已注册节点，可选按名称子串过滤。

        Args:
            search: 可选的忽略大小写节点名过滤关键字。

        Returns:
            包含 ``count`` 和序列化 ``items`` 的结果载荷。
        """
        qs = Node.objects.all().select_related("group", "creator").prefetch_related("tags").order_by("name")
        if search:
            qs = qs.filter(name__icontains=search)
        items = [_serialize_node(item) for item in qs]
        return {"data": {"count": len(items), "items": items}}

    def nodes_get(self, *, node_ref: Any) -> dict[str, Any]:
        """按 UUID 获取单个节点。

        Args:
            node_ref: 节点 UUID。

        Returns:
            包含序列化节点 ``item`` 的结果载荷。

        Raises:
            AdminCLIError: 当节点不存在时抛出。
        """
        node = _resolve_node(node_ref)
        if node is None:
            raise AdminCLIError("节点不存在")
        return {"data": {"item": _serialize_node(node)}}

    def nodes_create(self, payload: dict[str, Any]) -> dict[str, Any]:
        """创建节点记录并生成凭证，可选关联组与标签。

        Args:
            payload: 节点字段，包含 ``name`` 以及可选的 ``description``、
                ``groupId``、``tags`` 和认证限制字段。

        Returns:
            包含已创建节点、生成 Token 及 ``serverHost`` 的结果载荷；启用
            ``dry_run`` 时返回预览数据。

        Raises:
            AdminCLIError: 当校验失败、名称已存在或节点组不存在时抛出。
        """
        name = str(payload.get("name") or payload.get("node_name") or "").strip()
        description = payload.get("description", payload.get("node_description", ""))
        group_id = payload.get("groupId", payload.get("group_id", payload.get("node_group")))
        tags = payload.get("tags", payload.get("node_tags", []))

        if not name:
            raise AdminCLIError("name 不能为空")
        if NodeRepository.exists_by_name(name):
            raise AdminCLIError("节点已存在")
        if group_id in ("", None, 0, "0"):
            group_id = None
        else:
            group_id = _parse_positive_int(group_id, "group_id")
        if group_id and not NodeRepository.group_exists(group_id):
            raise AdminCLIError("节点组不存在")

        auth_enable, auth_method, auth_value = _extract_node_auth(payload, allow_missing=True)
        if auth_enable is None:
            auth_enable = False
        tags_list = _normalize_str_list(tags, "tags")
        if self.dry_run:
            preview = {
                "uuid": None,
                "name": name,
                "description": str(description or ""),
                "groupId": group_id,
                "groupName": None,
                "tags": tags_list,
                "authRestrictions": {
                    "enable": auth_enable,
                    "method": auth_method if auth_enable else None,
                    "methodName": NODE_AUTH_METHODS.get(auth_method) if auth_enable else None,
                    "value": auth_value if auth_enable else None,
                },
            }
            return {"dryRun": True, "data": {"wouldCreate": True, "item": preview, "serverHost": apps.get_app_config("setting").get_config().base.website_url}}

        token = secrets.token_hex(32)
        hashed_token, salt = encrypt_password(token)
        actor = _resolve_default_actor()

        with transaction.atomic():
            node = Node.objects.create(
                name=name,
                description=str(description or ""),
                token_hash=hashed_token,
                token_salt=salt,
                creator=actor,
                auth_restrictions_enable=auth_enable,
                auth_restrictions_method=auth_method if auth_enable else None,
                auth_restrictions_value=auth_value if auth_enable else None,
            )
            if group_id:
                group = NodeRepository.get_group_by_id(group_id)
                NodeRepository.set_primary_group(node, group)
            if tags_list:
                NodeRepository.replace_tags(node, tags_list)
            init_node_alarm_setting(node)
            ciphertext = encrypt_node_token_secret(token)
            NodeRepository.save_token_ciphertext(node, ciphertext)
            transaction.on_commit(lambda: cache.set(f"node_token_{node.uuid}", token, timeout=NODE_TOKEN_CACHE_TTL_SECONDS))
            transaction.on_commit(screenUtil.reset_cache)
            transaction.on_commit(lambda: _write_cli_system_log("节点管理", f"管理员CLI创建节点: {node.name}"))

        return {
            "data": {
                "item": _serialize_node(node),
                "token": token,
                "serverHost": apps.get_app_config("setting").get_config().base.website_url,
            }
        }

    def nodes_update(self, *, node_ref: Any, payload: dict[str, Any]) -> dict[str, Any]:
        """更新节点基本信息、所属组、标签或认证限制。

        Args:
            node_ref: 目标节点 UUID。
            payload: 待更新的部分节点字段。

        Returns:
            包含更新后或预览节点 ``item`` 及 ``changedFields`` 的结果载荷。

        Raises:
            AdminCLIError: 当节点或组不存在，或字段校验失败时抛出。
        """
        node = _resolve_node(node_ref)
        if node is None:
            raise AdminCLIError("节点不存在")

        changed = []
        new_name = None
        if "name" in payload or "node_name" in payload:
            new_name = str(payload.get("name", payload.get("node_name")) or "").strip()
            if not new_name:
                raise AdminCLIError("name 不能为空")
            if new_name != node.name:
                if NodeRepository.exists_by_name(new_name):
                    raise AdminCLIError("节点已存在")
                changed.append("name")

        new_description = None
        if "description" in payload or "node_desc" in payload or "node_description" in payload:
            new_description = payload.get("description", payload.get("node_desc", payload.get("node_description")))
            new_description = "" if new_description in (None, "") else str(new_description)
            if new_description != (node.description or ""):
                changed.append("description")

        group = None
        group_id = None
        if "groupId" in payload or "group_id" in payload or "node_group" in payload:
            group_id = payload.get("groupId", payload.get("group_id", payload.get("node_group")))
            if group_id in ("", None, 0):
                group = None
            else:
                group_id = _parse_positive_int(group_id, "group_id")
                if not NodeRepository.group_exists(group_id):
                    raise AdminCLIError("节点组不存在")
                group = NodeRepository.get_group_by_id(group_id)
            changed.append("group")

        tags_list = None
        if "tags" in payload or "node_tags" in payload:
            tags = payload.get("tags", payload.get("node_tags", []))
            tags_list = _normalize_str_list(tags, "tags")
            changed.append("tags")

        auth_enable = None
        auth_method = None
        auth_value = None
        auth_present = any(key in payload for key in ("auth_restrictions", "node_auth_restrictions", "auth", "auth_enable", "auth_method", "auth_value"))
        if auth_present:
            auth_enable, auth_method, auth_value = _extract_node_auth(payload, allow_missing=False)
            changed.append("authRestrictions")

        if self.dry_run:
            preview = _serialize_node(node)
            if new_name is not None:
                preview["name"] = new_name
            if new_description is not None:
                preview["description"] = new_description
            if "groupId" in payload or "group_id" in payload or "node_group" in payload:
                preview["groupId"] = None if group is None else group.id
                preview["groupName"] = None if group is None else group.name
            if tags_list is not None:
                preview["tags"] = tags_list
            if auth_present:
                preview["authRestrictions"] = {
                    "enable": bool(auth_enable),
                    "method": auth_method,
                    "methodName": NODE_AUTH_METHODS.get(auth_method),
                    "value": auth_value,
                }
            return {"dryRun": True, "data": {"wouldUpdate": True, "item": preview, "changedFields": changed}}

        with transaction.atomic():
            if new_name is not None or new_description is not None:
                NodeRepository.update_basic_info(node, name=new_name, description=new_description)
            if "groupId" in payload or "group_id" in payload or "node_group" in payload:
                NodeRepository.set_primary_group(node, group)
            if tags_list is not None:
                NodeRepository.replace_tags(node, tags_list)
            if auth_present:
                NodeRepository.update_auth_restrictions(
                    node,
                    enable=bool(auth_enable),
                    method=auth_method,
                    value=auth_value,
                )
            transaction.on_commit(screenUtil.reset_cache)
            transaction.on_commit(lambda: _write_cli_system_log("节点管理", f"管理员CLI更新节点: {node.name}"))

        return {"data": {"item": _serialize_node(node), "changedFields": changed}}

    def nodes_reset_token(self, *, node_ref: Any) -> dict[str, Any]:
        """为节点重新生成并持久化新的认证 Token。

        Args:
            node_ref: 目标节点 UUID。

        Returns:
            包含节点 UUID 与新明文 Token 的结果载荷，或预览数据。

        Raises:
            AdminCLIError: 当节点不存在或未传 ``yes`` 确认时抛出。
        """
        node = _resolve_node(node_ref)
        if node is None:
            raise AdminCLIError("节点不存在")
        if self.dry_run:
            return {"dryRun": True, "data": {"wouldResetToken": True, "item": _serialize_node(node)}}
        if not self.yes:
            raise AdminCLIError("重置节点 Token 需要加 --yes")
        token = secrets.token_hex(32)
        hashed_token, salt = encrypt_password(token)
        with transaction.atomic():
            node.token_hash = hashed_token
            node.token_salt = salt
            node.save(update_fields=["token_hash", "token_salt"])
            ciphertext = encrypt_node_token_secret(token)
            NodeRepository.save_token_ciphertext(node, ciphertext)
            transaction.on_commit(lambda: cache.set(f"node_token_{node.uuid}", token, timeout=NODE_TOKEN_CACHE_TTL_SECONDS))
            transaction.on_commit(lambda: _write_cli_system_log("节点管理", f"管理员CLI重置节点Token: {node.name}"))
        return {"data": {"uuid": str(node.uuid), "token": token}}

    def nodes_delete(self, *, node_ref: Any) -> dict[str, Any]:
        """删除节点并在事务提交后清理其运行时缓存状态。

        Args:
            node_ref: 目标节点 UUID。

        Returns:
            描述已删除或预览节点的结果载荷。

        Raises:
            AdminCLIError: 当节点不存在或未传 ``yes`` 确认时抛出。
        """
        node = _resolve_node(node_ref)
        if node is None:
            raise AdminCLIError("节点不存在")
        if self.dry_run:
            return {"dryRun": True, "data": {"wouldDelete": True, "item": _serialize_node(node)}}
        if not self.yes:
            raise AdminCLIError("删除节点需要加 --yes")
        node_uuid = str(node.uuid)
        node_name = node.name
        with transaction.atomic():
            node.delete()
            transaction.on_commit(screenUtil.reset_cache)
            from src.apps.node_manager.utils.node_cache import delete_node_usage
            from src.util.cache_keys import CACHE_PREFIX_NODE_CAPABILITIES, CACHE_PREFIX_NODE_SAFE_FLAGS
            transaction.on_commit(lambda: cache.delete(f"node_token_{node_uuid}"))
            transaction.on_commit(lambda: delete_node_usage(node_uuid))
            transaction.on_commit(lambda: cache.delete(f"{CACHE_PREFIX_NODE_SAFE_FLAGS}{node_uuid}"))
            transaction.on_commit(lambda: cache.delete(f"{CACHE_PREFIX_NODE_CAPABILITIES}{node_uuid}"))
            transaction.on_commit(lambda: _write_cli_system_log("节点管理", f"管理员CLI删除节点: {node_name}"))
        return {"data": {"deleted": True, "uuid": node_uuid, "name": node_name}}


def execute_admin_command(*, resource: str, action: str, options: dict[str, Any]) -> dict[str, Any]:
    """将解析后的管理 CLI 命令分发到对应的 AdminCLI 方法。

    Args:
        resource: 资源分组名（``settings``、``permissions``、``roles``、``users`` 或 ``nodes``）。
        action: 资源下的子命令操作名。
        options: 已解析的 CLI 选项字典。

    Returns:
        所调用 AdminCLI 方法返回的结果字典。

    Raises:
        AdminCLIError: 当资源或操作不受支持，或命令执行失败时抛出。
    """
    cli = AdminCLI(dry_run=bool(options.get("dry_run")), yes=bool(options.get("yes")))

    if resource == "settings":
        if action == "get":
            return cli.settings_get()
        if action == "schema":
            return cli.settings_schema()
        if action == "set":
            payload = _load_json_file(_json_source_from_options(options))
            return cli.settings_set(payload)
        raise AdminCLIError(f"不支持的 settings 子命令: {action}")

    if resource == "permissions":
        if action == "validate":
            return cli.permissions_validate()
        if action == "sync":
            return cli.permissions_sync()
        if action == "list":
            return cli.permissions_list(search=options.get("search", ""))
        raise AdminCLIError(f"不支持的 permissions 子命令: {action}")

    if resource == "roles":
        if action == "list":
            return cli.roles_list(search=options.get("search", ""))
        if action == "get":
            return cli.roles_get(role_ref=options.get("id") if options.get("id") is not None else options.get("key"))
        if action == "create":
            payload = _build_role_create_payload(options)
            return cli.roles_create(payload)
        if action == "update":
            payload = _build_role_update_payload(options)
            role_ref = options.get("id") if options.get("id") is not None else options.get("key")
            return cli.roles_update(role_ref=role_ref, payload=payload)
        if action == "delete":
            role_ref = options.get("id") if options.get("id") is not None else options.get("key")
            return cli.roles_delete(role_ref=role_ref, force=options.get("force", False))
        if action == "grant":
            role_ref = options.get("id") if options.get("id") is not None else options.get("key")
            return cli.roles_grant(role_ref=role_ref, permissions=options.get("permissions") or [])
        if action == "revoke":
            role_ref = options.get("id") if options.get("id") is not None else options.get("key")
            return cli.roles_revoke(role_ref=role_ref, permissions=options.get("permissions") or [])
        raise AdminCLIError(f"不支持的 roles 子命令: {action}")

    if resource == "users":
        if action == "list":
            return cli.users_list(search=options.get("search", ""))
        if action == "get":
            return cli.users_get(user_ref=options.get("id") if options.get("id") is not None else options.get("username"))
        if action == "create":
            payload = _build_user_create_payload(options)
            return cli.users_create(payload)
        if action == "update":
            payload = _build_user_update_payload(options)
            return cli.users_update(user_ref=options.get("id"), payload=payload)
        if action == "set-password":
            return cli.users_set_password(user_ref=options.get("id"), password=options.get("password"))
        if action == "assign-role":
            return cli.users_assign_role(user_ref=options.get("id"), role_ref=options.get("role"))
        if action == "revoke-role":
            return cli.users_revoke_role(user_ref=options.get("id"), role_ref=options.get("role"))
        if action == "delete":
            return cli.users_delete(user_ref=options.get("id"))
        raise AdminCLIError(f"不支持的 users 子命令: {action}")

    if resource == "nodes":
        if action == "list":
            return cli.nodes_list(search=options.get("search", ""))
        if action == "get":
            return cli.nodes_get(node_ref=options.get("uuid"))
        if action == "create":
            payload = _load_json_file(_json_source_from_options(options))
            return cli.nodes_create(payload)
        if action == "update":
            payload = _load_json_file(_json_source_from_options(options))
            return cli.nodes_update(node_ref=options.get("uuid"), payload=payload)
        if action == "delete":
            return cli.nodes_delete(node_ref=options.get("uuid"))
        if action == "reset-token":
            return cli.nodes_reset_token(node_ref=options.get("uuid"))
        raise AdminCLIError(f"不支持的 nodes 子命令: {action}")

    raise AdminCLIError(f"不支持的资源: {resource}")


def format_admin_command_result(result: dict[str, Any], *, json_output: bool = False) -> str:
    """将管理 CLI 结果载荷格式化为 JSON 或文本。

    Args:
        result: 命令结果字典。
        json_output: 是否序列化为带缩进的 JSON。

    Returns:
        格式化后的输出字符串。
    """
    return format_command_result(result, json_output=json_output)
