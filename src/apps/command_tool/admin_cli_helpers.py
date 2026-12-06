from __future__ import annotations

import base64
import copy
import hashlib
import json
import re
import secrets
from pathlib import Path
from typing import Any, Iterable

from cryptography.fernet import Fernet
from django.apps import apps
from django.core.exceptions import ValidationError as DjangoValidationError
from django.core.cache import cache
from django.core.serializers.json import DjangoJSONEncoder
from django.db import transaction

from src.apps.core.modules.registry import ModuleManifestRegistry
from src.apps.message.channels import get_message_channel_options, sanitize_message_channel_ids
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
from src.apps.command_tool.permission_catalog import list_permission_catalog
from src.apps.plugin.core.definitions import (
    get_plugin_settings_schema,
    get_plugin_settings_values,
    serialize_setting_value,
    update_plugin_settings,
)
from src.apps.setting.entity.Config import Config, ConfigItem, _BaseConfigGroup
from src.apps.setting.util.Config import dictToConfig, loadConfig as load_setting_config, saveConfig as save_setting_config
from src.apps.screen.utils import screenUtil
from src.apps.user_manager.models import User
from src.apps.user_manager.util.userUtils import email_exists, real_name_exists, username_exists
from src.apps.command_tool.output_format import format_command_result
from src.util.passwordUtils import encrypt_password, verifyPasswordRules


class AdminCLIError(ValueError):
    """管理 CLI 输入或执行错误。"""


NODE_AUTH_METHODS = {
    1: "限制网段",
    2: "限制IP",
    3: "限制MAC",
}

NODE_AUTH_METHOD_ALIASES = {
    "限制网段": 1,
    "限制IP": 2,
    "限制MAC": 3,
    "subnet": 1,
    "ip": 2,
    "mac": 3,
}

NODE_TOKEN_CACHE_TTL_SECONDS = 24 * 60 * 60


def _json_dump(data: Any) -> str:
    return json.dumps(data, ensure_ascii=False, indent=2, cls=DjangoJSONEncoder)


def _load_json_file(path: str) -> dict[str, Any]:
    if path in (None, ""):
        raise AdminCLIError("需要通过 --input 或 --data 提供 JSON")
    if isinstance(path, str):
        text = path.strip()
        if text.startswith("{") or text.startswith("["):
            raw = text
        elif path == "-":
            from sys import stdin

            raw = stdin.read()
        else:
            file_path = Path(path)
            if file_path.exists():
                raw = file_path.read_text(encoding="utf-8")
            else:
                raw = path
    else:
        raise AdminCLIError("JSON 输入必须是字符串或文件路径")

    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise AdminCLIError(f"JSON 解析失败: {exc}") from exc
    if not isinstance(data, dict):
        raise AdminCLIError("JSON 根节点必须是对象")
    return data


def _json_source_from_options(options: dict[str, Any]) -> str:
    source = options.get("input_path")
    if source not in (None, ""):
        return str(source)
    source = options.get("data")
    if source not in (None, ""):
        return str(source)
    raise AdminCLIError("需要通过 --input 或 --data 提供 JSON")


def _option_is_provided(options: dict[str, Any], *names: str) -> bool:
    return any(options.get(name) is not None for name in names)


def _apply_user_role_override(payload: dict[str, Any], role_ref: Any) -> None:
    for key in ("roleId", "role_id", "roleKey", "role_key"):
        payload.pop(key, None)
    payload["roleKey"] = "" if role_ref is None else str(role_ref).strip()


def _build_user_create_payload(options: dict[str, Any]) -> dict[str, Any]:
    payload: dict[str, Any] = {}
    if _option_is_provided(options, "input_path", "data"):
        payload.update(_load_json_file(_json_source_from_options(options)))

    if options.get("username") is not None:
        payload["userName"] = options.get("username")
    if options.get("real_name") is not None:
        payload["realName"] = options.get("real_name")
    if options.get("email") is not None:
        payload["email"] = options.get("email")
    if options.get("password") is not None:
        payload["password"] = options.get("password")
    if options.get("disable") is not None:
        payload["disable"] = options.get("disable")
    if options.get("max_login_devices") is not None:
        payload["maxLoginDevices"] = options.get("max_login_devices")
    if options.get("role") is not None:
        _apply_user_role_override(payload, options.get("role"))
    return payload


def _build_user_update_payload(options: dict[str, Any]) -> dict[str, Any]:
    payload: dict[str, Any] = {}
    if _option_is_provided(options, "input_path", "data"):
        payload.update(_load_json_file(_json_source_from_options(options)))

    if options.get("user_name") is not None:
        payload["userName"] = options.get("user_name")
    if options.get("real_name") is not None:
        payload["realName"] = options.get("real_name")
    if options.get("email") is not None:
        payload["email"] = options.get("email")
    if options.get("password") is not None:
        payload["password"] = options.get("password")
    if options.get("disable") is not None:
        payload["disable"] = options.get("disable")
    if options.get("max_login_devices") is not None:
        payload["maxLoginDevices"] = options.get("max_login_devices")
    if options.get("role") is not None:
        _apply_user_role_override(payload, options.get("role"))
    return payload


def _build_role_create_payload(options: dict[str, Any]) -> dict[str, Any]:
    payload: dict[str, Any] = {}
    if _option_is_provided(options, "input_path", "data"):
        payload.update(_load_json_file(_json_source_from_options(options)))

    name = options.get("name_flag")
    if name is None:
        name = options.get("name")
    if name is not None:
        payload["name"] = name
    if options.get("key") is not None:
        payload["key"] = options.get("key")
    if options.get("name_key") is not None:
        payload["nameKey"] = options.get("name_key")
    if options.get("disable") is not None:
        payload["disable"] = options.get("disable")
    if options.get("permissions") is not None:
        payload["permissions"] = options.get("permissions")
    return payload


def _build_role_update_payload(options: dict[str, Any]) -> dict[str, Any]:
    payload: dict[str, Any] = {}
    if _option_is_provided(options, "input_path", "data"):
        payload.update(_load_json_file(_json_source_from_options(options)))

    if options.get("name") is not None:
        payload["name"] = options.get("name")
    if options.get("name_key") is not None:
        payload["nameKey"] = options.get("name_key")
    if options.get("disable") is not None:
        payload["disable"] = options.get("disable")
    if options.get("permissions") is not None:
        payload["permissions"] = options.get("permissions")
    return payload


def _format_validation_error(exc: DjangoValidationError) -> str:
    if exc.message_dict:
        parts: list[str] = []
        for field, messages in exc.message_dict.items():
            label = "数据校验失败" if field == "__all__" else field
            for message in messages:
                parts.append(f"{label}: {message}")
        return "; ".join(parts)
    messages = exc.messages
    if messages:
        return "; ".join(str(message) for message in messages if message)
    return str(exc)


def _validate_user_instance(user: User) -> None:
    try:
        user.full_clean(exclude=["lastLoginIP", "avatar"])
    except DjangoValidationError as exc:
        raise AdminCLIError(_format_validation_error(exc)) from exc


def _iter_config_sections(config: Config):
    yield from config.iter_sections()


def _iter_config_items(section: _BaseConfigGroup):
    yield from section.iter_items()


def _collect_core_readonly_keys() -> set[str]:
    readonly: set[str] = set()
    config = Config()
    for section_name, section in _iter_config_sections(config):
        for item_name, item in _iter_config_items(section):
            if item.ui and item.ui.readonly:
                readonly.add(f"{section_name}.{item_name}")
    return readonly


def _core_config_schema() -> dict[str, dict[str, Any]]:
    config = Config()
    result: dict[str, dict[str, Any]] = {}
    for section_name, section in _iter_config_sections(config):
        section_data: dict[str, Any] = {}
        for item_name, item in _iter_config_items(section):
            ui = item.ui.to_json_dict(section_name, item_name) if item.ui else {}
            if section_name == "message" and item_name == "message_send_type":
                ui["options"] = get_message_channel_options()
                ui.setdefault("component_props", {})
                ui["component_props"].update({
                    "multiple": True,
                    "chips": True,
                    "closable-chips": True,
                })
            section_data[item_name] = {
                "value": item.value,
                "default_value": item.default_value,
                "data_type": item.data_type.__name__,
                "verify": item.verify,
                "use_verify": item.use_verify,
                "ui": ui,
            }
        result[section_name] = section_data
    return result


def _core_config_values(config: Config) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    for section_name, section in _iter_config_sections(config):
        section_data: dict[str, Any] = {}
        for item_name, item in _iter_config_items(section):
            value = item.value
            if section_name == "message" and item_name == "message_send_type":
                value = sanitize_message_channel_ids(value)
            section_data[item_name] = value
        result[section_name] = section_data
    return result


def _plugin_settings_schema() -> dict[str, dict[str, Any]]:
    return get_plugin_settings_schema()


def _plugin_settings_values() -> dict[str, dict[str, Any]]:
    return get_plugin_settings_values()


def _resolve_role(role_ref: Any) -> PermissionGroup | None:
    if role_ref is None or role_ref == "":
        return None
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


def _resolve_user(user_ref: Any) -> User | None:
    if user_ref is None or user_ref == "":
        return None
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


def _resolve_node(node_ref: Any) -> Node | None:
    if node_ref is None or node_ref == "":
        return None
    return Node.objects.filter(uuid=node_ref).first()


def _resolve_default_actor() -> User | None:
    return User.objects.filter(userName="admin").first() or User.objects.order_by("id").first()


def _derive_role_key(name: str) -> str:
    if "(" in name and name.endswith(")"):
        return name[name.index("(") + 1 : -1]
    return name.lower().replace(" ", "_")


def _is_immutable_role(role: PermissionGroup) -> bool:
    return role.key == "super_admin"


def _expand_permission_codes(codes: list[str]) -> list[str]:
    if "all" in codes:
        return list(PermissionCode.objects.values_list("code", flat=True).order_by("code"))
    return codes


def _ensure_permissions_synced() -> None:
    """补入 manifest 新增的权限码，不改动既有角色与授权。

    CLI 的 roles_create / roles_update / roles_grant 都可能走到这里，包括
    ``--dry-run`` 预演；若按默认值重置内置角色并重新授予默认授权，管理员刚
    撤销的权限和停用的角色会被静默回滚。需要强制重建默认授权时应显式调用
    ``permissions_sync`` 子命令。
    """
    PermissionSeedService().sync_tables(apply_default_groups=False)


def _normalize_str_list(value: Any, field_name: str, *, allow_empty: bool = True) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        raw_text = value.strip()
        if not raw_text:
            return []
        try:
            parsed = json.loads(raw_text)
            if isinstance(parsed, list):
                value = parsed
            else:
                value = [item.strip() for item in raw_text.split(",") if item.strip()]
        except json.JSONDecodeError:
            value = [item.strip() for item in raw_text.split(",") if item.strip()]
    if not isinstance(value, (list, tuple, set)):
        raise AdminCLIError(f"{field_name} 必须是列表或逗号分隔字符串")
    result = []
    for item in value:
        text = str(item).strip()
        if not text and not allow_empty:
            raise AdminCLIError(f"{field_name} 不能包含空值")
        if text:
            result.append(text)
    deduped = []
    for item in result:
        if item not in deduped:
            deduped.append(item)
    return deduped


def _parse_positive_int(
    value: Any,
    field_name: str,
    *,
    allow_zero: bool = False,
    max_value: int | None = None,
) -> int | None:
    if value in (None, ""):
        return None
    try:
        result = int(value)
    except (TypeError, ValueError) as exc:
        raise AdminCLIError(f"{field_name} 必须是整数") from exc
    if allow_zero:
        if result < 0:
            raise AdminCLIError(f"{field_name} 不能小于 0")
    else:
        if result <= 0:
            raise AdminCLIError(f"{field_name} 必须大于 0")
    if max_value is not None and result > max_value:
        raise AdminCLIError(f"{field_name} 不能大于 {max_value}")
    return result


def _parse_bool(value: Any, field_name: str) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return bool(value)
    if isinstance(value, str):
        text = value.strip().lower()
        if text in {"true", "1", "yes", "on"}:
            return True
        if text in {"false", "0", "no", "off"}:
            return False
    raise AdminCLIError(f"{field_name} 必须是布尔值")


def _normalize_auth_method(value: Any) -> int:
    if value in (None, ""):
        raise AdminCLIError("auth.method 不能为空")
    if isinstance(value, int):
        method = value
    else:
        text = str(value).strip()
        if text.isdigit():
            method = int(text)
        else:
            method = NODE_AUTH_METHOD_ALIASES.get(text)
    if method not in NODE_AUTH_METHODS:
        raise AdminCLIError("auth.method 仅支持 1/2/3 或 限制网段/限制IP/限制MAC")
    return method


def _extract_node_auth(payload: dict[str, Any], *, allow_missing: bool = True) -> tuple[bool | None, int | None, str | None]:
    auth_keys = ("auth_restrictions", "node_auth_restrictions", "auth")
    raw_auth = None
    for key in auth_keys:
        if key in payload:
            raw_auth = payload.get(key)
            break

    if raw_auth is None and not any(key in payload for key in ("auth_enable", "auth_method", "auth_value")):
        return (None if allow_missing else False, None, None)

    if raw_auth is not None and not isinstance(raw_auth, dict):
        raise AdminCLIError("auth_restrictions 必须是对象")

    auth = raw_auth or {}
    enable = auth.get("enable", payload.get("auth_enable"))
    if enable is None and allow_missing:
        enable = False
    elif enable is None:
        raise AdminCLIError("auth.enable 不能为空")
    enable = _parse_bool(enable, "auth.enable")

    method = auth.get("method", payload.get("auth_method"))
    value = auth.get("value", payload.get("auth_value"))

    if enable:
        if method in (None, ""):
            raise AdminCLIError("启用认证限制时 auth.method 不能为空")
        if value in (None, ""):
            raise AdminCLIError("启用认证限制时 auth.value 不能为空")
        return True, _normalize_auth_method(method), str(value)

    return False, None, None


def _serialize_user(user: User) -> dict[str, Any]:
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


def _serialize_role(role: PermissionGroup) -> dict[str, Any]:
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


def _serialize_permission(permission: PermissionCode) -> dict[str, Any]:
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


def _serialize_node(node: Node) -> dict[str, Any]:
    group = node.group
    return {
        "uuid": str(node.uuid),
        "name": node.name,
        "description": node.description,
        "groupId": group.id if group else None,
        "groupName": group.name if group else None,
        "tags": list(node.tags.values_list("tag_name", flat=True).order_by("tag_name")),
        "authRestrictions": {
            "enable": node.auth_restrictions_enable,
            "method": node.auth_restrictions_method,
            "methodName": NODE_AUTH_METHODS.get(node.auth_restrictions_method),
            "value": node.auth_restrictions_value,
        },
        "creator": node.creator.userName if node.creator else None,
        "creatorId": node.creator_id,
        "createdAt": node.create_time,
    }


def _settings_unknown_field_error(section_key: str, field: str) -> AdminCLIError:
    return AdminCLIError(f"未知配置项: {section_key}.{field}")


def _validate_settings_payload(payload: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    if not isinstance(payload, dict):
        raise AdminCLIError("设置内容必须是对象")

    core_config = Config()
    plugin_schema = _plugin_settings_schema()
    core_payload: dict[str, Any] = {}
    plugin_payload: dict[str, Any] = {}

    for section_key, section_data in payload.items():
        if str(section_key).startswith("plugin."):
            if section_key not in plugin_schema:
                raise AdminCLIError(f"未知插件设置分组: {section_key}")
            if not isinstance(section_data, dict):
                raise AdminCLIError(f"{section_key} 必须是对象")
            schema_fields = plugin_schema[section_key]
            for field in section_data:
                if field not in schema_fields:
                    raise _settings_unknown_field_error(section_key, field)
            plugin_payload[section_key] = dict(section_data)
            continue

        if not isinstance(section_data, dict):
            raise AdminCLIError(f"{section_key} 必须是对象")
        for field in section_data:
            try:
                core_config.get_item(f"{section_key}.{field}")
            except (KeyError, ValueError):
                raise _settings_unknown_field_error(section_key, field)
        core_payload[section_key] = dict(section_data)

    return core_payload, plugin_payload


def _settings_diff(before: dict[str, Any], after: dict[str, Any]) -> list[dict[str, Any]]:
    changes: list[dict[str, Any]] = []
    for section_key, section_data in after.items():
        before_section = before.get(section_key, {})
        for field, value in section_data.items():
            if before_section.get(field) != value:
                changes.append({
                    "key": f"{section_key}.{field}",
                    "before": before_section.get(field),
                    "after": value,
                })
    return changes


def _normalize_plugin_update_preview(plugin_payload: dict[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    schema = _plugin_settings_schema()
    current_values = _plugin_settings_values()
    normalized: dict[str, Any] = {}
    changes: list[dict[str, Any]] = []

    for section_key, section_data in plugin_payload.items():
        section_schema = schema.get(section_key)
        if not section_schema:
            raise AdminCLIError(f"未知插件设置分组: {section_key}")
        normalized_section: dict[str, Any] = {}
        current_section = current_values.get(section_key, {})
        for field, value in section_data.items():
            meta = section_schema.get(field)
            if not meta:
                raise _settings_unknown_field_error(section_key, field)
            try:
                serialized = serialize_setting_value(value, meta["data_type"])
            except Exception as exc:
                raise AdminCLIError(str(exc)) from exc
            normalized_value = value
            if meta["data_type"] == "bool":
                normalized_value = str(serialized).lower() == "true"
            elif meta["data_type"] == "int":
                normalized_value = int(serialized)
            elif meta["data_type"] == "float":
                normalized_value = float(serialized)
            elif meta["data_type"] == "list":
                normalized_value = json.loads(serialized)
            elif meta["data_type"] == "dict":
                normalized_value = json.loads(serialized)
            else:
                normalized_value = serialized

            if meta.get("use_verify") and meta.get("verify") and not re.fullmatch(meta["verify"], str(serialized)):
                raise AdminCLIError(f"插件配置 {section_key}.{field} 不符合验证规则")
            normalized_section[field] = normalized_value
            if current_section.get(field) != normalized_value:
                changes.append({
                    "key": f"{section_key}.{field}",
                    "before": current_section.get(field),
                    "after": normalized_value,
                })
        normalized[section_key] = normalized_section
    return normalized, changes
