from __future__ import annotations

import base64
import copy
import hashlib
import json
import re
import secrets
from pathlib import Path
from typing import Any, Iterable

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
    """将数据序列化为带缩进的 UTF-8 JSON 字符串。

    Args:
        data: 使用 DjangoJSONEncoder 序列化的值。

    Returns:
        格式化后的 JSON 字符串。
    """
    return json.dumps(data, ensure_ascii=False, indent=2, cls=DjangoJSONEncoder)


def _load_json_file(path: str) -> dict[str, Any]:
    """从文件路径、标准输入或内联 JSON 字符串加载 JSON 对象。

    Args:
        path: 文件路径、表示标准输入的 ``'-'``，或内联 JSON 文本。

    Returns:
        解析后的 JSON 对象字典。

    Raises:
        AdminCLIError: 当输入缺失、JSON 无效或根节点不是对象时抛出。
    """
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
    """从解析后的 CLI 选项中提取 JSON 输入源。

    Args:
        options: 已解析的命令选项映射。

    Returns:
        ``input_path`` 或 ``data`` 中的文件路径或内联 JSON 字符串。

    Raises:
        AdminCLIError: 当未提供 ``input_path`` 与 ``data`` 时抛出。
    """
    source = options.get("input_path")
    if source not in (None, ""):
        return str(source)
    source = options.get("data")
    if source not in (None, ""):
        return str(source)
    raise AdminCLIError("需要通过 --input 或 --data 提供 JSON")


def _option_is_provided(options: dict[str, Any], *names: str) -> bool:
    """检查指定选项中是否有任意一个的值不为 None。

    Args:
        options: 已解析的命令选项映射。
        *names: 待检查的选项键名。

    Returns:
        若至少有一个选项键存在且值不为 None，则返回 True。
    """
    return any(options.get(name) is not None for name in names)


def _apply_user_role_override(payload: dict[str, Any], role_ref: Any) -> None:
    """将用户载荷中的角色标识键统一替换为 ``roleKey``。

    Args:
        payload: 可变的用户载荷字典。
        role_ref: 用于覆盖的角色 ID 或 key；为 None 时清空角色。
    """
    for key in ("roleId", "role_id", "roleKey", "role_key"):
        payload.pop(key, None)
    payload["roleKey"] = "" if role_ref is None else str(role_ref).strip()


def _build_user_create_payload(options: dict[str, Any]) -> dict[str, Any]:
    """根据 JSON 输入与 CLI 参数构造用户创建载荷。

    Args:
        options: 用户创建命令的已解析 CLI 选项。

    Returns:
        合并后的用户创建载荷字典。
    """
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
    """根据 JSON 输入与 CLI 参数构造用户更新载荷。

    Args:
        options: 用户更新命令的已解析 CLI 选项。

    Returns:
        合并后的用户更新载荷字典。
    """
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
    """根据 JSON 输入与 CLI 参数构造角色创建载荷。

    Args:
        options: 角色创建命令的已解析 CLI 选项。

    Returns:
        合并后的角色创建载荷字典。
    """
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
    """根据 JSON 输入与 CLI 参数构造角色更新载荷。

    Args:
        options: 角色更新命令的已解析 CLI 选项。

    Returns:
        合并后的角色更新载荷字典。
    """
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
    """将 Django ValidationError 格式化为可读的单行错误字符串。

    Args:
        exc: 模型校验抛出的验证异常。

    Returns:
        以分号分隔的错误信息字符串。
    """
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
    """校验 User 模型实例（排除仅在登录时写入的字段）。

    Args:
        user: 待校验的用户实例。

    Raises:
        AdminCLIError: 当模型校验失败时抛出。
    """
    try:
        user.full_clean(exclude=["lastLoginIP", "avatar"])
    except DjangoValidationError as exc:
        raise AdminCLIError(_format_validation_error(exc)) from exc


def _iter_config_sections(config: Config):
    """遍历核心 Config 实例中的配置分组。

    Args:
        config: 核心配置对象。

    Yields:
        ``(section_name, section_group)`` 元组。
    """
    yield from config.iter_sections()


def _iter_config_items(section: _BaseConfigGroup):
    """遍历配置分组中的配置项。

    Args:
        section: 配置分组实例。

    Yields:
        ``(item_name, config_item)`` 元组。
    """
    yield from section.iter_items()


def _collect_core_readonly_keys() -> set[str]:
    """收集所有标记为只读的核心配置项点分键名。

    Returns:
        UI 元数据中标记为只读的 ``"section.item"`` 键集合。
    """
    readonly: set[str] = set()
    config = Config()
    for section_name, section in _iter_config_sections(config):
        for item_name, item in _iter_config_items(section):
            if item.ui and item.ui.readonly:
                readonly.add(f"{section_name}.{item_name}")
    return readonly


def _core_config_schema() -> dict[str, dict[str, Any]]:
    """构造所有核心配置分组的 schema 字典。

    Returns:
        按分组名组织的嵌套字典，包含配置项元数据与 UI 描述。
    """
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
    """提取所有核心配置分组的当前值。

    Args:
        config: 待读取的核心配置对象。

    Returns:
        按分组名映射配置项当前值的嵌套字典。
    """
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
    """返回所有已注册插件的设置 schema。

    Returns:
        插件设置分组键到字段元数据的嵌套映射。
    """
    return get_plugin_settings_schema()


def _plugin_settings_values() -> dict[str, dict[str, Any]]:
    """返回所有已注册插件的当前设置值。

    Returns:
        插件设置分组键到字段当前值的嵌套映射。
    """
    return get_plugin_settings_values()


def _resolve_role(role_ref: Any) -> PermissionGroup | None:
    """按数字 ID 或 key 解析权限组。

    Args:
        role_ref: 角色 ID（整数或数字字符串）或角色 key 字符串。

    Returns:
        匹配的 PermissionGroup 实例；未找到或为空时返回 None。
    """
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
    """按数字 ID 或用户名解析用户。

    Args:
        user_ref: 用户 ID（整数或数字字符串）或用户名字符串。

    Returns:
        匹配的 User 实例；未找到或为空时返回 None。
    """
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
    """按 UUID 解析节点。

    Args:
        node_ref: 节点 UUID 字符串或 UUID 对象。

    Returns:
        匹配的 Node 实例；未找到或为空时返回 None。
    """
    if node_ref is None or node_ref == "":
        return None
    return Node.objects.filter(uuid=node_ref).first()


def _resolve_default_actor() -> User | None:
    """返回 CLI 创建记录时使用的默认操作人。

    Returns:
        存在 ``admin`` 用户时返回该用户，否则返回 ID 最小的用户，均不存在时返回 None。
    """
    return User.objects.filter(userName="admin").first() or User.objects.order_by("id").first()


def _derive_role_key(name: str) -> str:
    """从角色显示名推导角色 key。

    Args:
        name: 角色显示名，可包含末尾括号形式 ``(role_key)``。

    Returns:
        提取或规范化后的角色 key 字符串。
    """
    if "(" in name and name.endswith(")"):
        return name[name.index("(") + 1 : -1]
    return name.lower().replace(" ", "_")


def _is_immutable_role(role: PermissionGroup) -> bool:
    """判断角色是否禁止通过管理 CLI 修改。

    Args:
        role: 待检查的 PermissionGroup 实例。

    Returns:
        若角色为 ``super_admin`` 则返回 True。
    """
    return role.key == "super_admin"


def _expand_permission_codes(codes: list[str]) -> list[str]:
    """将通配值 ``all`` 展开为全部已注册权限编码。

    Args:
        codes: 请求的权限编码列表。

    Returns:
        包含 ``"all"`` 时返回排序后的全部权限编码列表，否则原样返回 ``codes``。
    """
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
    """从序列、JSON 数组或逗号分隔字符串解析并去重字符串列表。

    Args:
        value: 待规范化的原始值。
        field_name: 校验错误中使用的字段名。
        allow_empty: 为 True 时忽略空白元素，为 False 时拒绝空白元素。

    Returns:
        保持原顺序且去重后的非空字符串列表。

    Raises:
        AdminCLIError: 当值不是合法列表/字符串或包含不允许的空值时抛出。
    """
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
    """解析并校验整数选项的取值范围。

    Args:
        value: 待解析的原始值。
        field_name: 校验错误中使用的字段名。
        allow_zero: 是否允许取值 0。
        max_value: 可选的闭区间上限。

    Returns:
        解析后的整数；当 ``value`` 为 None 或空字符串时返回 None。

    Raises:
        AdminCLIError: 当值不是整数或超出允许范围时抛出。
    """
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
    """从布尔值、整数或常见字符串解析布尔值。

    Args:
        value: 待解析的原始值。
        field_name: 校验错误中使用的字段名。

    Returns:
        解析后的布尔值。

    Raises:
        AdminCLIError: 当值无法解释为布尔值时抛出。
    """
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
    """将节点认证限制方式规范化为对应的整数编码。

    Args:
        value: 方式编码、数字字符串或别名。

    Returns:
        ``NODE_AUTH_METHODS`` 中对应的整数编码。

    Raises:
        AdminCLIError: 当值为空或不在支持的方式范围内时抛出。
    """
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
    """从节点载荷中提取并校验认证限制配置。

    Args:
        payload: 节点创建或更新载荷字典。
        allow_missing: 为 True 且缺少认证字段时返回 ``(None, None, None)``。

    Returns:
        ``(enable, method, value)`` 三元组。

    Raises:
        AdminCLIError: 当认证限制结构或字段值非法时抛出。
    """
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
    """序列化 User 实例及其最高优先级的启用角色。

    Args:
        user: 待序列化的用户实例。

    Returns:
        用于 CLI 输出的用户字典。
    """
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
    """序列化 PermissionGroup 实例及其已授予的权限编码。

    Args:
        role: 待序列化的权限组实例。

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


def _serialize_permission(permission: PermissionCode) -> dict[str, Any]:
    """序列化 PermissionCode 实例供 CLI 输出。

    Args:
        permission: 待序列化的权限码实例。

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


def _serialize_node(node: Node) -> dict[str, Any]:
    """序列化 Node 实例（含所属组、标签与认证限制）。

    Args:
        node: 待序列化的节点实例。

    Returns:
        用于 CLI 输出的节点字典。
    """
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
    """为未知配置项构造 AdminCLIError。

    Args:
        section_key: 配置分组名称。
        field: 分组下未识别的字段名。

    Returns:
        构造好的 AdminCLIError 实例。
    """
    return AdminCLIError(f"未知配置项: {section_key}.{field}")


def _validate_settings_payload(payload: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    """将设置更新载荷拆分并校验为核心配置与插件配置。

    Args:
        payload: 分组键到字段字典的原始设置载荷。

    Returns:
        ``(core_payload, plugin_payload)`` 二元组。

    Raises:
        AdminCLIError: 当载荷结构、分组或字段非法时抛出。
    """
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
    """计算两个嵌套设置字典之间的字段级差异。

    Args:
        before: 更新前的设置值。
        after: 更新后的设置值。

    Returns:
        包含 ``key``、``before`` 与 ``after`` 的变更列表。
    """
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
    """校验、转换并比较插件设置更新以生成预览或待写入值。

    Args:
        plugin_payload: 插件设置分组键到字段更新的映射。

    Returns:
        ``(normalized_values, changes)`` 二元组。

    Raises:
        AdminCLIError: 当分组、字段、值类型或正则校验失败时抛出。
    """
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
