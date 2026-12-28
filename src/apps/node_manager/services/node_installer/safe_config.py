"""节点安全开关（[safe]）权威模型：默认值、能力预设、严格校验与依赖归一化。"""
from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType

#: 允许用户通过向导或 API 配置的布尔型安全开关白名单。
SAFE_BOOL_KEYS: tuple[str, ...] = (
    "system_operation",
    "execute_command",
    "connect_terminal",
    "download_file",
    "process_list",
    "process_kill",
    "load_plugins",
    "load_plugin_dependencies",
    "allow_plugin_sandbox_disable",
    "file_manager",
    "file_manager_read",
    "file_manager_write",
    "file_manager_delete",
    "file_manager_chmod",
    "file_manager_upload",
    "remote_desktop",
    "docker_manager",
    "docker_image_manage",
    "docker_container_manage",
    "docker_network_manage",
    "docker_volume_manage",
    "docker_config_manage",
    "docker_compose_manage",
    "allow_docker_privileged",
    "allow_docker_host_mounts",
    "allow_unrestricted_docker_registries",
    "allow_custom_file_manager_root",
    "allow_file_manager_host_path",
    "allow_unknown_ssh_host",
    "allow_custom_download_path",
    "allow_custom_exec_path",
)

#: 允许用户配置的字符串型安全项白名单。
SAFE_STRING_KEYS: tuple[str, ...] = ("file_manager_root",)

#: 白名单键集合（用于 O(1) 校验）。
ALLOWED_SAFE_CONFIG_KEYS: frozenset[str] = frozenset((*SAFE_BOOL_KEYS, *SAFE_STRING_KEYS))

#: 文件管理器默认根目录。
DEFAULT_FILE_MANAGER_ROOT = "data/file_manager"

#: 新节点安全开关默认值（只读基线：开启进程列表与沙箱只读文件浏览，其余写/危险能力默认关闭）。
SAFE_CONFIG_DEFAULTS: Mapping[str, bool | str] = MappingProxyType({
    "system_operation": False,
    "execute_command": False,
    "connect_terminal": False,
    "download_file": False,
    "process_list": True,
    "process_kill": False,
    "load_plugins": False,
    "load_plugin_dependencies": False,
    "allow_plugin_sandbox_disable": False,
    "file_manager": True,
    "file_manager_read": True,
    "file_manager_write": False,
    "file_manager_delete": False,
    "file_manager_chmod": False,
    "file_manager_upload": False,
    "remote_desktop": False,
    "docker_manager": False,
    "docker_image_manage": False,
    "docker_container_manage": False,
    "docker_network_manage": False,
    "docker_volume_manage": False,
    "docker_config_manage": False,
    "docker_compose_manage": False,
    "allow_docker_privileged": False,
    "allow_docker_host_mounts": False,
    "allow_unrestricted_docker_registries": False,
    "file_manager_root": DEFAULT_FILE_MANAGER_ROOT,
    "allow_custom_file_manager_root": False,
    "allow_file_manager_host_path": False,
    "allow_unknown_ssh_host": False,
    "allow_custom_download_path": False,
    "allow_custom_exec_path": False,
})

#: 官方节点能力预设（均由最小只读基线派生，便于前后端一致展示与选择）。
SAFE_CONFIG_PRESETS: Mapping[str, Mapping[str, bool | str]] = MappingProxyType({
    "minimal": SAFE_CONFIG_DEFAULTS,
    "standard_ops": MappingProxyType({
        **SAFE_CONFIG_DEFAULTS,
        "execute_command": True,
        "connect_terminal": True,
        "download_file": True,
        "process_kill": True,
        "file_manager_write": True,
        "file_manager_upload": True,
    }),
    "docker_host": MappingProxyType({
        **SAFE_CONFIG_DEFAULTS,
        "docker_manager": True,
        "docker_image_manage": True,
        "docker_container_manage": True,
        "docker_network_manage": True,
        "docker_volume_manage": True,
    }),
})

_FILE_MANAGER_CHILDREN: tuple[str, ...] = (
    "file_manager_read",
    "file_manager_write",
    "file_manager_delete",
    "file_manager_chmod",
    "file_manager_upload",
    "allow_custom_file_manager_root",
    "allow_file_manager_host_path",
)

_DOCKER_CHILDREN: tuple[str, ...] = (
    "docker_image_manage",
    "docker_container_manage",
    "docker_network_manage",
    "docker_volume_manage",
    "docker_config_manage",
    "docker_compose_manage",
    "allow_docker_privileged",
    "allow_docker_host_mounts",
    "allow_unrestricted_docker_registries",
)

_PLUGIN_CHILDREN: tuple[str, ...] = (
    "load_plugin_dependencies",
    "allow_plugin_sandbox_disable",
)


def _validate_file_manager_root(value: object) -> str:
    """校验 file_manager_root 合法性，拒绝控制字符与路径穿越片段。

    Args:
        value: 待校验的根目录字符串。

    Returns:
        去除首尾空白后的合法目录路径。

    Raises:
        ValueError: 类型非法、超长或包含非法字符/路径穿越。
    """
    if not isinstance(value, str):
        raise ValueError("file_manager_root 必须是字符串")
    cleaned = value.strip()
    if not cleaned:
        return DEFAULT_FILE_MANAGER_ROOT
    if len(cleaned) > 256:
        raise ValueError("file_manager_root 长度不能超过 256 个字符")
    if any(ord(ch) < 32 or ch in "\x00\x7f" for ch in cleaned):
        raise ValueError("file_manager_root 不能包含控制字符")
    segments = cleaned.replace("\\", "/").split("/")
    if ".." in segments:
        raise ValueError("file_manager_root 不允许包含路径穿越片段 '..'")
    return cleaned


def validate_safe_config_overrides(raw: object) -> dict[str, bool | str]:
    """严格校验节点安全配置覆盖字典，拒绝未知键与非法类型。

    Args:
        raw: 请求或任务传入的原始配置覆盖映射（可为 None）。

    Returns:
        只包含合法键值的浅拷贝覆盖字典。

    Raises:
        ValueError: 非字典类型、包含未知键、布尔项非 bool 或路径非法。
    """
    if raw is None:
        return {}
    if not isinstance(raw, Mapping):
        raise ValueError("safe_config 必须是对象字典")

    unknown = sorted(str(key) for key in raw.keys() if key not in ALLOWED_SAFE_CONFIG_KEYS)
    if unknown:
        raise ValueError(f"safe_config 包含不支持的配置项: {', '.join(unknown)}")

    validated: dict[str, bool | str] = {}
    for key, value in raw.items():
        key_str = str(key)
        if key_str == "file_manager_root":
            validated[key_str] = _validate_file_manager_root(value)
        else:
            if not isinstance(value, bool):
                raise ValueError(f"safe_config.{key_str} 必须是布尔值")
            validated[key_str] = value
    return validated


def normalize_safe_config(
    overrides: Mapping[str, object] | None = None,
    *,
    enable_docker: bool = False,
) -> dict[str, bool | str]:
    """基于默认安全基线合并覆盖项并强制父子开关依赖一致性。

    Args:
        overrides: 显式安全配置覆盖项。
        enable_docker: 兼容旧字段；为 True 且未显式关闭 docker_manager 时，
            开启基础 Docker 管理（docker_manager / image / container）。

    Returns:
        完整的安全开关字典（包含所有白名单键）。
    """
    validated = validate_safe_config_overrides(overrides)
    resolved: dict[str, bool | str] = dict(SAFE_CONFIG_DEFAULTS)

    if enable_docker and validated.get("docker_manager") is not False:
        resolved["docker_manager"] = True
        resolved["docker_image_manage"] = True
        resolved["docker_container_manage"] = True

    resolved.update(validated)

    if not resolved["file_manager"]:
        for child in _FILE_MANAGER_CHILDREN:
            resolved[child] = False

    if not resolved["allow_custom_file_manager_root"]:
        resolved["file_manager_root"] = DEFAULT_FILE_MANAGER_ROOT

    if not resolved["docker_manager"]:
        for child in _DOCKER_CHILDREN:
            resolved[child] = False

    if not resolved["load_plugins"]:
        for child in _PLUGIN_CHILDREN:
            resolved[child] = False

    return resolved


def safe_config_schema_snapshot() -> dict[str, object]:
    """返回供前端消费的权威安全配置预设与默认值快照。"""
    return {
        "defaults": dict(SAFE_CONFIG_DEFAULTS),
        "presets": {name: dict(values) for name, values in SAFE_CONFIG_PRESETS.items()},
        "allowed_bool_keys": list(SAFE_BOOL_KEYS),
        "allowed_string_keys": list(SAFE_STRING_KEYS),
    }


__all__ = [
    "ALLOWED_SAFE_CONFIG_KEYS",
    "DEFAULT_FILE_MANAGER_ROOT",
    "SAFE_BOOL_KEYS",
    "SAFE_CONFIG_DEFAULTS",
    "SAFE_CONFIG_PRESETS",
    "SAFE_STRING_KEYS",
    "normalize_safe_config",
    "safe_config_schema_snapshot",
    "validate_safe_config_overrides",
]
