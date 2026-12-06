"""宿主侧托管子进程冻结契约 DTO 与输入校验。"""
from __future__ import annotations

import ipaddress
import math
import re
from collections.abc import Mapping
from dataclasses import dataclass, field

from .config import (
    FORBIDDEN_ENV_KEYS,
    MAX_ARG_LENGTH,
    MAX_ARGS_COUNT,
    MAX_BACKOFF_SECONDS,
    MAX_ENV_ENTRIES,
    MAX_ENV_VALUE_LENGTH,
    MAX_LOG_TAIL_LINES,
    MAX_RESTARTS_CEILING,
    MAX_STOP_TIMEOUT_SECONDS,
    MIN_STOP_TIMEOUT_SECONDS,
    SENSITIVE_ENV_SUBSTRINGS,
)


PLUGIN_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,99}$")
PACKAGE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
PACKAGE_VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$")
PACKAGE_ARCH_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
PROCESS_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,119}$")
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
ENV_KEY_RE = re.compile(r"^[A-Z][A-Z0-9_]{0,63}$")
RUN_AS_USER_RE = re.compile(r"^[A-Za-z0-9_.-]{1,32}(?::[A-Za-z0-9_.-]{1,32})?$")
ALLOWED_RESTART_POLICIES = frozenset({"always", "on_failure", "never"})
ALLOWED_LOG_STREAMS = frozenset({"stdout", "stderr", "all"})
LOOPBACK_MIN_PORT = 1024
LOOPBACK_MAX_PORT = 65535
LOOPBACK_MAX_COMMANDS = 32
LOOPBACK_MIN_TIMEOUT_SECONDS = 0.1
LOOPBACK_MAX_TIMEOUT_SECONDS = 30.0
LOOPBACK_MIN_LINES = 1
LOOPBACK_MAX_LINES = 16384
LOOPBACK_MIN_LINE_BYTES = 128
LOOPBACK_MAX_LINE_BYTES = 65536
EXEC_ONCE_MIN_TIMEOUT_SECONDS = 0.1
EXEC_ONCE_MAX_TIMEOUT_SECONDS = 30.0
EXEC_ONCE_MIN_OUTPUT_BYTES = 1024
EXEC_ONCE_MAX_OUTPUT_BYTES = 1048576
WOL_MAC_RE = re.compile(r"^[0-9A-Fa-f]{2}([:\-])[0-9A-Fa-f]{2}(?:\1[0-9A-Fa-f]{2}){4}$")
WOL_ALLOWED_PORTS = frozenset({7, 9})
IPMI_ALLOWED_ACTIONS = frozenset({"status", "on"})
IPMI_MIN_PORT = 1
IPMI_MAX_PORT = 65535
IPMI_MIN_TIMEOUT_SECONDS = 1.0
IPMI_MAX_TIMEOUT_SECONDS = 30.0
BMC_HOSTNAME_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
BMC_METADATA_HOSTNAMES = frozenset({"metadata.google.internal"})
BMC_METADATA_IP_STRINGS = frozenset({"169.254.169.254", "169.254.170.2", "fd00:ec2::254"})


def validate_slug(value: object, *, field_name: str, pattern: re.Pattern[str]) -> str:
    """校验严格标识符，禁止路径分隔符与父级跳段。"""
    if type(value) is not str:
        raise ValueError(f"{field_name} 必须是字符串")
    normalized = value.strip()
    if (
        not normalized
        or "/" in normalized
        or "\\" in normalized
        or normalized in {".", ".."}
        or ".." in normalized
        or "\x00" in normalized
        or pattern.fullmatch(normalized) is None
    ):
        raise ValueError(f"{field_name} 格式非法: {value!r}")
    return normalized


def validate_relative_path(
    value: object,
    *,
    field_name: str,
    allow_empty: bool = False,
) -> str:
    """校验安全相对路径，拒绝绝对路径、反斜杠、空字节与路径穿越。"""
    if type(value) is not str:
        raise ValueError(f"{field_name} 必须是字符串")
    raw = value.strip()
    if not raw:
        if allow_empty:
            return ""
        raise ValueError(f"{field_name} 不能为空")
    if (
        "\x00" in raw
        or "\\" in raw
        or raw.startswith("/")
        or ":" in raw.split("/", 1)[0]
    ):
        raise ValueError(f"{field_name} 包含非法路径字符")
    parts = raw.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        raise ValueError(f"{field_name} 禁止空段、'.' 或 '..' 路径穿越")
    return "/".join(parts)


def validate_sha256_hex(value: object, *, field_name: str, allow_empty: bool = False) -> str:
    """校验 64 位小写 SHA-256 十六进制字符串。"""
    if type(value) is not str:
        raise ValueError(f"{field_name} 必须是字符串")
    normalized = value.strip().lower()
    if not normalized:
        if allow_empty:
            return ""
        raise ValueError(f"{field_name} 不能为空")
    if SHA256_HEX_RE.fullmatch(normalized) is None:
        raise ValueError(f"{field_name} 必须是 64 位小写 SHA-256")
    return normalized


def validate_args(value: object) -> tuple[str, ...]:
    """校验 argv 参数元组，拒绝非字符串、换行与空字节。"""
    if type(value) not in {list, tuple}:
        raise ValueError("args 必须是字符串列表或元组")
    items = tuple(value)
    if len(items) > MAX_ARGS_COUNT:
        raise ValueError(f"args 数量不能超过 {MAX_ARGS_COUNT}")
    validated: list[str] = []
    for index, item in enumerate(items):
        if type(item) is not str:
            raise ValueError(f"args[{index}] 必须是字符串")
        if "\x00" in item or "\r" in item or "\n" in item or len(item) > MAX_ARG_LENGTH:
            raise ValueError(f"args[{index}] 包含非法控制字符或超长")
        validated.append(item)
    return tuple(validated)


def validate_env_whitelist(value: object) -> tuple[str, ...]:
    """校验进程允许使用的环境变量名白名单。"""
    if type(value) not in {list, tuple}:
        raise ValueError("env_whitelist 必须是字符串列表或元组")
    seen: list[str] = []
    for raw_key in value:
        if type(raw_key) is not str:
            raise ValueError("env_whitelist 元素必须是字符串")
        key = raw_key.strip()
        if ENV_KEY_RE.fullmatch(key) is None:
            raise ValueError(f"env_whitelist 变量名非法: {raw_key!r}")
        if key in FORBIDDEN_ENV_KEYS or any(part in key for part in SENSITIVE_ENV_SUBSTRINGS):
            raise PermissionError(f"env_whitelist 禁止包含敏感或危险变量: {key}")
        if key not in seen:
            seen.append(key)
    return tuple(seen)


def validate_env_entries(
    value: object,
    *,
    env_whitelist: tuple[str, ...] = (),
) -> tuple[tuple[str, str], ...]:
    """校验进程环境变量映射或键值对，强制执行白名单与敏感名拦截。"""
    if isinstance(value, Mapping):
        raw_items = list(value.items())
    elif type(value) in {list, tuple}:
        raw_items = []
        for entry in value:
            if type(entry) not in {list, tuple} or len(entry) != 2:
                raise ValueError("env 项必须是长度为 2 的键值元组")
            raw_items.append((entry[0], entry[1]))
    else:
        raise ValueError("env 必须是字典或键值元组序列")

    if len(raw_items) > MAX_ENV_ENTRIES:
        raise ValueError(f"env 变量数量不能超过 {MAX_ENV_ENTRIES}")

    whitelist_set = frozenset(env_whitelist)
    normalized: dict[str, str] = {}
    for raw_key, raw_val in raw_items:
        if type(raw_key) is not str or type(raw_val) is not str:
            raise ValueError("env 键和值必须都是字符串")
        key = raw_key.strip()
        if ENV_KEY_RE.fullmatch(key) is None:
            raise ValueError(f"env 变量名非法: {raw_key!r}")
        if key in FORBIDDEN_ENV_KEYS or any(part in key for part in SENSITIVE_ENV_SUBSTRINGS):
            raise PermissionError(f"禁止注入受限或敏感环境变量: {key}")
        if whitelist_set and key not in whitelist_set:
            raise PermissionError(f"环境变量 {key} 不在声明的白名单内")
        if "\x00" in raw_val or "\r" in raw_val or "\n" in raw_val or len(raw_val) > MAX_ENV_VALUE_LENGTH:
            raise ValueError(f"环境变量 {key} 值包含控制字符或超长")
        normalized[key] = raw_val
    return tuple(sorted(normalized.items()))


def validate_run_as_user(value: object) -> str:
    """校验降权运行用户配置，显式拒绝 root/uid=0。"""
    if type(value) is not str:
        raise ValueError("run_as_user 必须是字符串")
    normalized = value.strip()
    if not normalized:
        return ""
    if RUN_AS_USER_RE.fullmatch(normalized) is None:
        raise ValueError("run_as_user 格式非法")
    user_part, _, group_part = normalized.partition(":")
    if user_part in {"root", "0"} or group_part in {"root", "0"}:
        raise PermissionError("禁止以 root 或 uid/gid 0 运行托管子进程")
    return normalized


def validate_bounded_int(
    value: object,
    *,
    field_name: str,
    min_value: int,
    max_value: int,
) -> int:
    """校验严格整数及闭区间边界（显式拒绝 bool 与浮点数）。"""
    if type(value) is not int or not (min_value <= value <= max_value):
        raise ValueError(f"{field_name} 必须是 {min_value}..{max_value} 的整数")
    return value


def validate_timeout_range(
    value: object,
    *,
    field_name: str = "timeout_seconds",
    min_value: float = 0.1,
    max_value: float = 30.0,
) -> float:
    """校验有限浮点超时秒数及闭区间边界。"""
    if type(value) not in {int, float} or isinstance(value, bool):
        raise ValueError(f"{field_name} 必须是数字")
    numeric = float(value)
    if not math.isfinite(numeric) or not (min_value <= numeric <= max_value):
        raise ValueError(f"{field_name} 必须在 {min_value}..{max_value} 之间")
    return numeric


def validate_line_prefix(value: object, *, field_name: str) -> str:
    """校验块响应行前缀标记，拒绝空值与换行/空字节控制符。"""
    if type(value) is not str or not value.strip() or "\r" in value or "\n" in value or "\x00" in value:
        raise ValueError(f"{field_name} 必须是不含换行或空字节的非空字符串")
    return value


def validate_loopback_commands(value: object) -> tuple[str, ...]:
    """校验回环 TCP 命令行列表（1..32 条非空行，禁止 \\r/\\n/\\x00）。"""
    if type(value) not in {list, tuple}:
        raise ValueError("commands 必须是字符串列表或元组")
    items = tuple(value)
    if not (1 <= len(items) <= LOOPBACK_MAX_COMMANDS):
        raise ValueError(f"commands 数量必须在 1..{LOOPBACK_MAX_COMMANDS} 之间")
    validated: list[str] = []
    for index, item in enumerate(items):
        if type(item) is not str or not item.strip():
            raise ValueError(f"commands[{index}] 必须是非空字符串")
        if "\r" in item or "\n" in item or "\x00" in item:
            raise ValueError(f"commands[{index}] 禁止包含回车、换行或空字节")
        validated.append(item)
    return tuple(validated)


@dataclass(frozen=True, slots=True)
class RegisterRuntimePackageSpec:
    """宿主内部使用的冻结运行时包注册请求。"""

    plugin_id: str
    name: str
    version: str
    arch: str
    archive_path: str
    manifest_path: str = ""
    expected_archive_sha256: str = ""
    manifest_data: Mapping[str, object] | None = None

    def __post_init__(self) -> None:
        validate_slug(self.plugin_id, field_name="plugin_id", pattern=PLUGIN_ID_RE)
        validate_slug(self.name, field_name="name", pattern=PACKAGE_NAME_RE)
        validate_slug(self.version, field_name="version", pattern=PACKAGE_VERSION_RE)
        validate_slug(self.arch, field_name="arch", pattern=PACKAGE_ARCH_RE)
        if type(self.archive_path) is not str or not self.archive_path.strip() or "\x00" in self.archive_path:
            raise ValueError("archive_path 非法")
        if type(self.manifest_path) is not str or "\x00" in self.manifest_path:
            raise ValueError("manifest_path 非法")
        if not self.manifest_path.strip() and self.manifest_data is None:
            raise ValueError("manifest_path 与 manifest_data 必须至少提供一个")
        if self.manifest_data is not None and not isinstance(self.manifest_data, Mapping):
            raise ValueError("manifest_data 必须是对象")
        validate_sha256_hex(
            self.expected_archive_sha256,
            field_name="expected_archive_sha256",
            allow_empty=True,
        )


@dataclass(frozen=True, slots=True)
class StartManagedProcessSpec:
    """宿主内部使用的冻结托管子进程启动请求。"""

    plugin_id: str
    process_name: str
    runtime_name: str
    runtime_version: str
    runtime_arch: str
    executable: str
    args: tuple[str, ...] = ()
    env: tuple[tuple[str, str], ...] = ()
    env_whitelist: tuple[str, ...] = ()
    working_subdir: str = ""
    run_as_user: str = ""
    restart_policy: str = "on_failure"
    max_restarts: int = 10
    backoff_initial_seconds: float = 1.0
    backoff_max_seconds: float = 60.0
    stop_timeout_seconds: float = 5.0
    reset_backoff: bool = True

    def __post_init__(self) -> None:
        validate_slug(self.plugin_id, field_name="plugin_id", pattern=PLUGIN_ID_RE)
        validate_slug(self.process_name, field_name="process_name", pattern=PROCESS_NAME_RE)
        validate_slug(self.runtime_name, field_name="runtime_name", pattern=PACKAGE_NAME_RE)
        validate_slug(self.runtime_version, field_name="runtime_version", pattern=PACKAGE_VERSION_RE)
        validate_slug(self.runtime_arch, field_name="runtime_arch", pattern=PACKAGE_ARCH_RE)
        validate_relative_path(self.executable, field_name="executable")
        validate_args(self.args)
        whitelist = validate_env_whitelist(self.env_whitelist)
        validate_env_entries(self.env, env_whitelist=whitelist)
        validate_relative_path(self.working_subdir, field_name="working_subdir", allow_empty=True)
        validate_run_as_user(self.run_as_user)
        if not isinstance(self.restart_policy, str) or str(self.restart_policy) not in ALLOWED_RESTART_POLICIES:
            raise ValueError(f"restart_policy 非法: {self.restart_policy!r}")
        if type(self.max_restarts) is not int or not 0 <= self.max_restarts <= MAX_RESTARTS_CEILING:
            raise ValueError(f"max_restarts 必须在 0..{MAX_RESTARTS_CEILING}")
        if (
            type(self.backoff_initial_seconds) not in {int, float}
            or isinstance(self.backoff_initial_seconds, bool)
            or not 0.1 <= float(self.backoff_initial_seconds) <= MAX_BACKOFF_SECONDS
        ):
            raise ValueError("backoff_initial_seconds 超出范围")
        if (
            type(self.backoff_max_seconds) not in {int, float}
            or isinstance(self.backoff_max_seconds, bool)
            or float(self.backoff_max_seconds) < float(self.backoff_initial_seconds)
            or float(self.backoff_max_seconds) > MAX_BACKOFF_SECONDS
        ):
            raise ValueError("backoff_max_seconds 超出范围")
        if (
            type(self.stop_timeout_seconds) not in {int, float}
            or isinstance(self.stop_timeout_seconds, bool)
            or not MIN_STOP_TIMEOUT_SECONDS <= float(self.stop_timeout_seconds) <= MAX_STOP_TIMEOUT_SECONDS
        ):
            raise ValueError("stop_timeout_seconds 超出范围")
        if type(self.reset_backoff) is not bool:
            raise ValueError("reset_backoff 必须是布尔值")


@dataclass(frozen=True, slots=True)
class RuntimePackageSnapshot:
    """运行时包持久化视图。"""

    id: str
    plugin_id: str
    name: str
    version: str
    arch: str
    install_dir: str
    archive_sha256: str
    manifest_sha256: str
    executables: tuple[str, ...]
    file_count: int
    verified: bool
    created_at: str
    updated_at: str

    def to_dict(self) -> dict[str, object]:
        return {
            "id": self.id,
            "plugin_id": self.plugin_id,
            "name": self.name,
            "version": self.version,
            "arch": self.arch,
            "install_dir": self.install_dir,
            "archive_sha256": self.archive_sha256,
            "manifest_sha256": self.manifest_sha256,
            "executables": list(self.executables),
            "file_count": self.file_count,
            "verified": self.verified,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


@dataclass(frozen=True, slots=True)
class ManagedProcessSnapshot:
    """托管子进程期望态与实时态聚合视图。"""

    id: str
    plugin_id: str
    process_name: str
    runtime_package_id: str
    runtime_name: str
    runtime_version: str
    runtime_arch: str
    executable: str
    executable_sha256: str
    args: tuple[str, ...]
    desired_state: str
    desired_generation: int
    observed_state: str
    observed_generation: int
    pid: int | None
    pgid: int | None
    crash_count: int
    last_exit_code: int | None
    next_restart_at: float | None
    started_at: float | None
    updated_at: float | None
    error: str
    enabled: bool
    supervisor_active: bool

    def to_dict(self) -> dict[str, object]:
        return {
            "id": self.id,
            "plugin_id": self.plugin_id,
            "process_name": self.process_name,
            "runtime_package_id": self.runtime_package_id,
            "runtime_name": self.runtime_name,
            "runtime_version": self.runtime_version,
            "runtime_arch": self.runtime_arch,
            "executable": self.executable,
            "executable_sha256": self.executable_sha256,
            "args": list(self.args),
            "desired_state": self.desired_state,
            "desired_generation": self.desired_generation,
            "observed_state": self.observed_state,
            "observed_generation": self.observed_generation,
            "pid": self.pid,
            "pgid": self.pgid,
            "crash_count": self.crash_count,
            "last_exit_code": self.last_exit_code,
            "next_restart_at": self.next_restart_at,
            "started_at": self.started_at,
            "updated_at": self.updated_at,
            "error": self.error,
            "enabled": self.enabled,
            "supervisor_active": self.supervisor_active,
        }


@dataclass(frozen=True, slots=True)
class ManagedProcessLogsSnapshot:
    """有界日志读取结果。"""

    plugin_id: str
    process_name: str
    stream: str
    stdout: str
    stderr: str
    truncated: bool

    def to_dict(self) -> dict[str, object]:
        return {
            "plugin_id": self.plugin_id,
            "process_name": self.process_name,
            "stream": self.stream,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "truncated": self.truncated,
        }


@dataclass(frozen=True, slots=True)
class HostLoopbackTcpExchangeSpec:
    """宿主内部使用的冻结回环 TCP 命令行交换请求。"""

    plugin_id: str
    port: int
    commands: tuple[str, ...]
    block_start_prefix: str = "BEGIN "
    block_end_prefix: str = "END "
    timeout_seconds: float = 5.0
    max_lines: int = 4096
    max_line_bytes: int = 8192

    def __post_init__(self) -> None:
        validate_slug(self.plugin_id, field_name="plugin_id", pattern=PLUGIN_ID_RE)
        validate_bounded_int(
            self.port,
            field_name="port",
            min_value=LOOPBACK_MIN_PORT,
            max_value=LOOPBACK_MAX_PORT,
        )
        validate_loopback_commands(self.commands)
        validate_line_prefix(self.block_start_prefix, field_name="block_start_prefix")
        validate_line_prefix(self.block_end_prefix, field_name="block_end_prefix")
        validate_timeout_range(
            self.timeout_seconds,
            field_name="timeout_seconds",
            min_value=LOOPBACK_MIN_TIMEOUT_SECONDS,
            max_value=LOOPBACK_MAX_TIMEOUT_SECONDS,
        )
        validate_bounded_int(
            self.max_lines,
            field_name="max_lines",
            min_value=LOOPBACK_MIN_LINES,
            max_value=LOOPBACK_MAX_LINES,
        )
        validate_bounded_int(
            self.max_line_bytes,
            field_name="max_line_bytes",
            min_value=LOOPBACK_MIN_LINE_BYTES,
            max_value=LOOPBACK_MAX_LINE_BYTES,
        )


@dataclass(frozen=True, slots=True)
class HostLoopbackTcpExchangeResult:
    """宿主回环 TCP 命令行交换的冻结结果。"""

    responses: tuple[tuple[str, ...], ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "responses": [list(group) for group in self.responses],
        }


@dataclass(frozen=True, slots=True)
class HostManagedProcessExecSpec:
    """宿主内部使用的冻结一次性受控子进程执行请求。"""

    plugin_id: str
    runtime_name: str
    runtime_version: str
    runtime_arch: str
    executable: str
    args: tuple[str, ...] = ()
    env: tuple[tuple[str, str], ...] = ()
    env_whitelist: tuple[str, ...] = ()
    working_subdir: str = ""
    timeout_seconds: float = 15.0
    max_output_bytes: int = 262144

    def __post_init__(self) -> None:
        validate_slug(self.plugin_id, field_name="plugin_id", pattern=PLUGIN_ID_RE)
        validate_slug(self.runtime_name, field_name="runtime_name", pattern=PACKAGE_NAME_RE)
        validate_slug(self.runtime_version, field_name="runtime_version", pattern=PACKAGE_VERSION_RE)
        validate_slug(self.runtime_arch, field_name="runtime_arch", pattern=PACKAGE_ARCH_RE)
        validate_relative_path(self.executable, field_name="executable")
        validate_args(self.args)
        whitelist = validate_env_whitelist(self.env_whitelist)
        validate_env_entries(self.env, env_whitelist=whitelist)
        validate_relative_path(self.working_subdir, field_name="working_subdir", allow_empty=True)
        validate_timeout_range(
            self.timeout_seconds,
            field_name="timeout_seconds",
            min_value=EXEC_ONCE_MIN_TIMEOUT_SECONDS,
            max_value=EXEC_ONCE_MAX_TIMEOUT_SECONDS,
        )
        validate_bounded_int(
            self.max_output_bytes,
            field_name="max_output_bytes",
            min_value=EXEC_ONCE_MIN_OUTPUT_BYTES,
            max_value=EXEC_ONCE_MAX_OUTPUT_BYTES,
        )


@dataclass(frozen=True, slots=True)
class HostManagedProcessExecResult:
    """一次性受控子进程执行的冻结结果。"""

    exit_code: int
    stdout: str
    stderr: str
    timed_out: bool

    def to_dict(self) -> dict[str, object]:
        return {
            "exit_code": int(self.exit_code),
            "stdout": self.stdout,
            "stderr": self.stderr,
            "timed_out": bool(self.timed_out),
        }


def clamp_tail_lines(value: object) -> int:
    """校验并限制日志尾行读取行数。"""
    if type(value) is not int or value < 1:
        raise ValueError("tail_lines 必须是正整数")
    return min(value, MAX_LOG_TAIL_LINES)


def validate_wol_mac_address(value: object) -> tuple[str, bytes]:
    """校验 6 字节 MAC 地址并返回标准化格式及原始字节。"""
    if type(value) is not str:
        raise ValueError("mac_address 必须是字符串")
    raw = value.strip()
    if not WOL_MAC_RE.fullmatch(raw):
        raise ValueError(f"mac_address 格式非法: {value!r}")
    mac_bytes = bytes.fromhex(raw.replace(":", "").replace("-", ""))
    if len(mac_bytes) != 6 or mac_bytes == b"\x00" * 6:
        raise ValueError("mac_address 不允许全 0 或非 6 字节地址")
    return ":".join(f"{byte:02X}" for byte in mac_bytes), mac_bytes


def validate_ipv4_address(value: object, *, field_name: str, allow_empty: bool = False) -> str:
    """校验 IPv4 地址字符串，可选允许空字符串。"""
    if type(value) is not str:
        raise ValueError(f"{field_name} 必须是字符串")
    raw = value.strip()
    if not raw:
        if allow_empty:
            return ""
        raise ValueError(f"{field_name} 不能为空")
    try:
        ip = ipaddress.IPv4Address(raw)
    except (ipaddress.AddressValueError, ValueError) as exc:
        raise ValueError(f"{field_name} 必须是合法 IPv4 地址: {value!r}") from exc
    if ip.is_unspecified or ip.is_multicast or ip.is_loopback or ip.is_link_local or str(ip) in {"100.100.100.200", "192.0.0.192", "168.63.129.16"}:
        raise ValueError(f"{field_name} 不属于允许的广播网络")
    return str(ip)


def validate_bmc_host(value: object) -> str:
    """校验 BMC IP 或主机名，拒绝控制字符、空白与 SSRF 元数据地址。"""
    if type(value) is not str or not value:
        raise ValueError("bmc_host 必须是非空字符串")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ValueError("bmc_host 不允许包含空白或控制字符")
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        ip = None
    if ip is not None:
        mapped = ip.ipv4_mapped if ip.version == 6 else None
        if (
            ip.is_unspecified
            or ip.is_multicast
            or str(ip) in BMC_METADATA_IP_STRINGS
            or (ip.version == 4 and ip.is_link_local)
            or (
                mapped is not None
                and (
                    mapped.is_unspecified
                    or mapped.is_multicast
                    or mapped.is_link_local
                    or str(mapped) in BMC_METADATA_IP_STRINGS
                )
            )
        ):
            raise ValueError(f"bmc_host 禁止使用保留或元数据地址: {value!r}")
        return str(ip)

    lowered = value.lower().rstrip(".")
    if not lowered or len(lowered) > 253:
        raise ValueError(f"bmc_host 主机名格式非法: {value!r}")
    if lowered in BMC_METADATA_HOSTNAMES or lowered.endswith(".metadata.google.internal"):
        raise ValueError(f"bmc_host 禁止使用元数据主机名: {value!r}")
    labels = lowered.split(".")
    if any(BMC_HOSTNAME_LABEL_RE.fullmatch(label) is None for label in labels):
        raise ValueError(f"bmc_host 主机名格式非法: {value!r}")
    if labels[-1].isdigit():
        raise ValueError(f"bmc_host 格式非法: {value!r}")
    return value


@dataclass(frozen=True, slots=True)
class HostWolSendSpec:
    """宿主内部使用的冻结网络唤醒请求。"""

    plugin_id: str
    mac_address: str
    broadcast_address: str = "255.255.255.255"
    port: int = 9
    interface_ip: str = ""

    def __post_init__(self) -> None:
        validate_slug(self.plugin_id, field_name="plugin_id", pattern=PLUGIN_ID_RE)
        validate_wol_mac_address(self.mac_address)
        validate_ipv4_address(self.broadcast_address, field_name="broadcast_address")
        if type(self.port) is not int or self.port not in WOL_ALLOWED_PORTS:
            raise ValueError("port 仅允许整数 7 或 9")
        validate_ipv4_address(self.interface_ip, field_name="interface_ip", allow_empty=True)


@dataclass(frozen=True, slots=True)
class HostIpmiPowerSpec:
    """宿主内部使用的冻结受控 IPMI 电源操作请求。"""

    plugin_id: str
    bmc_host: str
    username: str
    password: str = field(repr=False)
    action: str
    port: int = 623
    timeout_seconds: float = 10.0
    allow_private_network: bool = False

    def __post_init__(self) -> None:
        validate_slug(self.plugin_id, field_name="plugin_id", pattern=PLUGIN_ID_RE)
        validate_bmc_host(self.bmc_host)
        if type(self.allow_private_network) is not bool:
            raise ValueError("allow_private_network 必须是布尔值")
        validate_line_prefix(self.username, field_name="username")
        if type(self.password) is not str or not self.password or "\x00" in self.password:
            raise ValueError("password 必须是不含空字节的非空字符串")
        if type(self.action) is not str or self.action.strip() not in IPMI_ALLOWED_ACTIONS:
            raise ValueError("action 仅允许 'status' 或 'on'")
        validate_bounded_int(
            self.port,
            field_name="port",
            min_value=IPMI_MIN_PORT,
            max_value=IPMI_MAX_PORT,
        )
        validate_timeout_range(
            self.timeout_seconds,
            field_name="timeout_seconds",
            min_value=IPMI_MIN_TIMEOUT_SECONDS,
            max_value=IPMI_MAX_TIMEOUT_SECONDS,
        )

    def __repr__(self) -> str:
        return (
            f"{type(self).__name__}(plugin_id={self.plugin_id!r}, bmc_host={self.bmc_host!r}, "
            f"username={self.username!r}, password='***', action={self.action!r}, "
            f"port={self.port!r}, timeout_seconds={self.timeout_seconds!r})"
        )
