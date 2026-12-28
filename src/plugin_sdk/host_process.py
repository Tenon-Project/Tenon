"""沙箱插件调用宿主托管子进程能力 ``host.process.managed`` 的公开契约。

插件在 ``plugin.yaml`` 声明 ``host.process.managed`` 权限后，可通过
``ctx.call_capability("host.process.managed", <Request>)``、
``ctx.call_capability("host.process.managed.<op>", <Request>)`` 或
``ctx.host_process.<op>(...)`` 注册并监管经 SHA-256 校验的宿主运行时包内二进制。
"""
from __future__ import annotations

import ipaddress
import math
import re
from collections.abc import Mapping
from dataclasses import dataclass, field


CAPABILITY_HOST_PROCESS_MANAGED = "host.process.managed"
OP_REGISTER_RUNTIME = "host.process.managed.register_runtime"
OP_LIST_RUNTIMES = "host.process.managed.list_runtimes"
OP_START = "host.process.managed.start"
OP_STOP = "host.process.managed.stop"
OP_RESTART = "host.process.managed.restart"
OP_STATUS = "host.process.managed.status"
OP_LIST = "host.process.managed.list"
OP_LOGS = "host.process.managed.logs"
OP_REMOVE = "host.process.managed.remove"
OP_LOOPBACK_TCP_EXCHANGE = "host.process.managed.loopback_tcp_exchange"
OP_EXEC_ONCE = "host.process.managed.exec_once"
OP_SEND_WOL = "host.process.managed.send_wol"
OP_IPMI_POWER = "host.process.managed.ipmi_power"

_WOL_MAC_RE = re.compile(r"^[0-9A-Fa-f]{2}([:\-])[0-9A-Fa-f]{2}(?:\1[0-9A-Fa-f]{2}){4}$")
_WOL_ALLOWED_PORTS = frozenset({7, 9})
_IPMI_ALLOWED_ACTIONS = frozenset({"status", "on"})
_BMC_HOSTNAME_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_METADATA_HOSTNAMES = frozenset({"metadata.google.internal"})
_METADATA_IP_STRINGS = frozenset({"169.254.169.254", "169.254.170.2", "fd00:ec2::254"})


def _require_non_empty_str(value: object, field_name: str) -> str:
    """校验非空字符串并去除首尾空白。"""
    if type(value) is not str or not value.strip():
        raise ValueError(f"{field_name} 必须是非空字符串")
    return value.strip()


def _require_str(value: object, field_name: str) -> str:
    """校验值为字符串（允许空串）。"""
    if type(value) is not str:
        raise ValueError(f"{field_name} 必须是字符串")
    return value


def _require_str_tuple(value: object, field_name: str) -> tuple[str, ...]:
    """校验值为字符串元组。"""
    if type(value) is not tuple or any(type(item) is not str for item in value):
        raise ValueError(f"{field_name} 必须是字符串元组")
    return value


def _require_env_pairs(value: object, field_name: str) -> tuple[tuple[str, str], ...]:
    """校验值为 (str, str) 键值元组序列。"""
    if type(value) is not tuple:
        raise ValueError(f"{field_name} 必须是 (key, value) 元组序列")
    for pair in value:
        if type(pair) is not tuple or len(pair) != 2 or type(pair[0]) is not str or type(pair[1]) is not str:
            raise ValueError(f"{field_name} 元素必须是 (str, str) 元组")
    return value


def _coerce_str_tuple(value: object, field_name: str) -> tuple[str, ...]:
    """把列表或元组收敛为字符串元组；``None`` 归一为空元组。"""
    if value is None:
        return ()
    if type(value) not in {list, tuple}:
        raise ValueError(f"{field_name} 必须是列表或元组")
    items = tuple(value)
    if any(type(item) is not str for item in items):
        raise ValueError(f"{field_name} 元素必须是字符串")
    return items


def _coerce_env_pairs(value: object) -> tuple[tuple[str, str], ...]:
    """把字典或键值序列收敛为排序后的 (str, str) 元组。"""
    if value is None:
        return ()
    if isinstance(value, Mapping):
        pairs: list[tuple[str, str]] = []
        for k, v in value.items():
            if type(k) is not str or type(v) is not str:
                raise ValueError("env 键和值必须都是字符串")
            pairs.append((k, v))
        return tuple(sorted(pairs))
    if type(value) in {list, tuple}:
        pairs = []
        for entry in value:
            if type(entry) not in {list, tuple} or len(entry) != 2:
                raise ValueError("env 项必须是长度为 2 的键值元组")
            if type(entry[0]) is not str or type(entry[1]) is not str:
                raise ValueError("env 键和值必须都是字符串")
            pairs.append((entry[0], entry[1]))
        return tuple(pairs)
    raise ValueError("env 必须是字典或 (key, value) 元组序列")


def _require_bounded_int(value: object, field_name: str, *, min_value: int, max_value: int) -> int:
    """校验值为 [min_value, max_value] 范围内的整数。"""
    if type(value) is not int or not (min_value <= value <= max_value):
        raise ValueError(f"{field_name} 必须是 {min_value}..{max_value} 的整数")
    return value


def _require_bounded_timeout(value: object, field_name: str, *, min_value: float, max_value: float) -> float:
    """校验值为 [min_value, max_value] 范围内的有限数字并转为 float。"""
    if type(value) not in {int, float} or isinstance(value, bool):
        raise ValueError(f"{field_name} 必须是数字")
    numeric = float(value)
    if not math.isfinite(numeric) or not (min_value <= numeric <= max_value):
        raise ValueError(f"{field_name} 必须在 {min_value}..{max_value} 之间")
    return numeric


def _require_prefix_str(value: object, field_name: str) -> str:
    """校验非空且不含换行、空字节的字符串。"""
    if type(value) is not str or not value.strip() or "\r" in value or "\n" in value or "\x00" in value:
        raise ValueError(f"{field_name} 必须是不含换行或空字节的非空字符串")
    return value


def _validate_wol_mac(value: object) -> str:
    """校验 MAC 地址格式并归一为大写冒号分隔形式。"""
    if type(value) is not str:
        raise ValueError("mac_address 必须是字符串")
    raw = value.strip()
    if not _WOL_MAC_RE.fullmatch(raw):
        raise ValueError(f"mac_address 格式非法: {value!r}")
    mac_bytes = bytes.fromhex(raw.replace(":", "").replace("-", ""))
    if len(mac_bytes) != 6 or mac_bytes == b"\x00" * 6:
        raise ValueError("mac_address 不允许全 0 或非 6 字节地址")
    return ":".join(f"{byte:02X}" for byte in mac_bytes)


def _validate_ipv4(value: object, field_name: str, *, allow_empty: bool = False) -> str:
    """校验 IPv4 地址，拒绝未指定、组播、回环、链路本地及云元数据地址。"""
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


def _validate_bmc_host(value: object) -> str:
    """校验 BMC 主机名为 IP 或合法域名，拒绝保留与元数据地址。"""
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
            or str(ip) in _METADATA_IP_STRINGS
            or (ip.version == 4 and ip.is_link_local)
            or (
                mapped is not None
                and (
                    mapped.is_unspecified
                    or mapped.is_multicast
                    or mapped.is_link_local
                    or str(mapped) in _METADATA_IP_STRINGS
                )
            )
        ):
            raise ValueError(f"bmc_host 禁止使用保留或元数据地址: {value!r}")
        return str(ip)

    lowered = value.lower().rstrip(".")
    if not lowered or len(lowered) > 253:
        raise ValueError(f"bmc_host 主机名格式非法: {value!r}")
    if lowered in _METADATA_HOSTNAMES or lowered.endswith(".metadata.google.internal"):
        raise ValueError(f"bmc_host 禁止使用元数据主机名: {value!r}")
    labels = lowered.split(".")
    if any(_BMC_HOSTNAME_LABEL_RE.fullmatch(label) is None for label in labels):
        raise ValueError(f"bmc_host 主机名格式非法: {value!r}")
    if labels[-1].isdigit():
        raise ValueError(f"bmc_host 格式非法: {value!r}")
    return value


@dataclass(frozen=True, slots=True)
class HostRuntimePackageRegisterRequest:
    """注册并校验宿主运行时包（tar.gz + manifest.json）的请求载荷。"""

    name: str
    version: str
    arch: str
    archive_path: str
    manifest_path: str = ""
    expected_archive_sha256: str = ""
    manifest: Mapping[str, object] | None = None

    def __post_init__(self) -> None:
        """构造期校验包名、版本、架构与 manifest 来源。"""
        _require_non_empty_str(self.name, "name")
        _require_non_empty_str(self.version, "version")
        _require_non_empty_str(self.arch, "arch")
        _require_non_empty_str(self.archive_path, "archive_path")
        _require_str(self.manifest_path, "manifest_path")
        _require_str(self.expected_archive_sha256, "expected_archive_sha256")
        if not self.manifest_path.strip() and self.manifest is None:
            raise ValueError("manifest_path 与 manifest 必须至少提供一个")
        if self.manifest is not None and not isinstance(self.manifest, Mapping):
            raise ValueError("manifest 必须是对象")

    @classmethod
    def from_mapping(cls, payload: Mapping[str, object]) -> "HostRuntimePackageRegisterRequest":
        """从映射载荷构造并拒绝未知字段。"""
        allowed = {
            "name",
            "version",
            "arch",
            "archive_path",
            "manifest_path",
            "expected_archive_sha256",
            "manifest",
        }
        unknown = set(payload.keys()) - allowed
        if unknown:
            raise ValueError(f"包含未知字段: {', '.join(sorted(unknown))}")
        return cls(
            name=payload.get("name"),  # type: ignore[arg-type]
            version=payload.get("version"),  # type: ignore[arg-type]
            arch=payload.get("arch"),  # type: ignore[arg-type]
            archive_path=payload.get("archive_path"),  # type: ignore[arg-type]
            manifest_path=payload.get("manifest_path", ""),  # type: ignore[arg-type]
            expected_archive_sha256=payload.get("expected_archive_sha256", ""),  # type: ignore[arg-type]
            manifest=payload.get("manifest"),  # type: ignore[arg-type]
        )


@dataclass(frozen=True, slots=True)
class HostRuntimePackageListRequest:
    """查询调用插件已注册运行时包列表的请求载荷。"""

    name: str = ""

    def __post_init__(self) -> None:
        """构造期校验名称过滤参数。"""
        _require_str(self.name, "name")

    @classmethod
    def from_mapping(cls, payload: Mapping[str, object]) -> "HostRuntimePackageListRequest":
        """从映射载荷构造并拒绝未知字段。"""
        unknown = set(payload.keys()) - {"name"}
        if unknown:
            raise ValueError(f"包含未知字段: {', '.join(sorted(unknown))}")
        return cls(name=payload.get("name", ""))  # type: ignore[arg-type]


@dataclass(frozen=True, slots=True)
class HostManagedProcessStartRequest:
    """声明或启动宿主托管子进程的请求载荷。"""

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
        """构造期校验进程名、运行时、可执行文件与重启策略参数。"""
        _require_non_empty_str(self.process_name, "process_name")
        _require_non_empty_str(self.runtime_name, "runtime_name")
        _require_non_empty_str(self.runtime_version, "runtime_version")
        _require_non_empty_str(self.runtime_arch, "runtime_arch")
        _require_non_empty_str(self.executable, "executable")
        _require_str_tuple(self.args, "args")
        _require_env_pairs(self.env, "env")
        _require_str_tuple(self.env_whitelist, "env_whitelist")
        _require_str(self.working_subdir, "working_subdir")
        _require_str(self.run_as_user, "run_as_user")
        _require_non_empty_str(self.restart_policy, "restart_policy")
        if type(self.max_restarts) is not int or self.max_restarts < 0:
            raise ValueError("max_restarts 必须是非负整数")
        if type(self.backoff_initial_seconds) not in {int, float} or isinstance(
            self.backoff_initial_seconds, bool
        ):
            raise ValueError("backoff_initial_seconds 必须是数字")
        if type(self.backoff_max_seconds) not in {int, float} or isinstance(
            self.backoff_max_seconds, bool
        ):
            raise ValueError("backoff_max_seconds 必须是数字")
        if type(self.stop_timeout_seconds) not in {int, float} or isinstance(
            self.stop_timeout_seconds, bool
        ):
            raise ValueError("stop_timeout_seconds 必须是数字")
        if type(self.reset_backoff) is not bool:
            raise ValueError("reset_backoff 必须是布尔值")

    @classmethod
    def from_mapping(cls, payload: Mapping[str, object]) -> "HostManagedProcessStartRequest":
        """从映射载荷构造并拒绝未知字段。"""
        allowed = {
            "process_name",
            "runtime_name",
            "runtime_version",
            "runtime_arch",
            "executable",
            "args",
            "env",
            "env_whitelist",
            "working_subdir",
            "run_as_user",
            "restart_policy",
            "max_restarts",
            "backoff_initial_seconds",
            "backoff_max_seconds",
            "stop_timeout_seconds",
            "reset_backoff",
        }
        unknown = set(payload.keys()) - allowed
        if unknown:
            raise ValueError(f"包含未知字段: {', '.join(sorted(unknown))}")
        return cls(
            process_name=payload.get("process_name"),  # type: ignore[arg-type]
            runtime_name=payload.get("runtime_name"),  # type: ignore[arg-type]
            runtime_version=payload.get("runtime_version"),  # type: ignore[arg-type]
            runtime_arch=payload.get("runtime_arch"),  # type: ignore[arg-type]
            executable=payload.get("executable"),  # type: ignore[arg-type]
            args=_coerce_str_tuple(payload.get("args", ()), "args"),
            env=_coerce_env_pairs(payload.get("env", ())),
            env_whitelist=_coerce_str_tuple(payload.get("env_whitelist", ()), "env_whitelist"),
            working_subdir=payload.get("working_subdir", ""),  # type: ignore[arg-type]
            run_as_user=payload.get("run_as_user", ""),  # type: ignore[arg-type]
            restart_policy=payload.get("restart_policy", "on_failure"),  # type: ignore[arg-type]
            max_restarts=payload.get("max_restarts", 10),  # type: ignore[arg-type]
            backoff_initial_seconds=payload.get("backoff_initial_seconds", 1.0),  # type: ignore[arg-type]
            backoff_max_seconds=payload.get("backoff_max_seconds", 60.0),  # type: ignore[arg-type]
            stop_timeout_seconds=payload.get("stop_timeout_seconds", 5.0),  # type: ignore[arg-type]
            reset_backoff=payload.get("reset_backoff", True),  # type: ignore[arg-type]
        )


@dataclass(frozen=True, slots=True)
class HostManagedProcessNameRequest:
    """按进程名称执行控制或查询的通用单字段请求基类载荷。"""

    process_name: str

    def __post_init__(self) -> None:
        """构造期校验进程名非空。"""
        _require_non_empty_str(self.process_name, "process_name")


@dataclass(frozen=True, slots=True)
class HostManagedProcessStopRequest(HostManagedProcessNameRequest):
    """停止指定宿主托管子进程的请求载荷。"""


@dataclass(frozen=True, slots=True)
class HostManagedProcessRestartRequest(HostManagedProcessNameRequest):
    """重启指定宿主托管子进程的请求载荷。"""


@dataclass(frozen=True, slots=True)
class HostManagedProcessStatusRequest(HostManagedProcessNameRequest):
    """查询指定宿主托管子进程状态的请求载荷。"""


@dataclass(frozen=True, slots=True)
class HostManagedProcessRemoveRequest(HostManagedProcessNameRequest):
    """移除已停止宿主托管子进程声明的请求载荷。"""


@dataclass(frozen=True, slots=True)
class HostManagedProcessListRequest:
    """列出调用插件托管子进程的请求载荷。"""

    runtime_name: str = ""

    def __post_init__(self) -> None:
        """构造期校验运行时名称过滤参数。"""
        _require_str(self.runtime_name, "runtime_name")

    @classmethod
    def from_mapping(cls, payload: Mapping[str, object]) -> "HostManagedProcessListRequest":
        """从映射载荷构造并拒绝未知字段。"""
        unknown = set(payload.keys()) - {"runtime_name"}
        if unknown:
            raise ValueError(f"包含未知字段: {', '.join(sorted(unknown))}")
        return cls(runtime_name=payload.get("runtime_name", ""))  # type: ignore[arg-type]


@dataclass(frozen=True, slots=True)
class HostManagedProcessLogsRequest:
    """读取宿主托管子进程有界日志尾部的请求载荷。"""

    process_name: str
    stream: str = "all"
    tail_lines: int = 100

    def __post_init__(self) -> None:
        """构造期校验进程名、日志流与尾随行数。"""
        _require_non_empty_str(self.process_name, "process_name")
        _require_non_empty_str(self.stream, "stream")
        if type(self.tail_lines) is not int or self.tail_lines < 1:
            raise ValueError("tail_lines 必须是正整数")

    @classmethod
    def from_mapping(cls, payload: Mapping[str, object]) -> "HostManagedProcessLogsRequest":
        """从映射载荷构造并拒绝未知字段。"""
        unknown = set(payload.keys()) - {"process_name", "stream", "tail_lines"}
        if unknown:
            raise ValueError(f"包含未知字段: {', '.join(sorted(unknown))}")
        return cls(
            process_name=payload.get("process_name"),  # type: ignore[arg-type]
            stream=payload.get("stream", "all"),  # type: ignore[arg-type]
            tail_lines=payload.get("tail_lines", 100),  # type: ignore[arg-type]
        )


@dataclass(frozen=True, slots=True)
class HostLoopbackTcpExchangeRequest:
    """向本机回环地址 127.0.0.1 端口顺序发送命令并读取单行或块状响应的请求载荷。"""

    port: int
    commands: tuple[str, ...]
    block_start_prefix: str = "BEGIN "
    block_end_prefix: str = "END "
    timeout_seconds: float = 5.0
    max_lines: int = 4096
    max_line_bytes: int = 8192

    def __post_init__(self) -> None:
        """构造期校验端口、命令列表与输出界限参数。"""
        _require_bounded_int(self.port, "port", min_value=1024, max_value=65535)
        if type(self.commands) is not tuple or not (1 <= len(self.commands) <= 32):
            raise ValueError("commands 必须是包含 1..32 条命令行的元组")
        for index, cmd in enumerate(self.commands):
            if type(cmd) is not str or not cmd.strip():
                raise ValueError(f"commands[{index}] 必须是非空字符串")
            if "\r" in cmd or "\n" in cmd or "\x00" in cmd:
                raise ValueError(f"commands[{index}] 禁止包含回车、换行或空字节")
        _require_prefix_str(self.block_start_prefix, "block_start_prefix")
        _require_prefix_str(self.block_end_prefix, "block_end_prefix")
        _require_bounded_timeout(self.timeout_seconds, "timeout_seconds", min_value=0.1, max_value=30.0)
        _require_bounded_int(self.max_lines, "max_lines", min_value=1, max_value=16384)
        _require_bounded_int(self.max_line_bytes, "max_line_bytes", min_value=128, max_value=65536)

    @classmethod
    def from_mapping(cls, payload: Mapping[str, object]) -> "HostLoopbackTcpExchangeRequest":
        """从映射载荷构造并拒绝未知字段（绝不接受目标地址参数）。"""
        if not isinstance(payload, Mapping):
            raise ValueError("loopback_tcp_exchange 请求载荷必须是对象")
        allowed = {
            "port",
            "commands",
            "block_start_prefix",
            "block_end_prefix",
            "timeout_seconds",
            "max_lines",
            "max_line_bytes",
        }
        unknown = set(payload.keys()) - allowed
        if unknown:
            raise ValueError(f"包含未知字段: {', '.join(sorted(unknown))}")
        return cls(
            port=payload.get("port"),  # type: ignore[arg-type]
            commands=_coerce_str_tuple(payload.get("commands"), "commands"),
            block_start_prefix=payload.get("block_start_prefix", "BEGIN "),  # type: ignore[arg-type]
            block_end_prefix=payload.get("block_end_prefix", "END "),  # type: ignore[arg-type]
            timeout_seconds=payload.get("timeout_seconds", 5.0),  # type: ignore[arg-type]
            max_lines=payload.get("max_lines", 4096),  # type: ignore[arg-type]
            max_line_bytes=payload.get("max_line_bytes", 8192),  # type: ignore[arg-type]
        )


@dataclass(frozen=True, slots=True)
class HostManagedProcessExecRequest:
    """在宿主侧一次性执行已注册运行时包内二进制的请求载荷。"""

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
        """构造期校验运行时、可执行文件与超时输出界限。"""
        _require_non_empty_str(self.runtime_name, "runtime_name")
        _require_non_empty_str(self.runtime_version, "runtime_version")
        _require_non_empty_str(self.runtime_arch, "runtime_arch")
        _require_non_empty_str(self.executable, "executable")
        _require_str_tuple(self.args, "args")
        _require_env_pairs(self.env, "env")
        _require_str_tuple(self.env_whitelist, "env_whitelist")
        _require_str(self.working_subdir, "working_subdir")
        _require_bounded_timeout(self.timeout_seconds, "timeout_seconds", min_value=0.1, max_value=30.0)
        _require_bounded_int(self.max_output_bytes, "max_output_bytes", min_value=1024, max_value=1048576)

    @classmethod
    def from_mapping(cls, payload: Mapping[str, object]) -> "HostManagedProcessExecRequest":
        """从映射载荷构造并拒绝未知字段。"""
        if not isinstance(payload, Mapping):
            raise ValueError("exec_once 请求载荷必须是对象")
        allowed = {
            "runtime_name",
            "runtime_version",
            "runtime_arch",
            "executable",
            "args",
            "env",
            "env_whitelist",
            "working_subdir",
            "timeout_seconds",
            "max_output_bytes",
        }
        unknown = set(payload.keys()) - allowed
        if unknown:
            raise ValueError(f"包含未知字段: {', '.join(sorted(unknown))}")
        return cls(
            runtime_name=payload.get("runtime_name"),  # type: ignore[arg-type]
            runtime_version=payload.get("runtime_version"),  # type: ignore[arg-type]
            runtime_arch=payload.get("runtime_arch"),  # type: ignore[arg-type]
            executable=payload.get("executable"),  # type: ignore[arg-type]
            args=_coerce_str_tuple(payload.get("args", ()), "args"),
            env=_coerce_env_pairs(payload.get("env", ())),
            env_whitelist=_coerce_str_tuple(payload.get("env_whitelist", ()), "env_whitelist"),
            working_subdir=payload.get("working_subdir", ""),  # type: ignore[arg-type]
            timeout_seconds=payload.get("timeout_seconds", 15.0),  # type: ignore[arg-type]
            max_output_bytes=payload.get("max_output_bytes", 262144),  # type: ignore[arg-type]
        )


@dataclass(frozen=True, slots=True)
class HostWolSendRequest:
    """在宿主侧发送标准 102 字节网络唤醒 UDP 魔术包的请求载荷。"""

    mac_address: str
    broadcast_address: str = "255.255.255.255"
    port: int = 9
    interface_ip: str = ""

    def __post_init__(self) -> None:
        """构造期校验 MAC、广播地址、端口与网卡 IP。"""
        _validate_wol_mac(self.mac_address)
        _validate_ipv4(self.broadcast_address, "broadcast_address")
        if type(self.port) is not int or self.port not in _WOL_ALLOWED_PORTS:
            raise ValueError("port 仅允许整数 7 或 9")
        _validate_ipv4(self.interface_ip, "interface_ip", allow_empty=True)

    @classmethod
    def from_mapping(cls, payload: Mapping[str, object]) -> "HostWolSendRequest":
        """从映射载荷构造并拒绝未知字段。"""
        if not isinstance(payload, Mapping):
            raise ValueError("send_wol 请求载荷必须是对象")
        allowed = {"mac_address", "broadcast_address", "port", "interface_ip"}
        unknown = set(payload.keys()) - allowed
        if unknown:
            raise ValueError(f"包含未知字段: {', '.join(sorted(unknown))}")
        return cls(
            mac_address=payload.get("mac_address"),  # type: ignore[arg-type]
            broadcast_address=payload.get("broadcast_address", "255.255.255.255"),  # type: ignore[arg-type]
            port=payload.get("port", 9),  # type: ignore[arg-type]
            interface_ip=payload.get("interface_ip", ""),  # type: ignore[arg-type]
        )


@dataclass(frozen=True, slots=True)
class HostIpmiPowerRequest:
    """在宿主 worker 路径执行受控 IPMI 电源状态查询或开机的请求载荷。"""

    bmc_host: str
    username: str
    password: str = field(repr=False)
    action: str
    port: int = 623
    timeout_seconds: float = 10.0
    egress: str = "bmc"

    def __post_init__(self) -> None:
        """构造期校验 BMC 主机、凭据、动作与端口超时参数。"""
        _validate_bmc_host(self.bmc_host)
        _require_prefix_str(self.egress, "egress")
        _require_prefix_str(self.username, "username")
        if type(self.password) is not str or not self.password or "\x00" in self.password:
            raise ValueError("password 必须是不含空字节的非空字符串")
        if type(self.action) is not str or self.action.strip() not in _IPMI_ALLOWED_ACTIONS:
            raise ValueError("action 仅允许 'status' 或 'on'")
        _require_bounded_int(self.port, "port", min_value=1, max_value=65535)
        _require_bounded_timeout(self.timeout_seconds, "timeout_seconds", min_value=1.0, max_value=30.0)

    def __repr__(self) -> str:
        """安全字符串表示；密码字段以掩码呈现，绝不泄漏明文。"""
        return (
            f"{type(self).__name__}(bmc_host={self.bmc_host!r}, username={self.username!r}, "
            f"password='***', action={self.action!r}, port={self.port!r}, "
            f"timeout_seconds={self.timeout_seconds!r})"
        )

    @classmethod
    def from_mapping(cls, payload: Mapping[str, object]) -> "HostIpmiPowerRequest":
        """从映射载荷构造并拒绝未知字段。"""
        if not isinstance(payload, Mapping):
            raise ValueError("ipmi_power 请求载荷必须是对象")
        allowed = {"bmc_host", "username", "password", "action", "port", "timeout_seconds", "egress"}
        unknown = set(payload.keys()) - allowed
        if unknown:
            raise ValueError(f"包含未知字段: {', '.join(sorted(unknown))}")
        return cls(
            bmc_host=payload.get("bmc_host"),  # type: ignore[arg-type]
            egress=payload.get("egress", "bmc"),
            username=payload.get("username"),  # type: ignore[arg-type]
            password=payload.get("password"),  # type: ignore[arg-type]
            action=payload.get("action"),  # type: ignore[arg-type]
            port=payload.get("port", 623),  # type: ignore[arg-type]
            timeout_seconds=payload.get("timeout_seconds", 10.0),  # type: ignore[arg-type]
        )


__all__ = [
    "CAPABILITY_HOST_PROCESS_MANAGED",
    "HostIpmiPowerRequest",
    "HostLoopbackTcpExchangeRequest",
    "HostManagedProcessExecRequest",
    "HostManagedProcessListRequest",
    "HostManagedProcessLogsRequest",
    "HostManagedProcessRemoveRequest",
    "HostManagedProcessRestartRequest",
    "HostManagedProcessStartRequest",
    "HostManagedProcessStatusRequest",
    "HostManagedProcessStopRequest",
    "HostRuntimePackageListRequest",
    "HostRuntimePackageRegisterRequest",
    "HostWolSendRequest",
    "OP_EXEC_ONCE",
    "OP_IPMI_POWER",
    "OP_LIST",
    "OP_LIST_RUNTIMES",
    "OP_LOGS",
    "OP_LOOPBACK_TCP_EXCHANGE",
    "OP_REGISTER_RUNTIME",
    "OP_REMOVE",
    "OP_RESTART",
    "OP_SEND_WOL",
    "OP_START",
    "OP_STATUS",
    "OP_STOP",
]
