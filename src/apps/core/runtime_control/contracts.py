"""运行时控制冻结契约：类型化 DTO 与不可信 payload 的严格校验。

定义 Host / Pool / Placement / Lease / 启动与停止命令等跨层契约；
所有不可信输入必须经本模块解析器校验后才允许进入运行时控制服务。
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from urllib.parse import urlsplit


class ContractValidationError(ValueError):
    """不可信 Runtime payload 违反冻结契约时抛出。"""


_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
_HEX_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_IDEMPOTENCY_KEY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$")
_SEMVER = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?$")
_HOST_LABEL = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_REFERENCE = re.compile(r"^[a-z][a-z0-9+.-]*://[A-Za-z0-9._~:/-]+$")
_ENVIRONMENT_NAME = re.compile(r"^SM_[A-Z0-9_]{1,127}$")
_MAX_PLUGIN_ENVIRONMENT_ENTRIES = 16
# Plugin values are opaque to Core, but they are still transported in a signed
# Runtime command whose body is bounded by the Gateway.  These public limits
# keep that envelope generic while allowing a plugin to pass a compact,
# integrity-checked configuration manifest without smuggling an unbounded blob.
MAX_PLUGIN_ENVIRONMENT_VALUE_BYTES = 60_000
MAX_PLUGIN_ENVIRONMENT_TOTAL_BYTES = 65_536
_ALLOWED_ENVIRONMENT_NAMES = frozenset(
    {
        "SM_PANEL_PUBLIC_URL",
        "SM_RUNTIME_IDLE_TIMEOUT_SECONDS",
    }
)
_ARCHITECTURES = {"x86_64", "amd64", "arm64", "aarch64", "loongarch64", "loong64"}
_STORAGE_MODES = {"node_local", "shared"}
_TARGET_KINDS = {"panel_local", "dedicated_hosts", "node_group", "fixed_node"}
_LEASE_STATES = {"acquiring", "active", "revoking", "released", "expired", "failed"}
_STOP_REASONS = {
    "user_requested",
    "user_confirmed",
    "idle_timeout",
    "max_runtime",
    "security_update",
    "admin_forced",
    "lease_lost",
    "resource_deleted",
    "storage_over_limit",
}

# R32d：stop_notice 是 Runtime 即将停止前的 120 秒预警通知。
# lease_lost / resource_deleted 两类场景 Runtime 可能已不可达，
# 故不在此触发预警；storage_over_limit 同样属于资源回收类，
# 走既有 stop 流程即可，不重复发 notice。
_STOP_NOTICE_REASONS = {
    "user_requested",
    "idle_timeout",
    "max_runtime",
    "security_update",
    "admin_forced",
}


def _is_loopback_http_hostname(hostname: str | None) -> bool:
    """仅识别 IP 回环地址与 RFC 6761 localhost 域名。"""
    if not hostname:
        return False
    normalized = hostname.rstrip(".").lower()
    if (
        normalized in {"localhost", "localhost.localdomain"}
        or normalized.endswith(".localhost")
    ):
        return True
    try:
        return ipaddress.ip_address(hostname).is_loopback
    except ValueError:
        return False


def _record(value: object, *, path: str, fields: set[str]) -> dict:
    """校验值为字段集合完全匹配的 Mapping。

    Raises:
        ContractValidationError: 非对象、含未知字段或缺失字段时抛出。
    """
    if not isinstance(value, Mapping):
        raise ContractValidationError(f"{path} must be an object")
    payload = dict(value)
    unknown = sorted(set(payload) - fields)
    if unknown:
        raise ContractValidationError(f"{path} unknown field: {unknown[0]}")
    missing = sorted(fields - set(payload))
    if missing:
        raise ContractValidationError(f"{path} missing field: {missing[0]}")
    return payload


def _integer(value: object, *, path: str, minimum: int, maximum: int | None = None) -> int:
    """校验整数并收敛到 ``[minimum, maximum]`` 范围内。"""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ContractValidationError(f"{path} must be an integer")
    if value < minimum or (maximum is not None and value > maximum):
        raise ContractValidationError(f"{path} is outside the allowed range")
    return value


def _boolean(value: object, *, path: str) -> bool:
    """校验值是否为布尔类型。"""
    if not isinstance(value, bool):
        raise ContractValidationError(f"{path} must be a boolean")
    return value


def _text(value: object, *, path: str, minimum: int = 1, maximum: int = 255) -> str:
    """校验字符串：无首尾空白、长度受限且不含控制字符。"""
    if not isinstance(value, str) or value != value.strip() or not minimum <= len(value) <= maximum:
        raise ContractValidationError(f"{path} is invalid")
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise ContractValidationError(f"{path} is invalid")
    return value


def _uuid(value: object, *, path: str, allow_none: bool = False) -> str | None:
    """校验 UUID 字符串并返回规范小写形式；``allow_none`` 时允许 ``None``。"""
    if value is None and allow_none:
        return None
    if not isinstance(value, str):
        raise ContractValidationError(f"{path} must be a UUID string")
    try:
        parsed = uuid.UUID(value)
    except (ValueError, AttributeError) as exc:
        raise ContractValidationError(f"{path} must be a UUID string") from exc
    canonical = str(parsed)
    if value.lower() != canonical:
        raise ContractValidationError(f"{path} must use canonical UUID form")
    return canonical


def _digest(value: object, *, path: str) -> str:
    """校验 ``sha256:<64 位十六进制>`` 格式的不可变摘要。"""
    if not isinstance(value, str) or not _DIGEST.fullmatch(value):
        raise ContractValidationError(f"{path} must be an immutable sha256 digest")
    return value


def _identifier(value: object, *, path: str) -> str:
    """校验标识符文本（字母数字开头，允许 ``._:-``，最长 128）。"""
    text = _text(value, path=path, maximum=128)
    if not _IDENTIFIER.fullmatch(text):
        raise ContractValidationError(f"{path} is invalid")
    return text


def _reference(value: object, *, path: str, schemes: set[str]) -> str:
    """校验不透明资源引用：scheme 白名单 + 路径段合法性。"""
    text = _text(value, path=path, maximum=500)
    if not _REFERENCE.fullmatch(text):
        raise ContractValidationError(f"{path} must be an opaque reference")
    scheme = text.split("://", 1)[0]
    if scheme not in schemes or "//" in text.split("://", 1)[1]:
        raise ContractValidationError(f"{path} has an unsupported reference scheme")
    segments = text.split("://", 1)[1].split("/")
    if any(segment in {"", ".", ".."} for segment in segments):
        raise ContractValidationError(f"{path} contains an invalid path segment")
    return text


def _architecture(value: object, *, path: str) -> str:
    """校验 CPU 架构标识是否在支持集合内。"""
    text = _text(value, path=path, maximum=32)
    if text not in _ARCHITECTURES:
        raise ContractValidationError(f"{path} is unsupported")
    return text


def _choice(value: object, *, path: str, choices: set[str]) -> str:
    """校验枚举取值是否在允许集合内。"""
    text = _text(value, path=path, maximum=64)
    if text not in choices:
        raise ContractValidationError(f"{path} is invalid")
    return text


def _sequence(value: object, *, path: str, maximum: int = 128) -> list:
    """校验值为序列（排除字符串 / 字节串）并限制最大条数。"""
    if not isinstance(value, Sequence) or isinstance(value, (str, bytes, bytearray)):
        raise ContractValidationError(f"{path} must be an array")
    result = list(value)
    if len(result) > maximum:
        raise ContractValidationError(f"{path} contains too many items")
    return result


def _hostname(value: object, *, path: str) -> str:
    """校验主机名或 IP 地址并返回规范形式（IP 去前导零变体）。"""
    text = _text(value, path=path, maximum=253).lower()
    if "://" in text or "/" in text or text.endswith("."):
        raise ContractValidationError(f"{path} must be a hostname or an IP address")
    try:
        address = ipaddress.ip_address(text.strip("[]"))
    except ValueError:
        pass
    else:
        # str() keeps the canonical form, so ``10.0.0.01`` or ``0:0:0:0:0:0:0:1``
        # cannot smuggle a spelling variant past the allowlist comparison.
        return str(address)
    if text in {"localhost", "localhost.localdomain"}:
        return text
    labels = text.split(".")
    if len(labels) < 2 or any(not _HOST_LABEL.fullmatch(label) for label in labels):
        raise ContractValidationError(f"{path} must be a hostname or an IP address")
    return text


def _base_path(value: object) -> str:
    """校验 base_path：绝对路径、以 / 结尾、无 ``.``/``..`` 段与查询片段。"""
    text = _text(value, path="runtime_spec.base_path", maximum=500)
    if not text.startswith("/") or not text.endswith("/") or "//" in text or "?" in text or "#" in text:
        raise ContractValidationError("runtime_spec.base_path is invalid")
    if any(segment in {".", ".."} for segment in text.split("/")):
        raise ContractValidationError("runtime_spec.base_path is invalid")
    return text


@dataclass(frozen=True)
class RuntimeResourcesSpec:
    """运行时资源配额规格（CPU / 内存 / 进程数 / 文件句柄 / 最长运行时间）。"""

    cpu_millicores: int
    cpu_weight: int
    memory_high_bytes: int
    memory_max_bytes: int
    memory_swap_max_bytes: int
    pids_max: int
    nofile_max: int
    max_runtime_seconds: int

    def to_dict(self) -> dict[str, int]:
        """转换为可序列化字典。"""
        return {
            "cpu_millicores": self.cpu_millicores,
            "cpu_weight": self.cpu_weight,
            "memory_high_bytes": self.memory_high_bytes,
            "memory_max_bytes": self.memory_max_bytes,
            "memory_swap_max_bytes": self.memory_swap_max_bytes,
            "pids_max": self.pids_max,
            "nofile_max": self.nofile_max,
            "max_runtime_seconds": self.max_runtime_seconds,
        }


@dataclass(frozen=True)
class RuntimeVolumeSpec:
    """运行时卷规格（容量 / inode / 单文件 / tmpfs 上限与属主）。"""

    volume_ref: str
    storage_mode: str
    bytes_logical_limit: int
    inodes_logical_limit: int
    single_file_bytes: int
    tmpfs_bytes: int
    uid: int
    gid: int

    def to_dict(self) -> dict[str, object]:
        """转换为可序列化字典。"""
        return {
            "volume_ref": self.volume_ref,
            "storage_mode": self.storage_mode,
            "bytes_logical_limit": self.bytes_logical_limit,
            "inodes_logical_limit": self.inodes_logical_limit,
            "single_file_bytes": self.single_file_bytes,
            "tmpfs_bytes": self.tmpfs_bytes,
            "uid": self.uid,
            "gid": self.gid,
        }


@dataclass(frozen=True)
class RuntimeIoSpec:
    """运行时磁盘 IO 限速规格（读写带宽与 IOPS）。"""

    read_bps: int
    write_bps: int
    read_iops: int
    write_iops: int

    def to_dict(self) -> dict[str, int]:
        """转换为可序列化字典。"""
        return {
            "read_bps": self.read_bps,
            "write_bps": self.write_bps,
            "read_iops": self.read_iops,
            "write_iops": self.write_iops,
        }


@dataclass(frozen=True)
class RuntimeNetworkSpec:
    """运行时网络出站规格（带宽 / 连接数 / DNS 策略 / 主机与端口白名单）。"""

    egress_bps: int
    max_connections: int
    dns_policy: str
    allowed_hosts: tuple[str, ...]
    allowed_ports: tuple[int, ...]

    def to_dict(self) -> dict[str, object]:
        """转换为可序列化字典（元组字段转为列表）。"""
        return {
            "egress_bps": self.egress_bps,
            "max_connections": self.max_connections,
            "dns_policy": self.dns_policy,
            "allowed_hosts": list(self.allowed_hosts),
            "allowed_ports": list(self.allowed_ports),
        }


@dataclass(frozen=True)
class RuntimeSecretFileSpec:
    """Secret 文件挂载规格（引用 / 挂载路径 / 只读权限位）。"""

    secret_ref: str
    mount_path: str
    mode: int

    def to_dict(self) -> dict[str, object]:
        """转换为可序列化字典。"""
        return {
            "secret_ref": self.secret_ref,
            "mount_path": self.mount_path,
            "mode": self.mode,
        }


@dataclass(frozen=True)
class RuntimeSpec:
    """运行时完整启动规格（镜像 / 资源 / 卷 / IO / 网络 / Secret / 环境）。"""

    schema_version: int
    resource_id: str
    owner_user_id: int
    project_id: str
    image_digest: str
    resources: RuntimeResourcesSpec
    volume: RuntimeVolumeSpec
    io: RuntimeIoSpec
    network: RuntimeNetworkSpec
    secret_files: tuple[RuntimeSecretFileSpec, ...]
    environment: tuple[tuple[str, str], ...]
    plugin_environment: tuple[tuple[str, str], ...]
    container_port: int
    base_path: str
    image_pull_policy: str

    def to_dict(self) -> dict[str, object]:
        """转换为可序列化字典（嵌套规格递归展开）。"""
        return {
            "schema_version": self.schema_version,
            "resource_id": self.resource_id,
            "owner_user_id": self.owner_user_id,
            "project_id": self.project_id,
            "image_digest": self.image_digest,
            "resources": self.resources.to_dict(),
            "volume": self.volume.to_dict(),
            "io": self.io.to_dict(),
            "network": self.network.to_dict(),
            "secret_files": [item.to_dict() for item in self.secret_files],
            "environment": dict(self.environment),
            "plugin_environment": dict(self.plugin_environment),
            "container_port": self.container_port,
            "base_path": self.base_path,
            "image_pull_policy": self.image_pull_policy,
        }


def _parse_resources(value: object) -> RuntimeResourcesSpec:
    """解析并校验资源配额字段，含内存高低水位一致性检查。"""
    payload = _record(value, path="runtime_spec.resources", fields={
        "cpu_millicores", "cpu_weight", "memory_high_bytes", "memory_max_bytes",
        "memory_swap_max_bytes", "pids_max", "nofile_max", "max_runtime_seconds",
    })
    memory_high = _integer(payload["memory_high_bytes"], path="runtime_spec.resources.memory_high_bytes", minimum=64 * 1024**2)
    memory_max = _integer(payload["memory_max_bytes"], path="runtime_spec.resources.memory_max_bytes", minimum=64 * 1024**2)
    if memory_high > memory_max:
        raise ContractValidationError("runtime_spec.resources.memory_high_bytes exceeds memory_max_bytes")
    return RuntimeResourcesSpec(
        cpu_millicores=_integer(payload["cpu_millicores"], path="runtime_spec.resources.cpu_millicores", minimum=100, maximum=256_000),
        cpu_weight=_integer(payload["cpu_weight"], path="runtime_spec.resources.cpu_weight", minimum=1, maximum=10_000),
        memory_high_bytes=memory_high,
        memory_max_bytes=memory_max,
        memory_swap_max_bytes=_integer(payload["memory_swap_max_bytes"], path="runtime_spec.resources.memory_swap_max_bytes", minimum=0),
        pids_max=_integer(payload["pids_max"], path="runtime_spec.resources.pids_max", minimum=16, maximum=65_535),
        nofile_max=_integer(payload["nofile_max"], path="runtime_spec.resources.nofile_max", minimum=64, maximum=1_048_576),
        max_runtime_seconds=_integer(payload["max_runtime_seconds"], path="runtime_spec.resources.max_runtime_seconds", minimum=60, maximum=7 * 24 * 3600),
    )


def _parse_volume(value: object) -> RuntimeVolumeSpec:
    """解析并校验卷规格：子限额不得超过总容量。"""
    payload = _record(value, path="runtime_spec.volume", fields={
        "volume_ref", "storage_mode", "bytes_logical_limit", "inodes_logical_limit",
        "single_file_bytes", "tmpfs_bytes", "uid", "gid",
    })
    hard_limit = _integer(payload["bytes_logical_limit"], path="runtime_spec.volume.bytes_logical_limit", minimum=64 * 1024**2)
    single_file = _integer(payload["single_file_bytes"], path="runtime_spec.volume.single_file_bytes", minimum=1)
    tmpfs = _integer(payload["tmpfs_bytes"], path="runtime_spec.volume.tmpfs_bytes", minimum=1)
    if single_file > hard_limit or tmpfs > hard_limit:
        raise ContractValidationError("runtime_spec.volume child limit exceeds bytes_logical_limit")
    return RuntimeVolumeSpec(
        volume_ref=_reference(payload["volume_ref"], path="runtime_spec.volume.volume_ref", schemes={"resource-volume", "shared-volume"}),
        storage_mode=_choice(payload["storage_mode"], path="runtime_spec.volume.storage_mode", choices=_STORAGE_MODES),
        bytes_logical_limit=hard_limit,
        inodes_logical_limit=_integer(payload["inodes_logical_limit"], path="runtime_spec.volume.inodes_logical_limit", minimum=1024),
        single_file_bytes=single_file,
        tmpfs_bytes=tmpfs,
        uid=_integer(payload["uid"], path="runtime_spec.volume.uid", minimum=1, maximum=2**31 - 1),
        gid=_integer(payload["gid"], path="runtime_spec.volume.gid", minimum=1, maximum=2**31 - 1),
    )


def _parse_io(value: object) -> RuntimeIoSpec:
    """解析并校验 IO 限速字段。"""
    payload = _record(value, path="runtime_spec.io", fields={"read_bps", "write_bps", "read_iops", "write_iops"})
    return RuntimeIoSpec(
        read_bps=_integer(payload["read_bps"], path="runtime_spec.io.read_bps", minimum=1),
        write_bps=_integer(payload["write_bps"], path="runtime_spec.io.write_bps", minimum=1),
        read_iops=_integer(payload["read_iops"], path="runtime_spec.io.read_iops", minimum=1),
        write_iops=_integer(payload["write_iops"], path="runtime_spec.io.write_iops", minimum=1),
    )


def _parse_network(value: object) -> RuntimeNetworkSpec:
    """解析并校验网络规格：白名单去重，deny_all 不得携带条目。"""
    payload = _record(value, path="runtime_spec.network", fields={
        "egress_bps", "max_connections", "dns_policy", "allowed_hosts", "allowed_ports",
    })
    policy = _choice(payload["dns_policy"], path="runtime_spec.network.dns_policy", choices={"deny_all", "allowlist"})
    hosts = tuple(_hostname(item, path="runtime_spec.network.allowed_hosts[]") for item in _sequence(payload["allowed_hosts"], path="runtime_spec.network.allowed_hosts", maximum=128))
    ports = tuple(_integer(item, path="runtime_spec.network.allowed_ports[]", minimum=1, maximum=65_535) for item in _sequence(payload["allowed_ports"], path="runtime_spec.network.allowed_ports", maximum=128))
    if len(set(hosts)) != len(hosts) or len(set(ports)) != len(ports):
        raise ContractValidationError("runtime_spec.network allowlist contains duplicates")
    if policy == "allowlist" and (not hosts or not ports):
        raise ContractValidationError("runtime_spec.network allowlist must not be empty")
    if policy == "deny_all" and (hosts or ports):
        raise ContractValidationError("runtime_spec.network deny_all cannot contain allowlist entries")
    return RuntimeNetworkSpec(
        egress_bps=_integer(payload["egress_bps"], path="runtime_spec.network.egress_bps", minimum=1),
        max_connections=_integer(payload["max_connections"], path="runtime_spec.network.max_connections", minimum=1, maximum=65_535),
        dns_policy=policy,
        allowed_hosts=hosts,
        allowed_ports=ports,
    )


def _parse_secret_files(value: object) -> tuple[RuntimeSecretFileSpec, ...]:
    """解析并校验 Secret 文件挂载：路径唯一、位于 /run/secrets 下且只读。"""
    entries = _sequence(value, path="runtime_spec.secret_files", maximum=32)
    parsed: list[RuntimeSecretFileSpec] = []
    seen_paths: set[str] = set()
    for index, entry in enumerate(entries):
        path = f"runtime_spec.secret_files[{index}]"
        payload = _record(entry, path=path, fields={"secret_ref", "mount_path", "mode"})
        mount_path = _text(payload["mount_path"], path=f"{path}.mount_path", maximum=255)
        if not mount_path.startswith("/run/secrets/") or "//" in mount_path:
            raise ContractValidationError(f"{path}.mount_path must be under /run/secrets")
        segments = mount_path.split("/")
        if any(segment in {".", ".."} for segment in segments) or mount_path.endswith("/"):
            raise ContractValidationError(f"{path}.mount_path is invalid")
        if mount_path in seen_paths:
            raise ContractValidationError("runtime_spec.secret_files mount_path must be unique")
        seen_paths.add(mount_path)
        mode = _integer(payload["mode"], path=f"{path}.mode", minimum=0)
        if mode not in {0o400, 0o440}:
            raise ContractValidationError(f"{path}.mode must be read-only")
        parsed.append(RuntimeSecretFileSpec(
            secret_ref=_reference(payload["secret_ref"], path=f"{path}.secret_ref", schemes={"plugin-secret", "resource-secret"}),
            mount_path=mount_path,
            mode=mode,
        ))
    return tuple(parsed)


def _parse_environment(
    value: object,
    *,
    network: RuntimeNetworkSpec,
) -> tuple[tuple[str, str], ...]:
    """解析并校验宿主环境变量：仅允许白名单键，Panel URL 受网络白名单约束。"""
    if not isinstance(value, Mapping) or len(value) > 8:
        raise ContractValidationError("runtime_spec.environment must be an object")
    allowed = set(value)
    result: list[tuple[str, str]] = []
    for name, raw in value.items():
        if (
            not isinstance(name, str)
            or not _ENVIRONMENT_NAME.fullmatch(name)
            or name not in _ALLOWED_ENVIRONMENT_NAMES
        ):
            raise ContractValidationError("runtime_spec.environment field is forbidden")
        if name not in allowed or not isinstance(raw, str):
            raise ContractValidationError("runtime_spec.environment field is forbidden")
        if raw != raw.strip() or not raw or len(raw) > 2048:
            raise ContractValidationError("runtime_spec.environment value is invalid")
        if any(ord(character) < 32 or ord(character) == 127 for character in raw):
            raise ContractValidationError("runtime_spec.environment value is invalid")
        if name == "SM_RUNTIME_IDLE_TIMEOUT_SECONDS":
            if not raw.isascii() or not raw.isdigit():
                raise ContractValidationError("runtime_spec.environment idle timeout is invalid")
            timeout = int(raw)
            if str(timeout) != raw or not 60 <= timeout <= 86400:
                raise ContractValidationError("runtime_spec.environment idle timeout is invalid")
        elif name == "SM_PANEL_PUBLIC_URL":
            parsed = urlsplit(raw)
            try:
                port = parsed.port
            except ValueError as exc:
                raise ContractValidationError(
                    "runtime_spec.environment Panel URL is invalid"
                ) from exc
            effective_port = port or (80 if parsed.scheme == "http" else 443)
            path_segments = tuple(
                segment for segment in parsed.path.split("/") if segment
            )
            local_http = (
                parsed.scheme == "http"
                and _is_loopback_http_hostname(parsed.hostname)
            )
            if (
                parsed.scheme not in {"https", "http"}
                or (parsed.scheme == "http" and not local_http)
                or not parsed.hostname
                or parsed.username
                or parsed.password
                or parsed.query
                or parsed.fragment
                or parsed.hostname.lower() not in network.allowed_hosts
                or effective_port not in network.allowed_ports
            ):
                raise ContractValidationError(
                    "runtime_spec.environment Panel URL is invalid"
                )
            if name == "SM_PANEL_PUBLIC_URL" and parsed.path not in {"", "/"}:
                raise ContractValidationError(
                    "runtime_spec.environment Panel URL is invalid"
                )
        result.append((name, raw))
    return tuple(sorted(result))


def _parse_plugin_environment(value: object) -> tuple[tuple[str, str], ...]:
    """校验插件自有、非敏感的不透明环境值（限条数与字节总量）。"""
    if not isinstance(value, Mapping):
        raise ContractValidationError(
            "runtime_spec.plugin_environment must be an object"
        )
    if len(value) > _MAX_PLUGIN_ENVIRONMENT_ENTRIES:
        raise ContractValidationError(
            "runtime_spec.plugin_environment entry count exceeds limit"
        )
    result: list[tuple[str, str]] = []
    total_bytes = 0
    for name, raw in value.items():
        if (
            not isinstance(name, str)
            or not _ENVIRONMENT_NAME.fullmatch(name)
            or not isinstance(raw, str)
        ):
            raise ContractValidationError(
                "runtime_spec.plugin_environment field is forbidden"
            )
        value_bytes = len(raw.encode("utf-8"))
        if (
            raw != raw.strip()
            or not raw
            or value_bytes > MAX_PLUGIN_ENVIRONMENT_VALUE_BYTES
        ):
            raise ContractValidationError(
                "runtime_spec.plugin_environment value is invalid"
            )
        if any(ord(character) < 32 or ord(character) == 127 for character in raw):
            raise ContractValidationError(
                "runtime_spec.plugin_environment value is invalid"
            )
        total_bytes += value_bytes
        if total_bytes > MAX_PLUGIN_ENVIRONMENT_TOTAL_BYTES:
            raise ContractValidationError(
                "runtime_spec.plugin_environment total value size exceeds limit"
            )
        result.append((name, raw))
    return tuple(sorted(result))


def parse_runtime_spec(value: object) -> RuntimeSpec:
    """解析并校验完整运行时启动规格。"""
    payload = _record(value, path="runtime_spec", fields={
        "schema_version", "resource_id", "owner_user_id", "project_id", "image_digest",
        "resources", "volume", "io", "network", "secret_files", "environment",
        "plugin_environment", "container_port",
        "base_path", "image_pull_policy",
    })
    network = _parse_network(payload["network"])
    return RuntimeSpec(
        schema_version=_integer(payload["schema_version"], path="runtime_spec.schema_version", minimum=2, maximum=2),
        resource_id=str(_uuid(payload["resource_id"], path="runtime_spec.resource_id")),
        owner_user_id=_integer(payload["owner_user_id"], path="runtime_spec.owner_user_id", minimum=1),
        project_id=str(_uuid(payload["project_id"], path="runtime_spec.project_id")),
        image_digest=_digest(payload["image_digest"], path="runtime_spec.image_digest"),
        resources=_parse_resources(payload["resources"]),
        volume=_parse_volume(payload["volume"]),
        io=_parse_io(payload["io"]),
        network=network,
        secret_files=_parse_secret_files(payload["secret_files"]),
        environment=_parse_environment(payload["environment"], network=network),
        plugin_environment=_parse_plugin_environment(payload["plugin_environment"]),
        container_port=_integer(payload["container_port"], path="runtime_spec.container_port", minimum=1, maximum=65_535),
        base_path=_base_path(payload["base_path"]),
        image_pull_policy=_choice(payload["image_pull_policy"], path="runtime_spec.image_pull_policy", choices={"never", "if_not_present"}),
    )


@dataclass(frozen=True)
class RuntimeHostCapability:
    """宿主能力探测报告（隔离 / 配额 / 网络 / 存储后端等声明）。"""

    schema_version: int
    contract: str
    host_id: str
    host_instance_id: str
    agent_version: str
    agent_digest: str
    architecture: str
    challenge: str
    reported_at: int
    container: bool
    non_root: bool
    cgroup_v2: bool
    disk_hard_quota: bool
    inode_quota: bool
    io_limit: bool
    network_namespace: bool
    reverse_proxy: bool
    reverse_tunnel: bool
    storage_modes: tuple[str, ...]
    # Additive authenticated probe metadata. Legacy signed probes omit both;
    # absence must not be interpreted as proof of a particular filesystem.
    storage_backend: str | None = None
    disk_quota_metric: str | None = None

    @property
    def supports_hostile_multitenant(self) -> bool:
        """全部敌意多租户隔离能力齐备时返回 ``True``。"""
        return all((
            self.container,
            self.non_root,
            self.cgroup_v2,
            self.disk_hard_quota,
            self.inode_quota,
            self.io_limit,
            self.network_namespace,
            self.reverse_proxy,
        ))

    def to_dict(self) -> dict[str, object]:
        """转换为可序列化字典；旧版签名探测省略存储后端字段。"""
        value = {
            "schema_version": self.schema_version,
            "contract": self.contract,
            "host_id": self.host_id,
            "host_instance_id": self.host_instance_id,
            "agent_version": self.agent_version,
            "agent_digest": self.agent_digest,
            "architecture": self.architecture,
            "challenge": self.challenge,
            "reported_at": self.reported_at,
            "container": self.container,
            "non_root": self.non_root,
            "cgroup_v2": self.cgroup_v2,
            "disk_hard_quota": self.disk_hard_quota,
            "inode_quota": self.inode_quota,
            "io_limit": self.io_limit,
            "network_namespace": self.network_namespace,
            "reverse_proxy": self.reverse_proxy,
            "reverse_tunnel": self.reverse_tunnel,
            "storage_modes": list(self.storage_modes),
        }
        if self.storage_backend is not None:
            value["storage_backend"] = self.storage_backend
            value["disk_quota_metric"] = self.disk_quota_metric
        return value


def parse_runtime_host_capability(value: object) -> RuntimeHostCapability:
    """解析并校验宿主能力报告，含存储后端与配额指标一致性检查。"""
    fields = {
        "schema_version", "contract", "host_id", "host_instance_id", "agent_version",
        "agent_digest", "architecture", "challenge", "reported_at", "container", "non_root",
        "cgroup_v2", "disk_hard_quota", "inode_quota", "io_limit", "network_namespace",
        "reverse_proxy", "reverse_tunnel", "storage_modes",
    }
    storage_fields = {"storage_backend", "disk_quota_metric"}
    if isinstance(value, Mapping) and storage_fields.intersection(value):
        fields |= storage_fields
    payload = _record(value, path="host_capability", fields=fields)
    contract = _text(payload["contract"], path="host_capability.contract", maximum=64)
    if contract != "runtime.v1":
        raise ContractValidationError("host_capability.contract is unsupported")
    agent_version = _text(payload["agent_version"], path="host_capability.agent_version", maximum=64)
    if not _SEMVER.fullmatch(agent_version):
        raise ContractValidationError("host_capability.agent_version is invalid")
    challenge = _text(payload["challenge"], path="host_capability.challenge", minimum=32, maximum=256)
    if not re.fullmatch(r"[A-Za-z0-9_-]+", challenge):
        raise ContractValidationError("host_capability.challenge is invalid")
    storage_modes = tuple(
        _choice(item, path="host_capability.storage_modes[]", choices=_STORAGE_MODES)
        for item in _sequence(payload["storage_modes"], path="host_capability.storage_modes", maximum=2)
    )
    if not storage_modes or len(set(storage_modes)) != len(storage_modes):
        raise ContractValidationError("host_capability.storage_modes is invalid")
    hard_quota = _boolean(payload["disk_hard_quota"], path="host_capability.disk_hard_quota")
    inode_quota = _boolean(payload["inode_quota"], path="host_capability.inode_quota")
    backend = metric = None
    if "storage_backend" in payload:
        backend = _choice(payload["storage_backend"], path="host_capability.storage_backend",
                          choices={"named", "loop_ext4", "zfs_dataset"})
        metric = _choice(payload["disk_quota_metric"], path="host_capability.disk_quota_metric",
                         choices={"logical_bytes", "referenced_bytes"})
        if (metric == "referenced_bytes") != (backend == "zfs_dataset"):
            raise ContractValidationError("host_capability disk quota metric differs from storage backend")
        if backend == "named" and (hard_quota or inode_quota):
            raise ContractValidationError("named volume does not provide hard quota")
        if backend == "zfs_dataset" and inode_quota:
            raise ContractValidationError("ZFS dataset does not provide a native inode quota")
    return RuntimeHostCapability(
        schema_version=_integer(payload["schema_version"], path="host_capability.schema_version", minimum=1, maximum=1),
        contract=contract,
        host_id=str(_uuid(payload["host_id"], path="host_capability.host_id")),
        host_instance_id=str(_uuid(payload["host_instance_id"], path="host_capability.host_instance_id")),
        agent_version=agent_version,
        agent_digest=_digest(payload["agent_digest"], path="host_capability.agent_digest"),
        architecture=_architecture(payload["architecture"], path="host_capability.architecture"),
        challenge=challenge,
        reported_at=_integer(payload["reported_at"], path="host_capability.reported_at", minimum=1),
        container=_boolean(payload["container"], path="host_capability.container"),
        non_root=_boolean(payload["non_root"], path="host_capability.non_root"),
        cgroup_v2=_boolean(payload["cgroup_v2"], path="host_capability.cgroup_v2"),
        disk_hard_quota=hard_quota,
        inode_quota=inode_quota,
        io_limit=_boolean(payload["io_limit"], path="host_capability.io_limit"),
        network_namespace=_boolean(payload["network_namespace"], path="host_capability.network_namespace"),
        reverse_proxy=_boolean(payload["reverse_proxy"], path="host_capability.reverse_proxy"),
        reverse_tunnel=_boolean(payload["reverse_tunnel"], path="host_capability.reverse_tunnel"),
        storage_modes=storage_modes,
        storage_backend=backend,
        disk_quota_metric=metric,
    )


@dataclass(frozen=True)
class RuntimePlacement:
    """资源放置决策（宿主 / 目标类型 / 存储位置 / 代理端点 / 版本）。"""

    placement_id: str
    resource_id: str
    pool_id: str
    target_kind: str
    host_id: str
    node_uuid: str | None
    host_instance_id: str
    architecture: str
    storage_mode: str
    storage_location_ref: str
    image_digest: str
    security_profile_version: int
    proxy_endpoint_ref: str
    allocated_at: int
    version: int

    def to_dict(self) -> dict[str, object]:
        """转换为可序列化字典。"""
        return {
            "placement_id": self.placement_id,
            "resource_id": self.resource_id,
            "pool_id": self.pool_id,
            "target_kind": self.target_kind,
            "host_id": self.host_id,
            "node_uuid": self.node_uuid,
            "host_instance_id": self.host_instance_id,
            "architecture": self.architecture,
            "storage_mode": self.storage_mode,
            "storage_location_ref": self.storage_location_ref,
            "image_digest": self.image_digest,
            "security_profile_version": self.security_profile_version,
            "proxy_endpoint_ref": self.proxy_endpoint_ref,
            "allocated_at": self.allocated_at,
            "version": self.version,
        }


def parse_resource_placement(value: object) -> RuntimePlacement:
    """解析并校验资源放置：节点类目标必须携带 node_uuid，其余禁止。"""
    fields = {
        "placement_id", "resource_id", "pool_id", "target_kind", "host_id", "node_uuid",
        "host_instance_id", "architecture", "storage_mode", "storage_location_ref",
        "image_digest", "security_profile_version", "proxy_endpoint_ref", "allocated_at", "version",
    }
    payload = _record(value, path="placement", fields=fields)
    target_kind = _choice(payload["target_kind"], path="placement.target_kind", choices=_TARGET_KINDS)
    node_uuid = _uuid(payload["node_uuid"], path="placement.node_uuid", allow_none=True)
    if target_kind in {"node_group", "fixed_node"} and node_uuid is None:
        raise ContractValidationError("placement.node_uuid is required for node-backed target")
    if target_kind in {"panel_local", "dedicated_hosts"} and node_uuid is not None:
        raise ContractValidationError("placement.node_uuid is forbidden for non-node target")
    return RuntimePlacement(
        placement_id=str(_uuid(payload["placement_id"], path="placement.placement_id")),
        resource_id=str(_uuid(payload["resource_id"], path="placement.resource_id")),
        pool_id=str(_uuid(payload["pool_id"], path="placement.pool_id")),
        target_kind=target_kind,
        host_id=str(_uuid(payload["host_id"], path="placement.host_id")),
        node_uuid=node_uuid,
        host_instance_id=str(_uuid(payload["host_instance_id"], path="placement.host_instance_id")),
        architecture=_architecture(payload["architecture"], path="placement.architecture"),
        storage_mode=_choice(payload["storage_mode"], path="placement.storage_mode", choices=_STORAGE_MODES),
        storage_location_ref=_reference(payload["storage_location_ref"], path="placement.storage_location_ref", schemes={"resource-volume", "shared-volume"}),
        image_digest=_digest(payload["image_digest"], path="placement.image_digest"),
        security_profile_version=_integer(payload["security_profile_version"], path="placement.security_profile_version", minimum=1),
        proxy_endpoint_ref=_reference(payload["proxy_endpoint_ref"], path="placement.proxy_endpoint_ref", schemes={"runtime-endpoint"}),
        allocated_at=_integer(payload["allocated_at"], path="placement.allocated_at", minimum=1),
        version=_integer(payload["version"], path="placement.version", minimum=1),
    )


@dataclass(frozen=True)
class RuntimeLease:
    """运行时租约（持有者 / fencing epoch / 状态与时间窗）。"""

    lease_id: str
    resource_id: str
    placement_id: str
    placement_version: int
    host_id: str
    runtime_id: str
    holder_gateway_id: str
    fencing_epoch: int
    state: str
    issued_at: int
    renewed_at: int
    expires_at: int
    config_version: int

    def to_dict(self) -> dict[str, object]:
        """转换为可序列化字典。"""
        return {
            "lease_id": self.lease_id,
            "resource_id": self.resource_id,
            "placement_id": self.placement_id,
            "placement_version": self.placement_version,
            "host_id": self.host_id,
            "runtime_id": self.runtime_id,
            "holder_gateway_id": self.holder_gateway_id,
            "fencing_epoch": self.fencing_epoch,
            "state": self.state,
            "issued_at": self.issued_at,
            "renewed_at": self.renewed_at,
            "expires_at": self.expires_at,
            "config_version": self.config_version,
        }


def parse_runtime_lease(value: object) -> RuntimeLease:
    """解析并校验租约，时间戳须满足 issued ≤ renewed < expires。"""
    fields = {
        "lease_id", "resource_id", "placement_id", "placement_version", "host_id",
        "runtime_id", "holder_gateway_id", "fencing_epoch", "state", "issued_at",
        "renewed_at", "expires_at", "config_version",
    }
    payload = _record(value, path="lease", fields=fields)
    issued_at = _integer(payload["issued_at"], path="lease.issued_at", minimum=1)
    renewed_at = _integer(payload["renewed_at"], path="lease.renewed_at", minimum=issued_at)
    expires_at = _integer(payload["expires_at"], path="lease.expires_at", minimum=renewed_at + 1)
    return RuntimeLease(
        lease_id=str(_uuid(payload["lease_id"], path="lease.lease_id")),
        resource_id=str(_uuid(payload["resource_id"], path="lease.resource_id")),
        placement_id=str(_uuid(payload["placement_id"], path="lease.placement_id")),
        placement_version=_integer(payload["placement_version"], path="lease.placement_version", minimum=1),
        host_id=str(_uuid(payload["host_id"], path="lease.host_id")),
        runtime_id=_identifier(payload["runtime_id"], path="lease.runtime_id"),
        holder_gateway_id=_identifier(payload["holder_gateway_id"], path="lease.holder_gateway_id"),
        fencing_epoch=_integer(payload["fencing_epoch"], path="lease.fencing_epoch", minimum=1),
        state=_choice(payload["state"], path="lease.state", choices=_LEASE_STATES),
        issued_at=issued_at,
        renewed_at=renewed_at,
        expires_at=expires_at,
        config_version=_integer(payload["config_version"], path="lease.config_version", minimum=1),
    )


@dataclass(frozen=True)
class RuntimeStartCommand:
    """运行时启动命令（租约 + 规格 + 幂等键 + 可选缓存镜像要求）。"""

    request_id: str
    idempotency_key: str
    lease: RuntimeLease
    spec: RuntimeSpec
    spec_sha256: str
    require_cached_image: bool = False


@dataclass(frozen=True)
class RuntimeStopCommand:
    """运行时停止命令（租约引用 + 宽限期 + 停止原因）。"""

    request_id: str
    idempotency_key: str
    lease_id: str
    resource_id: str
    placement_version: int
    fencing_epoch: int
    grace_seconds: int
    reason: str


def _canonical_sha256(payload: Mapping[str, object]) -> str:
    """对 payload 做键排序规范化 JSON 序列化并计算 SHA-256。"""
    encoded = json.dumps(dict(payload), ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _idempotency_key(value: object, *, path: str) -> str:
    """校验幂等键格式（8-128 位安全 token）。"""
    text = _text(value, path=path, minimum=8, maximum=128)
    if not _IDEMPOTENCY_KEY.fullmatch(text):
        raise ContractValidationError(f"{path} is invalid")
    return text


def parse_runtime_start_command(value: object) -> RuntimeStartCommand:
    """解析并校验启动命令：spec_sha256 必须与规范化 spec 摘要一致。"""
    fields = {"request_id", "idempotency_key", "lease", "spec", "spec_sha256"}
    if isinstance(value, Mapping) and "require_cached_image" in value:
        fields.add("require_cached_image")
    payload = _record(value, path="start_command", fields=fields)
    if not isinstance(payload["spec"], Mapping):
        raise ContractValidationError("start_command.spec must be an object")
    supplied_hash = _text(payload["spec_sha256"], path="start_command.spec_sha256", minimum=64, maximum=64)
    if not _HEX_SHA256.fullmatch(supplied_hash) or supplied_hash != _canonical_sha256(payload["spec"]):
        raise ContractValidationError("start_command.spec_sha256 does not match spec")
    lease = parse_runtime_lease(payload["lease"])
    spec = parse_runtime_spec(payload["spec"])
    if lease.resource_id != spec.resource_id:
        raise ContractValidationError("start_command lease and spec resource_id differ")
    return RuntimeStartCommand(
        request_id=str(_uuid(payload["request_id"], path="start_command.request_id")),
        idempotency_key=_idempotency_key(payload["idempotency_key"], path="start_command.idempotency_key"),
        lease=lease,
        spec=spec,
        spec_sha256=supplied_hash,
        require_cached_image=_boolean(payload.get("require_cached_image", False), path="start_command.require_cached_image"),
    )


def parse_runtime_stop_command(value: object) -> RuntimeStopCommand:
    """解析并校验停止命令（宽限期 0-300 秒，原因受枚举约束）。"""
    payload = _record(value, path="stop_command", fields={
        "request_id", "idempotency_key", "lease_id", "resource_id", "placement_version",
        "fencing_epoch", "grace_seconds", "reason",
    })
    return RuntimeStopCommand(
        request_id=str(_uuid(payload["request_id"], path="stop_command.request_id")),
        idempotency_key=_idempotency_key(payload["idempotency_key"], path="stop_command.idempotency_key"),
        lease_id=str(_uuid(payload["lease_id"], path="stop_command.lease_id")),
        resource_id=str(_uuid(payload["resource_id"], path="stop_command.resource_id")),
        placement_version=_integer(payload["placement_version"], path="stop_command.placement_version", minimum=1),
        fencing_epoch=_integer(payload["fencing_epoch"], path="stop_command.fencing_epoch", minimum=1),
        grace_seconds=_integer(payload["grace_seconds"], path="stop_command.grace_seconds", minimum=0, maximum=300),
        reason=_choice(payload["reason"], path="stop_command.reason", choices=_STOP_REASONS),
    )


@dataclass(frozen=True)
class RuntimeStopNoticeCommand:
    """R32d：Runtime 即将停止前的 120 秒预警命令。

    与 RuntimeStopCommand 区别：
    - 没有 grace_seconds，改用 countdown_seconds（提前多少秒预警，默认 120）；
    - 新增 cancellable 标志（仅 idle_timeout/user_requested 可取消，
      max_runtime/security_update/admin_forced 不可取消）；
    - reason 集合排除 lease_lost/resource_deleted/storage_over_limit
      （这些场景 Runtime 可能不可达或走既有回收流程）。
    """

    request_id: str
    idempotency_key: str
    lease_id: str
    resource_id: str
    placement_version: int
    fencing_epoch: int
    countdown_seconds: int
    reason: str
    cancellable: bool


def parse_runtime_stop_notice_command(
    value: object,
) -> RuntimeStopNoticeCommand:
    """解析 stop_notice 命令 payload，校验字段类型与取值范围。"""
    payload = _record(value, path="stop_notice_command", fields={
        "request_id", "idempotency_key", "lease_id", "resource_id",
        "placement_version", "fencing_epoch", "countdown_seconds", "reason",
        "cancellable",
    })
    reason = _choice(
        payload["reason"], path="stop_notice_command.reason",
        choices=_STOP_NOTICE_REASONS,
    )
    cancellable = _boolean(payload["cancellable"], path="stop_notice_command.cancellable")
    # max-run、安全撤销、管理员强制操作不能无限取消。
    # cancellable=True 只允许 idle_timeout / user_requested。
    if cancellable and reason not in {"idle_timeout", "user_requested"}:
        raise ContractValidationError(
            "stop_notice_command.cancellable is only allowed for idle_timeout or user_requested"
        )
    return RuntimeStopNoticeCommand(
        request_id=str(_uuid(payload["request_id"], path="stop_notice_command.request_id")),
        idempotency_key=_idempotency_key(
            payload["idempotency_key"], path="stop_notice_command.idempotency_key",
        ),
        lease_id=str(_uuid(payload["lease_id"], path="stop_notice_command.lease_id")),
        resource_id=str(_uuid(payload["resource_id"], path="stop_notice_command.resource_id")),
        placement_version=_integer(
            payload["placement_version"], path="stop_notice_command.placement_version", minimum=1,
        ),
        fencing_epoch=_integer(
            payload["fencing_epoch"], path="stop_notice_command.fencing_epoch", minimum=1,
        ),
        countdown_seconds=_integer(
            payload["countdown_seconds"], path="stop_notice_command.countdown_seconds",
            minimum=120, maximum=600,
        ),
        reason=reason,
        cancellable=cancellable,
    )


__all__ = [
    "ContractValidationError",
    "RuntimePlacement",
    "RuntimeHostCapability",
    "RuntimeIoSpec",
    "RuntimeLease",
    "RuntimeNetworkSpec",
    "RuntimeResourcesSpec",
    "RuntimeSpec",
    "RuntimeSecretFileSpec",
    "RuntimeStartCommand",
    "RuntimeStopCommand",
    "RuntimeStopNoticeCommand",
    "RuntimeVolumeSpec",
    "parse_resource_placement",
    "parse_runtime_host_capability",
    "parse_runtime_lease",
    "parse_runtime_spec",
    "parse_runtime_start_command",
    "parse_runtime_stop_command",
    "parse_runtime_stop_notice_command",
]
