"""插件网关转发服务清单解析器。

负责独立解析与校验 ``plugin.yaml`` 中的 ``gateway_services`` 声明，
与仅处理数据访问契约的 ``manifest_v2.py`` 解耦；安装、加载与启用均复用本模块。
"""
from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass


_SERVICE_NAME_PATTERN = re.compile(r"^[a-z][a-z0-9_-]{0,62}$")
_BINDING_NAME_PATTERN = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_CALLABLE_NAME_PATTERN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
_PERMISSION_CODE_PATTERN = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")

VALID_SERVICE_MODES = frozenset({"static", "dynamic"})
VALID_PROTOCOLS = frozenset({"http", "websocket"})
VALID_ACCESS_MODES = frozenset({"public", "login", "permission", "resource"})
VALID_ENTRY_KINDS = frozenset({"path", "subdomain", "custom"})
VALID_TARGET_KINDS = frozenset({"direct", "node"})

_ALLOWED_SERVICE_KEYS = frozenset({
    "name",
    "mode",
    "protocols",
    "access",
    "permission_code",
    "authorize",
    "entry",
    "target",
})
_ALLOWED_BINDING_KEYS = frozenset({"kind", "binding"})


@dataclass(frozen=True, slots=True)
class EntryBindingSpec:
    """网关服务入口绑定声明。"""

    kind: str
    binding: str

    def __post_init__(self) -> None:
        """校验入口类型与绑定引用名。"""
        if type(self.kind) is not str or self.kind not in VALID_ENTRY_KINDS:
            raise ValueError(f"gateway_services.entry.kind 非法: {self.kind!r}")
        if type(self.binding) is not str or not _BINDING_NAME_PATTERN.fullmatch(self.binding):
            raise ValueError(f"gateway_services.entry.binding 非法: {self.binding!r}")

    def to_dict(self) -> dict[str, str]:
        """转换为可序列化的字典结构。"""
        return {"kind": self.kind, "binding": self.binding}


@dataclass(frozen=True, slots=True)
class TargetBindingSpec:
    """网关服务上游目标绑定声明。"""

    kind: str
    binding: str

    def __post_init__(self) -> None:
        """校验上游目标类型与绑定引用名。"""
        if type(self.kind) is not str or self.kind not in VALID_TARGET_KINDS:
            raise ValueError(f"gateway_services.target.kind 非法: {self.kind!r}")
        if type(self.binding) is not str or not _BINDING_NAME_PATTERN.fullmatch(self.binding):
            raise ValueError(f"gateway_services.target.binding 非法: {self.binding!r}")

    def to_dict(self) -> dict[str, str]:
        """转换为可序列化的字典结构。"""
        return {"kind": self.kind, "binding": self.binding}


@dataclass(frozen=True, slots=True)
class ServiceSpec:
    """单条插件网关服务声明规格。"""

    name: str
    mode: str
    protocols: tuple[str, ...]
    access: str
    entry: EntryBindingSpec
    target: TargetBindingSpec
    permission_code: str = ""
    authorize: str = ""

    def __post_init__(self) -> None:
        """校验服务名称、模式、协议、访问模式及授权绑定一致性。"""
        if type(self.name) is not str or not _SERVICE_NAME_PATTERN.fullmatch(self.name):
            raise ValueError(f"gateway_services.name 非法: {self.name!r}")
        if type(self.mode) is not str or self.mode not in VALID_SERVICE_MODES:
            raise ValueError(f"gateway_services[{self.name}].mode 非法: {self.mode!r}")
        if type(self.protocols) is not tuple or not self.protocols:
            raise ValueError(f"gateway_services[{self.name}].protocols 必须是非空元组")
        seen_protocols: set[str] = set()
        for proto in self.protocols:
            if type(proto) is not str or proto not in VALID_PROTOCOLS:
                raise ValueError(f"gateway_services[{self.name}].protocols 包含非法协议: {proto!r}")
            if proto in seen_protocols:
                raise ValueError(f"gateway_services[{self.name}].protocols 包含重复协议: {proto!r}")
            seen_protocols.add(proto)
        if type(self.access) is not str or self.access not in VALID_ACCESS_MODES:
            raise ValueError(f"gateway_services[{self.name}].access 非法或缺少显式声明: {self.access!r}")
        if not isinstance(self.entry, EntryBindingSpec):
            raise ValueError(f"gateway_services[{self.name}].entry 类型非法")
        if not isinstance(self.target, TargetBindingSpec):
            raise ValueError(f"gateway_services[{self.name}].target 类型非法")
        if type(self.permission_code) is not str:
            raise ValueError(f"gateway_services[{self.name}].permission_code 必须是字符串")
        if type(self.authorize) is not str:
            raise ValueError(f"gateway_services[{self.name}].authorize 必须是字符串")

        if self.access == "permission":
            if not self.permission_code or not _PERMISSION_CODE_PATTERN.fullmatch(self.permission_code):
                raise ValueError(f"gateway_services[{self.name}] 在 permission 模式下必须声明合法 permission_code")
        elif self.permission_code:
            raise ValueError(f"gateway_services[{self.name}] 非 permission 模式禁止声明 permission_code")

        if self.access == "resource":
            if not self.authorize or not _CALLABLE_NAME_PATTERN.fullmatch(self.authorize):
                raise ValueError(f"gateway_services[{self.name}] 在 resource 模式下必须声明合法 authorize 处理器")
        elif self.authorize:
            raise ValueError(f"gateway_services[{self.name}] 非 resource 模式禁止声明 authorize")

        if self.access == "public" and self.entry.kind == "path":
            raise ValueError(
                f"gateway_services[{self.name}] 公开服务禁止绑定面板同源 path 入口，必须使用独立子域或自定义域名"
            )

    def to_dict(self) -> dict[str, object]:
        """转换为规范化字典以写回清单结构。"""
        result: dict[str, object] = {
            "name": self.name,
            "mode": self.mode,
            "protocols": list(self.protocols),
            "access": self.access,
            "entry": self.entry.to_dict(),
            "target": self.target.to_dict(),
        }
        if self.permission_code:
            result["permission_code"] = self.permission_code
        if self.authorize:
            result["authorize"] = self.authorize
        return result


def _parse_entry_binding(service_name: str, raw_entry: object) -> EntryBindingSpec:
    """解析并校验单条入口绑定对象。"""
    if not isinstance(raw_entry, Mapping):
        raise ValueError(f"gateway_services[{service_name}].entry 必须是对象")
    unknown = set(raw_entry.keys()) - _ALLOWED_BINDING_KEYS
    if unknown:
        raise ValueError(
            f"gateway_services[{service_name}].entry 包含未知字段: {', '.join(sorted(str(k) for k in unknown))}"
        )
    if "kind" not in raw_entry or "binding" not in raw_entry:
        raise ValueError(f"gateway_services[{service_name}].entry 必须同时声明 kind 与 binding")
    kind = raw_entry["kind"]
    binding = raw_entry["binding"]
    if type(kind) is not str or type(binding) is not str:
        raise ValueError(f"gateway_services[{service_name}].entry 字段必须是字符串")
    return EntryBindingSpec(kind=kind.strip(), binding=binding.strip())


def _parse_target_binding(service_name: str, raw_target: object) -> TargetBindingSpec:
    """解析并校验单条目标绑定对象。"""
    if not isinstance(raw_target, Mapping):
        raise ValueError(f"gateway_services[{service_name}].target 必须是对象")
    unknown = set(raw_target.keys()) - _ALLOWED_BINDING_KEYS
    if unknown:
        raise ValueError(
            f"gateway_services[{service_name}].target 包含未知字段: {', '.join(sorted(str(k) for k in unknown))}"
        )
    if "kind" not in raw_target or "binding" not in raw_target:
        raise ValueError(f"gateway_services[{service_name}].target 必须同时声明 kind 与 binding")
    kind = raw_target["kind"]
    binding = raw_target["binding"]
    if type(kind) is not str or type(binding) is not str:
        raise ValueError(f"gateway_services[{service_name}].target 字段必须是字符串")
    return TargetBindingSpec(kind=kind.strip(), binding=binding.strip())


def parse_services(raw: object) -> tuple[ServiceSpec, ...]:
    """解析并校验 ``gateway_services`` 清单配置。

    拒绝同名服务、缺少授权处理器或权限码、未知字段、隐式公开访问与非法同源公开组合。

    Args:
        raw: ``plugin.yaml`` 中 ``gateway_services`` 节点的原始反序列化值。

    Returns:
        冻结的 :class:`ServiceSpec` 元组；未声明时返回空元组。

    Raises:
        ValueError: 结构非法、存在未知字段、同名冲突或访问约束不满足时抛出。
    """
    if raw is None:
        return ()
    if not isinstance(raw, Sequence) or isinstance(raw, (str, bytes, bytearray)):
        raise ValueError("gateway_services 必须是列表")
    if len(raw) > 64:
        raise ValueError("单个插件最多声明 64 个 gateway_services")

    seen_names: set[str] = set()
    specs: list[ServiceSpec] = []
    for index, item in enumerate(raw):
        if not isinstance(item, Mapping):
            raise ValueError(f"gateway_services[{index}] 必须是对象")
        unknown = set(item.keys()) - _ALLOWED_SERVICE_KEYS
        if unknown:
            raise ValueError(
                f"gateway_services[{index}] 包含未知字段: {', '.join(sorted(str(k) for k in unknown))}"
            )
        raw_name = item.get("name")
        if type(raw_name) is not str or not raw_name.strip():
            raise ValueError(f"gateway_services[{index}] 缺少合法的 name")
        name = raw_name.strip()
        if name in seen_names:
            raise ValueError(f"gateway_services 存在重复的服务名: {name}")
        seen_names.add(name)

        if "access" not in item or item["access"] is None:
            raise ValueError(f"gateway_services[{name}] 必须显式声明 access，禁止隐式公开")
        raw_access = item["access"]
        if type(raw_access) is not str or not raw_access.strip():
            raise ValueError(f"gateway_services[{name}].access 必须是非空字符串")

        raw_mode = item.get("mode")
        if type(raw_mode) is not str or not raw_mode.strip():
            raise ValueError(f"gateway_services[{name}].mode 必须是非空字符串")

        raw_protocols = item.get("protocols")
        if (
            not isinstance(raw_protocols, Sequence)
            or isinstance(raw_protocols, (str, bytes, bytearray))
            or len(raw_protocols) == 0
        ):
            raise ValueError(f"gateway_services[{name}].protocols 必须是非空协议列表")
        protocols_list: list[str] = []
        for proto in raw_protocols:
            if type(proto) is not str or not proto.strip():
                raise ValueError(f"gateway_services[{name}].protocols 元素必须是非空字符串")
            protocols_list.append(proto.strip())

        raw_perm = item.get("permission_code", "")
        if raw_perm is None:
            raw_perm = ""
        if type(raw_perm) is not str:
            raise ValueError(f"gateway_services[{name}].permission_code 必须是字符串")

        raw_authorize = item.get("authorize", "")
        if raw_authorize is None:
            raw_authorize = ""
        if type(raw_authorize) is not str:
            raise ValueError(f"gateway_services[{name}].authorize 必须是字符串")

        entry = _parse_entry_binding(name, item.get("entry"))
        target = _parse_target_binding(name, item.get("target"))

        specs.append(
            ServiceSpec(
                name=name,
                mode=raw_mode.strip(),
                protocols=tuple(protocols_list),
                access=raw_access.strip(),
                entry=entry,
                target=target,
                permission_code=raw_perm.strip(),
                authorize=raw_authorize.strip(),
            )
        )
    return tuple(specs)


def serialize_services(services: Sequence[ServiceSpec]) -> list[dict[str, object]]:
    """将已校验的服务规格序列转换为可 JSON 持久化的列表。"""
    return [spec.to_dict() for spec in services]


def _has_plugin_permission(permissions: set[str], required: str) -> bool:
    """检查插件权限集合是否覆盖所需网关权限。"""
    if "*" in permissions or required in permissions:
        return True
    return any(item.endswith(".*") and required.startswith(item[:-1]) for item in permissions)


def validate_gateway_service_bindings(
    services: Sequence[ServiceSpec],
    *,
    permissions: Iterable[str],
    registered_authorizers: Iterable[str] | None = None,
) -> None:
    """校验网关服务声明所需的插件权限与已注册的资源授权处理器。

    Args:
        services: 已解析的网关服务元组。
        permissions: 插件声明或生效的能力权限集合。
        registered_authorizers: 插件运行时显式登记的授权处理器名集合；仅清单静态校验阶段传 ``None``。

    Raises:
        ValueError: 缺少对应插件能力权限或缺少 ``authorize`` 处理器实现时抛出。
    """
    if not services:
        return
    perm_set = {str(item).strip() for item in permissions if str(item).strip()}
    if not _has_plugin_permission(perm_set, "gateway.service.declare"):
        raise ValueError("插件声明 gateway_services 时必须声明 gateway.service.declare 权限")
    if any(spec.mode == "dynamic" for spec in services) and not _has_plugin_permission(
        perm_set, "gateway.route.dynamic"
    ):
        raise ValueError("插件声明 dynamic 模式 gateway_services 时必须声明 gateway.route.dynamic 权限")

    if registered_authorizers is not None:
        authorizer_set = {str(name).strip() for name in registered_authorizers if str(name).strip()}
        for spec in services:
            if spec.access == "resource" and spec.authorize not in authorizer_set:
                raise ValueError(
                    f"gateway_services[{spec.name}] 声明的授权处理器未在插件中注册: {spec.authorize}"
                )


__all__ = [
    "EntryBindingSpec",
    "ServiceSpec",
    "TargetBindingSpec",
    "VALID_ACCESS_MODES",
    "VALID_ENTRY_KINDS",
    "VALID_PROTOCOLS",
    "VALID_SERVICE_MODES",
    "VALID_TARGET_KINDS",
    "parse_services",
    "serialize_services",
    "validate_gateway_service_bindings",
]
