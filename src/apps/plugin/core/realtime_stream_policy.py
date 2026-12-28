"""受声明保护且需重授权的插件流路由的纯编译器。

本模块刻意不含运行时注册表、数据库或插件导入。
宿主拥有编译器并用实时主体重核对每个匹配的流；
插件只贡献声明式模式与自身的 API 名称。
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Literal

_PLUGIN_ID = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,99}")
_API_NAME = re.compile(r"[a-zA-Z][a-zA-Z0-9_.-]{0,127}")
_LITERAL = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,95}")
_PARAMETER = re.compile(r"<(uuid|positive_int):([a-z][a-z0-9_]{0,47})>")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_POSITIVE_INT = re.compile(r"[1-9][0-9]{0,18}")
_MAX_BIGINT = 2**63 - 1
_MAX_RULES = 64
_MAX_SEGMENTS = 12

class StreamPolicyError(ValueError):
    """声明非法或请求无法使用已声明策略时抛出的异常。"""

@dataclass(frozen=True)
class _Segment:
    """流路径的单个片段：字面量、UUID 或正整数参数。"""

    kind: Literal["literal", "uuid", "positive_int"]
    value: str

    def parse(self, raw: str) -> str | int | None:
        """解析原始片段：匹配返回规范化值，不匹配返回 None。"""
        if self.kind == "literal":
            return raw if raw == self.value else None
        if self.kind == "uuid":
            return raw if _UUID.fullmatch(raw) else None
        if not _POSITIVE_INT.fullmatch(raw) or int(raw) > _MAX_BIGINT:
            return None
        return int(raw)

    def overlaps(self, other: _Segment) -> bool:
        """判断两个片段是否可能匹配同一输入（用于歧义检测）。"""
        if self.kind == "literal":
            return other.parse(self.value) is not None
        if other.kind == "literal":
            return self.parse(other.value) is not None
        return self.kind == other.kind

@dataclass(frozen=True)
class StreamAuthorizationMatch:
    """绑定的不可变查找事实；绝不含调用方提供的 API 参数。"""
    plugin_id: str
    api_name: str | None
    api_kwargs: tuple[tuple[str, str | int], ...]
    host_superuser: bool
    lease_owner_plugin_id: str | None

@dataclass(frozen=True)
class _Rule:
    """单条流授权规则：路径片段、授权方与租约绑定模式。"""

    segments: tuple[_Segment, ...]
    api_name: str | None
    host_superuser: bool
    binding: Literal["none", "optional", "bound_only"]
    lease_owner_plugin_id: str | None

    def match(self, parts: list[str]) -> tuple[tuple[str, str | int], ...] | None:
        """逐段匹配路径片段；成功返回参数元组，失败返回 None。"""
        if len(parts) != len(self.segments):
            return None
        args = []
        for segment, raw in zip(self.segments, parts):
            value = segment.parse(raw)
            if value is None:
                return None
            if segment.kind != "literal":
                args.append((segment.value, value))
        return tuple(args)

@dataclass(frozen=True)
class StreamPolicySet:
    """单个插件的流授权策略集合：插件标识与冻结规则列表。"""

    plugin_id: str
    _rules: tuple[_Rule, ...]

    def contract_fingerprints(self) -> tuple[str, ...]:
        """返回逐规则的规范化身份指纹；顺序与显式默认值不影响结果。"""
        from dataclasses import asdict
        import hashlib
        import json

        return tuple(sorted(hashlib.sha256(json.dumps(asdict(rule), sort_keys=True,
            separators=(",", ":")).encode()).hexdigest() for rule in self._rules))

    def resolve(self, local: str, *, has_binding: bool = False) -> StreamAuthorizationMatch | None:
        """返回适用的重授权策略；拒绝意外的租约绑定。

        对 bound_only 规则发起无绑定请求时保留普通流契约，
        而不是绑定覆盖。宿主必须另行要求已注册的流，并核对
        票据保留的绑定标记与注册表钉住的策略和权威声明一致。

        Args:
            local: 流的本地路径。
            has_binding: 请求是否携带租约绑定。

        Returns:
            匹配的 StreamAuthorizationMatch；无匹配规则返回 None。

        Raises:
            StreamPolicyError: 路径/绑定标记非法，或绑定模式与声明不符。
        """
        if type(local) is not str or not local or len(local) > 1024 or type(has_binding) is not bool:
            raise StreamPolicyError("invalid local stream path or binding")
        parts = local.split("/")
        if len(parts) > _MAX_SEGMENTS or any(not _LITERAL.fullmatch(p) for p in parts):
            if has_binding:
                raise StreamPolicyError("a bound stream requires an exact declared route")
            return None
        for rule in self._rules:
            args = rule.match(parts)
            if args is None:
                continue
            if has_binding and rule.binding == "none":
                raise StreamPolicyError("lease binding is not declared for this stream")
            if not has_binding and rule.binding == "bound_only":
                return None
            return StreamAuthorizationMatch(
                self.plugin_id, rule.api_name, args, rule.host_superuser,
                rule.lease_owner_plugin_id if has_binding else None)
        if has_binding:
            raise StreamPolicyError("lease binding is not declared for this stream")
        return None

def compile_stream_policies(plugin_id: str, declarations: object, *,
                            allowed_api_names: frozenset[str],
                            allowed_lease_owners: frozenset[str]) -> StreamPolicySet:
    """编译已校验清单中的规则；拒绝歧义路由与未声明目标。

    两个允许列表必须来自宿主校验后的生效清单与已审批的
    跨插件依赖，而不是来自调用插件的请求。
    单条声明非法即整体编译失败；绝不忽略个别规则。

    Args:
        plugin_id: 目标插件标识。
        declarations: 流授权声明列表。
        allowed_api_names: 允许的本地 API 名称集合。
        allowed_lease_owners: 允许的租约所有者插件集合。

    Returns:
        编译完成的 StreamPolicySet。

    Raises:
        StreamPolicyError: 身份、声明结构、目标或歧义校验失败。
    """
    if type(plugin_id) is not str or not _PLUGIN_ID.fullmatch(plugin_id):
        raise StreamPolicyError("invalid plugin identity")
    if type(declarations) is not list or len(declarations) > _MAX_RULES:
        raise StreamPolicyError("stream policies must be a bounded list")
    rules: list[_Rule] = []
    for entry in declarations:
        if type(entry) is not dict or set(entry) - {"path", "api", "host_superuser", "binding", "lease_owner"}:
            raise StreamPolicyError("unknown stream policy field")
        path = entry.get("path")
        if type(path) is not str or not path or len(path) > 1024:
            raise StreamPolicyError("invalid stream policy path")
        parts = path.split("/")
        if len(parts) > _MAX_SEGMENTS:
            raise StreamPolicyError("stream policy path is too long")
        params: set[str] = set()
        segments = []
        for part in parts:
            param = _PARAMETER.fullmatch(part)
            if param:
                kind, name = param.groups()
                if name in params:
                    raise StreamPolicyError("duplicate stream parameter")
                params.add(name)
                segments.append(_Segment(kind, name))
            elif _LITERAL.fullmatch(part):
                segments.append(_Segment("literal", part))
            else:
                raise StreamPolicyError("invalid stream policy segment")
        api = entry.get("api")
        admin = entry.get("host_superuser", False)
        if type(admin) is not bool or (api is None) == (not admin):
            raise StreamPolicyError("exactly one stream authorizer is required")
        if api is not None and (type(api) is not str or not _API_NAME.fullmatch(api) or api not in allowed_api_names):
            raise StreamPolicyError("stream authorizer must be an approved local API")
        if admin and params:
            raise StreamPolicyError("host administrator policy must use a literal path")
        binding = entry.get("binding", "none")
        owner = entry.get("lease_owner")
        if type(binding) is not str or binding not in {"none", "optional", "bound_only"}:
            raise StreamPolicyError("invalid lease binding mode")
        if binding == "none":
            if owner is not None:
                raise StreamPolicyError("lease owner requires binding mode")
        elif admin or type(owner) is not str or owner not in allowed_lease_owners or not _PLUGIN_ID.fullmatch(owner):
            raise StreamPolicyError("lease owner must be an approved dependency")
        rule = _Rule(tuple(segments), api, admin, binding, owner)
        if any(len(rule.segments) == len(old.segments) and
               all(a.overlaps(b) for a, b in zip(rule.segments, old.segments)) for old in rules):
            raise StreamPolicyError("ambiguous stream policy routes")
        rules.append(rule)
    return StreamPolicySet(plugin_id, tuple(rules))


def compile_effective_stream_policies(plugin_id: str, manifest: dict, *,
                                      effective_permissions: frozenset[str],
                                      registered_api_names: frozenset[str]) -> StreamPolicySet:
    """仅编译生效声明与已解析的宿主 API handler。

    绑定所有者只能经显式且生效的跨插件 API 授权接纳。
    实时签发适配器还须额外验证已认证调用方确实持有租约
    且租约处于激活状态。通配、自声明所有者与缺失的 API
    handler 都不构成授权。

    Args:
        plugin_id: 目标插件标识。
        manifest: 宿主校验后的生效清单。
        effective_permissions: 生效权限码集合。
        registered_api_names: 已注册的宿主 API 名称集合。

    Returns:
        编译完成的 StreamPolicySet；清单未声明流授权时返回空集合。

    Raises:
        StreamPolicyError: 缺少实时权限、API 注册表非法或声明校验失败。
    """
    if "stream_authorization" not in manifest:
        return StreamPolicySet(plugin_id, ())
    declarations = manifest["stream_authorization"]
    if "plugin.realtime.publish" not in effective_permissions:
        raise StreamPolicyError("stream policy requires explicit realtime permission")
    raw_apis = manifest.get("plugin_apis", [])
    if type(raw_apis) is not list:
        raise StreamPolicyError("invalid effective plugin API registry")
    declared_apis = {
        entry.get("name") for entry in raw_apis
        if type(entry) is dict and type(entry.get("name")) is str
    }
    local_apis = frozenset(declared_apis.intersection(registered_api_names)) if "plugin.api" in effective_permissions else frozenset()
    owners = set()
    if type(declarations) is list:
        for entry in declarations:
            owner = entry.get("lease_owner") if type(entry) is dict else None
            if type(owner) is not str or owner == plugin_id:
                continue
            prefix = f"plugin.api:{owner}."
            for grant in effective_permissions:
                if grant.startswith(prefix) and _API_NAME.fullmatch(grant[len(prefix):]):
                    owners.add(owner)
                    break
    return compile_stream_policies(plugin_id, declarations, allowed_api_names=local_apis,
                                   allowed_lease_owners=frozenset(owners))
