"""插件网络出口策略：从出口声明构建请求策略，校验 URL/方法/主机/端口，
拦截内网、回环与云元数据目标（含编码与 IPv6 内嵌 IPv4 解包），并限制响应体大小。
"""
from __future__ import annotations

import fnmatch
import ipaddress
import socket
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote, urljoin, urlparse

from src.apps.plugin.core.capabilities import NetworkEgressGrant


PRIVATE_HOSTNAMES = frozenset({
    "localhost",
    "localhost.localdomain",
})

METADATA_IPS = frozenset({
    "169.254.169.254",   # AWS / GCP / Azure / 通用 IMDS
    "169.254.170.2",     # AWS ECS 任务凭据
    "100.100.100.200",   # 阿里云
    "192.0.0.192",       # Oracle Cloud
    "168.63.129.16",     # Azure WireServer
    "fd00:ec2::254",     # AWS IPv6 IMDS
})

DEFAULT_MAX_RESPONSE_BYTES = 10 * 1024 * 1024
DEFAULT_TIMEOUT_SECONDS = 30.0
MAX_TIMEOUT_SECONDS = 120.0
MAX_REDIRECTS = 5


class NetworkPolicyError(PermissionError):
    """网络出口策略校验失败的异常。"""

    pass


@dataclass(frozen=True)
class NetworkRequestPolicy:
    """插件网络出口请求策略：scheme、主机、端口、方法与限额的冻结声明。"""

    schemes: tuple[str, ...] = ("http", "https")
    hosts: tuple[str, ...] = ()
    ports: tuple[int, ...] = ()
    methods: tuple[str, ...] = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES
    allow_private_network: bool = True


def _tuple(value, default=()) -> tuple:
    """将声明值规范化为元组（None/空串回退默认值，字符串包装为单元素）。"""
    if value in (None, ""):
        return tuple(default)
    if isinstance(value, str):
        return (value,)
    return tuple(value or default)


def _lower_tuple(value, default=()) -> tuple[str, ...]:
    """规范化为去空白小写的字符串元组。"""
    return tuple(str(item or "").strip().lower() for item in _tuple(value, default) if str(item or "").strip())


def _method_tuple(value, default=()) -> tuple[str, ...]:
    """规范化为去空白大写的 HTTP 方法元组。"""
    return tuple(str(item or "").strip().upper() for item in _tuple(value, default) if str(item or "").strip())


def _port_tuple(value) -> tuple[int, ...]:
    """规范化端口声明为整数元组。

    Raises:
        ValueError: 端口不是 1..65535 的整数。
    """
    ports: list[int] = []
    for item in _tuple(value):
        if isinstance(item, bool) or not isinstance(item, int) or not 0 < item <= 65535:
            raise ValueError("network.egress.ports 必须是 1..65535 的整数列表")
        ports.append(item)
    return tuple(ports)


def _float_limit(value, default: float, maximum: float) -> float:
    """解析浮点限额：非法或非正值回退默认值，并以 maximum 封顶。"""
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        parsed = default
    if parsed <= 0:
        parsed = default
    return min(parsed, maximum)


def policy_from_egress(definition: Any = None) -> NetworkRequestPolicy:
    """从出口声明（NetworkEgressGrant 或字典）构建网络请求策略。

    Returns:
        规范化后的策略；声明为 None 时返回默认公网策略。
    """
    if definition is None:
        return NetworkRequestPolicy(
            schemes=("http", "https"),
            hosts=(),
            ports=(),
            methods=("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"),
            timeout_seconds=DEFAULT_TIMEOUT_SECONDS,
            max_response_bytes=DEFAULT_MAX_RESPONSE_BYTES,
        )
    if isinstance(definition, NetworkEgressGrant):
        schemes = definition.schemes
        hosts = definition.hosts
        ports = definition.ports
        methods = definition.methods
        timeout_seconds = definition.timeout_seconds
        max_response_bytes = definition.max_response_bytes
        allow_private = definition.allow_private_network
    else:
        definition = dict(definition or {})
        schemes = definition.get("schemes")
        hosts = definition.get("hosts")
        ports = definition.get("ports")
        methods = definition.get("methods")
        timeout_seconds = definition.get("timeout_seconds") or definition.get("timeout")
        max_response_bytes = definition.get("max_response_bytes")
        allow_private = definition.get("allow_private_network", True)
    return NetworkRequestPolicy(
        schemes=_lower_tuple(schemes, ("http", "https")),
        hosts=_lower_tuple(hosts),
        ports=_port_tuple(ports),
        methods=_method_tuple(methods, ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")),
        timeout_seconds=_float_limit(timeout_seconds, DEFAULT_TIMEOUT_SECONDS, MAX_TIMEOUT_SECONDS),
        max_response_bytes=int(max_response_bytes or DEFAULT_MAX_RESPONSE_BYTES),
        allow_private_network=bool(allow_private),
    )


def url_from_egress(definition: Any = None, setting_reader=None, url: str = "", path: str = "") -> str:
    """从出口声明推导请求基址 URL，并可拼接相对路径。

    优先使用显式 url，其次 url/base_url 或 url_setting 读取的配置值，
    最后由 hosts/schemes/ports 组合出基址。

    Raises:
        NetworkPolicyError: 出口未声明 URL 或 hosts。
    """
    if url:
        return str(url)
    raw = {}
    if isinstance(definition, NetworkEgressGrant):
        base_url = definition.url
        hosts = definition.hosts
        schemes = definition.schemes
        ports = definition.ports
    else:
        raw = dict(definition or {})
        base_url = raw.get("url") or raw.get("base_url") or ""
        hosts = raw.get("hosts") or ()
        schemes = raw.get("schemes") or ("https",)
        ports = raw.get("ports") or ()
    if not base_url and raw.get("url_setting") and setting_reader:
        base_url = setting_reader(raw.get("url_setting"), "")
    if not base_url:
        host_values = _tuple(hosts)
        if not host_values:
            raise NetworkPolicyError("网络出口未声明 URL 或 hosts")
        scheme_values = _tuple(schemes, ("https",))
        port_values = _port_tuple(ports)
        scheme = str(scheme_values[0]).lower()
        host = str(host_values[0]).strip()
        if port_values:
            base_url = f"{scheme}://{host}:{port_values[0]}"
        else:
            base_url = f"{scheme}://{host}"
    if path:
        return urljoin(str(base_url).rstrip("/") + "/", str(path).lstrip("/"))
    return str(base_url)


def _host_matches(host: str, allowed_hosts: tuple[str, ...]) -> bool:
    """判断主机名是否命中允许列表（空列表视为放行，支持通配符）。"""
    if not allowed_hosts:
        return True
    host = host.lower().rstrip(".")
    for pattern in allowed_hosts:
        pattern = pattern.lower().rstrip(".")
        if host == pattern or fnmatch.fnmatchcase(host, pattern):
            return True
    return False


_ZERO_NETWORK = ipaddress.ip_network("0.0.0.0/8")
# 6to4（2002::/16）与 Teredo（2001::/32）把 IPv4 编进地址，需解出后复判。
_SIX_TO_FOUR = ipaddress.ip_network("2002::/16")
_TEREDO = ipaddress.ip_network("2001::/32")

_MAX_UNQUOTE_ROUNDS = 3


def _decoded_host(hostname: str) -> str:
    """解码百分号编码的主机名并拒绝无法完全解码的值。

    ``urlparse`` 不解码 host，而 HTTP 客户端会解码后连接，``%31%32%37.0.0.1``
    因此能通过校验却连到 ``127.0.0.1``。这里反复解码到稳定值；仍残留 ``%``
    说明写法异常，直接拒绝而不是猜测其含义。
    """
    decoded = hostname
    for _ in range(_MAX_UNQUOTE_ROUNDS):
        next_value = unquote(decoded)
        if next_value == decoded:
            break
        decoded = next_value
    if "%" in decoded:
        raise NetworkPolicyError(f"网络目标主机名包含无法解析的百分号编码: {hostname}")
    return decoded


def _embedded_ipv4(ip: ipaddress._BaseAddress) -> ipaddress.IPv4Address | None:
    """解出 IPv6 中内嵌的 IPv4，非内嵌形式返回 ``None``。

    不做这层解包时，``::ffff:100.100.100.200``、``2002:a9fe:a9fe::1`` 这类
    写法会绕过所有基于标志位与名单的判断——它们的标志位反映的是 IPv6 外层
    形态，而不是真正要连接的 IPv4 目标。
    """
    if not isinstance(ip, ipaddress.IPv6Address):
        return None
    if ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    if ip in _SIX_TO_FOUR:
        return ipaddress.IPv4Address(int(ip) >> 80 & 0xFFFFFFFF)
    if ip in _TEREDO:
        return ipaddress.IPv4Address((~int(ip)) & 0xFFFFFFFF)
    return None


def _is_forbidden_ip(ip: ipaddress._BaseAddress) -> bool:
    """判断地址在只允许公网出口时是否应拒绝。

    部署层显式登记的豁免范围（``TENON_OUTBOUND_EXEMPT_IPS``，用于
    本机 Surge/Clash 类代理把外部域名解析到 Fake-IP 保留段的场景）在此放行；
    豁免只对登记条目生效，其余回环、私网与元数据地址照旧拒绝。
    """
    from src.apps.core.validation.network_rules import is_exempt_ip

    if is_exempt_ip(ip):
        return False
    return ip.is_private or _is_local_or_metadata_ip(ip)


def _is_local_or_metadata_ip(ip: ipaddress._BaseAddress) -> bool:
    """判断地址能否读到本机服务或实例凭据。

    ``allow_private_network`` 只应放行内网服务（10/172.16/192.168），不应连带
    放行回环、链路本地与云元数据：后者不承载任何被允许的业务，却能让插件
    读走 Panel 自身服务或实例凭据。
    """
    embedded = _embedded_ipv4(ip)
    if embedded is not None:
        return _is_local_or_metadata_ip(embedded)
    if (
        ip.is_loopback
        or ip.is_link_local
        or ip.is_unspecified
        or ip.is_multicast
        or ip.is_reserved
        or str(ip) in METADATA_IPS
    ):
        return True
    return isinstance(ip, ipaddress.IPv4Address) and ip in _ZERO_NETWORK


def _explicitly_allowed_host(host: str, policy: NetworkRequestPolicy) -> bool:
    """判断 *host* 本身是否是本机地址，且被出口策略逐一列举（非通配）。

    只有「声明的是本机主机」才谈得上本机授权。公网域名即使被显式列举，
    它解析到 loopback 也属于 DNS 劫持/重绑定，必须拒绝——否则
    ``hosts: [git.example.test]`` 会连带授权 ``127.0.0.1``。
    """
    if not policy.hosts or any(pattern.strip() in {"", "*"} for pattern in policy.hosts):
        return False
    normalized = host.strip().lower().rstrip(".")
    if normalized in PRIVATE_HOSTNAMES or normalized.endswith(".localhost"):
        return _host_matches(normalized, policy.hosts)
    try:
        literal = ipaddress.ip_address(normalized)
    except ValueError:
        return False
    return literal.is_loopback and _host_matches(normalized, policy.hosts)


def _assert_host_is_public(
    host: str,
    allow_private_network: bool,
    policy: NetworkRequestPolicy | None = None,
) -> None:
    """断言主机为公网目标：字面 IP 直接判定，域名解析后逐地址判定。

    Raises:
        NetworkPolicyError: DNS 解析失败，或解析结果命中禁用地址。
    """
    host = host.lower().rstrip(".")
    local_authorized = policy is not None and _explicitly_allowed_host(host, policy)

    def forbidden(address: ipaddress._BaseAddress) -> bool:
        """判断单个解析地址是否应拒绝（豁免范围优先于全部判定）。"""
        from src.apps.core.validation.network_rules import is_exempt_ip

        # 部署层登记的豁免范围优先：本机代理把外部域名解析到 Fake-IP 保留段时，
        # 该地址本身既像保留地址又像私网，必须先于下面所有判定放行。
        if is_exempt_ip(address):
            return False
        # 先判 loopback：``::1`` 的 is_reserved 也为真，会被下面的通用判定
        # 抢先命中，导致显式授权失效。
        if _is_loopback(address):
            return not local_authorized
        if _is_metadata_or_link_local(address, allow_private_network):
            return True
        return _is_forbidden_ip(address) if not allow_private_network else False

    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        if forbidden(ip):
            raise NetworkPolicyError(f"禁止访问内网或保留 IP: {host}")
        return

    try:
        addresses = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise NetworkPolicyError(f"网络目标 DNS 解析失败: {host}") from exc
    for item in addresses:
        resolved_ip = ipaddress.ip_address(item[4][0])
        # 解析结果始终要做本机/元数据判定：通配 DNS（``127-0-0-1.nip.io``）与
        # 用户可控域名都能解析到这些地址，仅靠字面量无法拦截。显式列举的主机
        # 已在上面判定过授权范围，其解析结果按同一授权放行。
        if local_authorized and _is_loopback(resolved_ip):
            continue
        if forbidden(resolved_ip):
            raise NetworkPolicyError(f"网络目标解析到禁用 IP: {host} -> {resolved_ip}")


def _is_loopback(ip: ipaddress._BaseAddress) -> bool:
    """判断地址（含 IPv6 内嵌 IPv4 解包后）是否为回环地址。"""
    embedded = _embedded_ipv4(ip)
    return (embedded if embedded is not None else ip).is_loopback


def _is_metadata_or_link_local(ip: ipaddress._BaseAddress, allow_private_network: bool) -> bool:
    """已解包外层的地址判定：元数据/链路本地/未指定/保留，或公网模式下拒绝私网。"""
    embedded = _embedded_ipv4(ip)
    target = embedded if embedded is not None else ip
    if _is_local_or_metadata_ip(target):
        return True
    return not allow_private_network and target.is_private


def validate_url(method: str, url: str, policy: NetworkRequestPolicy) -> str:
    """校验 HTTP 请求是否符合出口策略（方法、scheme、host、端口、内网限制）。

    Raises:
        NetworkPolicyError: 任一校验项不通过。
    """
    method = str(method or "").strip().upper()
    if policy.methods and method not in policy.methods:
        raise NetworkPolicyError(f"网络出口不允许 HTTP 方法: {method}")

    parsed = urlparse(str(url or ""))
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise NetworkPolicyError(f"网络 URL 只允许 HTTP/HTTPS: {scheme}")
    if policy.schemes and scheme not in policy.schemes:
        raise NetworkPolicyError(f"网络出口不允许 scheme: {scheme}")
    host = (parsed.hostname or "").lower()
    if not host:
        raise NetworkPolicyError("网络 URL 缺少 host")
    if "%" in host:
        raise NetworkPolicyError("网络目标 host 不允许百分号编码")
    host = _decoded_host(host)
    if any(character in host for character in ("\\", "/", "@", "#", "?")):
        raise NetworkPolicyError(f"网络目标主机名包含非法分隔符: {host}")
    if policy.hosts and not _host_matches(host, policy.hosts):
        raise NetworkPolicyError(f"网络出口不允许 host: {host}")
    port = parsed.port
    if port is None:
        port = 443 if scheme == "https" else 80
    if policy.ports and port not in policy.ports:
        raise NetworkPolicyError(f"网络出口不允许 port: {port}")
    # Private egress remains supported for explicitly configured internal services;
    # a public-only grant must not silently broaden to private destinations.
    if not policy.allow_private_network:
        _assert_host_is_public(host, allow_private_network=False, policy=policy)
    return url


def resolve_network_target(scheme: str, host: str, port: int, policy: NetworkRequestPolicy) -> tuple[str, ...]:
    """校验声明式目标并解析地址；仅公网出口拒绝私网地址。"""
    if policy.schemes and scheme not in policy.schemes:
        raise NetworkPolicyError('网络出口不允许目标')
    host = _decoded_host(host)
    if any(character in host for character in ("\\", "/", "@", "#", "?")):
        raise NetworkPolicyError('网络目标主机名包含非法分隔符')
    if policy.hosts and not _host_matches(host, policy.hosts):
        raise NetworkPolicyError('网络出口不允许目标')
    if policy.ports and port not in policy.ports:
        raise NetworkPolicyError('网络出口不允许目标端口')
    try:
        addresses = tuple(dict.fromkeys(item[4][0] for item in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)))
    except socket.gaierror as exc:
        raise NetworkPolicyError('网络目标 DNS 解析失败') from exc
    if not addresses:
        raise NetworkPolicyError('网络目标解析结果为空')
    if not policy.allow_private_network:
        # Validate the actual addresses returned to the source adapter, not a
        # second DNS lookup. Explicitly permitted loopback retains existing semantics.
        from src.apps.core.validation.network_rules import is_exempt_ip

        local_authorized = _explicitly_allowed_host(host, policy)
        for raw_address in addresses:
            address = ipaddress.ip_address(raw_address)
            if is_exempt_ip(address) or (_is_loopback(address) and local_authorized):
                continue
            if _is_forbidden_ip(address) or _is_metadata_or_link_local(address, False):
                raise NetworkPolicyError('网络目标解析到禁用 IP')
    return addresses


def enforce_response_limits(response, policy: NetworkRequestPolicy) -> None:
    """校验响应体大小是否超出出口策略上限（Content-Length 与实际内容双重检查）。

    Raises:
        NetworkPolicyError: 响应体超过 max_response_bytes。
    """
    content_length = response.headers.get("Content-Length")
    if content_length:
        try:
            if int(content_length) > policy.max_response_bytes:
                raise NetworkPolicyError("网络响应体超过插件出口限制")
        except (TypeError, ValueError):
            pass
    content = response.content or b""
    if len(content) > policy.max_response_bytes:
        raise NetworkPolicyError("网络响应体超过插件出口限制")
