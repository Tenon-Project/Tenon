"""ProbePort 安全边界测试：SSRF 拦截与出口白名单。

探测能力由宿主执行，是插件唯一能触达任意网络目标的路径，因此拦截规则
必须被逐条固定下来。
"""

from __future__ import annotations

import pytest

from src.apps.core.probe import validate_target_for_egress
from src.apps.core.validation.network_rules import SSRFBlockedError
from src.apps.plugin.core.probe_adapter import default_probe_port_adapter
from src.apps.plugin.ports.probe import ProbeOptions, ProbeTarget


class _PermissionSet:
    """按声明集合回答权限检查。"""

    def __init__(self, allowed: set[str]):
        self._allowed = allowed

    def has_permission(self, permission: str) -> bool:
        return permission in self._allowed


class _Egress:
    """模拟 manifest 网络出口声明。"""

    def __init__(self, *, allow_private_network: bool, hosts=("*",), ports=()):
        self.allow_private_network = allow_private_network
        self.hosts = tuple(hosts)
        self.ports = tuple(ports)


def test_probe_requires_explicit_permission() -> None:
    """未声明 plugin.probe.execute 时适配器必须拒绝。"""
    adapter = default_probe_port_adapter(
        permissions=_PermissionSet(set()),
        egress_definition=_Egress(allow_private_network=True),
    )

    with pytest.raises(PermissionError, match="plugin.probe.execute"):
        adapter.probe("site_watch", ProbeTarget(kind="http", host="example.com"))


@pytest.mark.parametrize(
    "host",
    [
        "127.0.0.1",
        "127.1.1.1",
        "localhost",
        "169.254.169.254",
        "0.0.0.0",
        "::1",
        # IPv6 内嵌 IPv4：标志位反映外层，必须解包后判定
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        # 6to4（2002::/16）：低 80 位承载被内嵌的 IPv4
        "2002:7f00:1::",
        # Teredo（2001::/32）：末 32 位取反承载 127.0.0.1
        "2001:0:0:0:0:0:80ff:fffe",
    ],
)
def test_loopback_and_metadata_always_blocked_even_with_private_egress(host: str) -> None:
    """即使出口允许私网，回环与云元数据地址（含内嵌形态）也必须被拒绝。"""
    adapter = default_probe_port_adapter(
        permissions=_PermissionSet({"plugin.probe.execute"}),
        egress_definition=_Egress(allow_private_network=True),
    )

    result = adapter.probe("site_watch", ProbeTarget(kind="http", host=host))

    assert result.ok is False
    assert result.error_kind == "target_blocked"


def test_private_network_blocked_when_egress_disallows_it() -> None:
    """出口不声明私网时，私网目标必须被拒绝。"""
    adapter = default_probe_port_adapter(
        permissions=_PermissionSet({"plugin.probe.execute"}),
        egress_definition=_Egress(allow_private_network=False),
    )

    result = adapter.probe(
        "site_watch",
        ProbeTarget(kind="http", host="192.168.1.10"),
        ProbeOptions(timeout_ms=500),
    )

    assert result.ok is False
    assert result.error_kind == "target_blocked"


def test_private_network_allowed_when_egress_permits_it() -> None:
    """出口声明 allow_private_network 时，私网地址应通过目标校验阶段。"""
    adapter = default_probe_port_adapter(
        permissions=_PermissionSet({"plugin.probe.execute"}),
        egress_definition=_Egress(allow_private_network=True),
    )

    result = adapter.probe(
        "site_watch",
        ProbeTarget(kind="tcp", host="192.168.1.10", port=65001),
        ProbeOptions(timeout_ms=300),
    )

    # 目标已通过安全校验；结果取决于网络可达性，不应被判为 blocked。
    assert result.error_kind != "target_blocked"


def test_embedded_private_ipv4_allowed_under_private_egress() -> None:
    """私网模式下 6to4 内嵌的私网地址应放行（解包逻辑按真实目标判定）。"""
    adapter = default_probe_port_adapter(
        permissions=_PermissionSet({"plugin.probe.execute"}),
        egress_definition=_Egress(allow_private_network=True),
    )

    result = adapter.probe(
        "site_watch",
        # 2002:c0a8:105:: 内嵌 192.168.1.5
        ProbeTarget(kind="tcp", host="2002:c0a8:105::", port=65001),
        ProbeOptions(timeout_ms=300),
    )

    assert result.error_kind != "target_blocked"


def test_egress_host_allowlist_blocks_unlisted_host() -> None:
    """未在出口 hosts 中声明的主机必须被拒绝。"""
    with pytest.raises(SSRFBlockedError, match="不允许 host"):
        validate_target_for_egress(
            ProbeTarget(kind="http", host="evil.example"),
            allow_private_network=True,
            hosts=("allowed.example",),
        )


def test_egress_wildcard_host_with_private_egress_permits_any_public_host() -> None:
    """通配 host + 允许私网时应放行公网目标，交给真实探测阶段判定。"""
    validate_target_for_egress(
        ProbeTarget(kind="http", host="example.com"),
        allow_private_network=True,
        hosts=("*",),
    )


def test_egress_port_allowlist_blocks_unlisted_port() -> None:
    """未在出口 ports 中声明的端口必须被拒绝。"""
    with pytest.raises(SSRFBlockedError, match="不允许 port"):
        validate_target_for_egress(
            ProbeTarget(kind="tcp", host="example.com", port=8080),
            allow_private_network=False,
            hosts=("*",),
            ports=(443,),
        )


def test_empty_host_rejected_at_dto_boundary() -> None:
    """空主机必须在 DTO 构造阶段就被拒绝，早于任何网络解析。"""
    with pytest.raises(ValueError, match="host 不能为空"):
        ProbeTarget(kind="http", host="   ")


def test_adapter_rejects_non_probe_target() -> None:
    """适配器只接受 ProbeTarget，防止插件传入伪造对象。"""
    adapter = default_probe_port_adapter(
        permissions=_PermissionSet({"plugin.probe.execute"}),
        egress_definition=_Egress(allow_private_network=True),
    )

    with pytest.raises(TypeError, match="ProbeTarget"):
        adapter.probe("site_watch", {"kind": "http", "host": "example.com"})
