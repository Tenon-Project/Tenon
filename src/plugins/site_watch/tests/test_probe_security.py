"""宿主探测端口的权限、出口白名单与目标解析测试。"""

from __future__ import annotations

import socket
from unittest.mock import Mock

import pytest

from src.apps.core.probe import executor, validate_target_for_egress
from src.apps.core.validation.network_rules import SSRFBlockedError
from src.apps.plugin.core.probe_adapter import default_probe_port_adapter
from src.apps.plugin.ports.probe import ProbeOptions, ProbeResult, ProbeTarget


class _PermissionSet:
    """按声明集合回答权限检查。"""

    def __init__(self, allowed: set[str]):
        """绑定已授权的权限码集合。

        Args:
            allowed: 被视为已授权的权限码集合。
        """
        self._allowed = allowed

    def has_permission(self, permission: str) -> bool:
        """判断权限码是否在授权集合内。

        Args:
            permission: 待检查的权限码。

        Returns:
            已授权返回 True，否则 False。
        """
        return permission in self._allowed


class _Egress:
    """模拟 manifest 网络出口声明。"""

    def __init__(self, *, allow_private_network: bool, hosts=("*",), ports=()):
        """绑定出口白名单配置。

        Args:
            allow_private_network: 是否允许访问私网地址。
            hosts: 允许的主机白名单。
            ports: 允许的端口白名单。
        """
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


@pytest.mark.parametrize("allow_private", [False, True])
@pytest.mark.parametrize("host", [
    "127.0.0.1", "127.1.1.1", "localhost", "169.254.169.254", "0.0.0.0",
    "::1", "::ffff:127.0.0.1", "::ffff:169.254.169.254", "2002:7f00:1::",
    "2001:0:0:0:0:0:80ff:fffe", "192.168.1.10", "2002:c0a8:105::",
])
def test_host_probe_does_not_filter_by_ip_class(monkeypatch, host, allow_private):
    """宿主探测不按 IP 类别过滤：回环、链路本地与 NAT64 等地址都须放行到执行器。

    Args:
        monkeypatch: pytest 夹具，用于替换 DNS 解析与探测处理器。
        host: 参数化的目标主机地址。
        allow_private: 参数化的私网访问开关。
    """
    resolver = Mock(return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 80))])
    monkeypatch.setattr(executor.socket, "getaddrinfo", resolver)
    kind = "tcp" if host in {"192.168.1.10", "2002:c0a8:105::"} else "http"
    target = ProbeTarget(kind=kind, host=host, port=80)
    options = ProbeOptions(timeout_ms=500)
    handler = Mock(return_value=ProbeResult(ok=True, kind=kind))
    monkeypatch.setitem(executor._PROBE_HANDLERS, kind, handler)
    adapter = default_probe_port_adapter(
        permissions=_PermissionSet({"plugin.probe.execute"}),
        egress_definition=_Egress(allow_private_network=allow_private),
    )

    assert adapter.probe("site_watch", target, options) is handler.return_value
    handler.assert_called_once_with(target, options, allow_private_network=allow_private)
    if host == "localhost":
        resolver.assert_called_once_with(host, 80, type=socket.SOCK_STREAM)
    else:
        resolver.assert_not_called()


@pytest.mark.parametrize("host, port", [("other.example", 443), ("allowed.example", 8080)])
def test_disallowed_egress_stops_before_dns_and_dispatch(monkeypatch, host, port):
    """未列入出口白名单的主机或端口必须在 DNS 解析与派发之前就被拦下。

    Args:
        monkeypatch: pytest 夹具，用于替换 DNS 解析与探测处理器。
        host: 参数化的目标主机。
        port: 参数化的目标端口。
    """
    resolver = Mock(side_effect=AssertionError("unexpected DNS lookup"))
    handler = Mock(side_effect=AssertionError("unexpected probe"))
    monkeypatch.setattr(executor.socket, "getaddrinfo", resolver)
    monkeypatch.setitem(executor._PROBE_HANDLERS, "tcp", handler)
    adapter = default_probe_port_adapter(
        permissions=_PermissionSet({"plugin.probe.execute"}),
        egress_definition=_Egress(allow_private_network=True, hosts=("allowed.example",), ports=(443,)),
    )

    result = adapter.probe("site_watch", ProbeTarget(kind="tcp", host=host, port=port))
    assert not result.ok and result.error_kind == "target_blocked"
    resolver.assert_not_called()
    handler.assert_not_called()


def test_dns_failure_stops_before_dispatch(monkeypatch):
    """DNS 解析失败时按目标被拦截处理，不得派发探测。"""
    monkeypatch.setattr(executor.socket, "getaddrinfo", Mock(side_effect=socket.gaierror()))
    handler = Mock()
    monkeypatch.setitem(executor._PROBE_HANDLERS, "http", handler)
    adapter = default_probe_port_adapter(
        permissions=_PermissionSet({"plugin.probe.execute"}),
        egress_definition=_Egress(allow_private_network=False),
    )
    result = adapter.probe("site_watch", ProbeTarget(kind="http", host="missing.example"))
    assert not result.ok and result.error_kind == "target_blocked"
    handler.assert_not_called()


def test_egress_host_allowlist_blocks_unlisted_host() -> None:
    """未在出口 hosts 中声明的主机必须被拒绝。"""
    with pytest.raises(SSRFBlockedError, match="不允许 host"):
        validate_target_for_egress(
            ProbeTarget(kind="http", host="evil.example"),
            allow_private_network=True,
            hosts=("allowed.example",),
        )


def test_egress_wildcard_permits_public_address() -> None:
    """通配主机白名单须放行公网地址。"""
    validate_target_for_egress(
        ProbeTarget(kind="http", host="1.1.1.1"),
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
