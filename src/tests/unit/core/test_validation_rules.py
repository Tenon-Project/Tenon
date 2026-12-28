"""通用校验规则的单元测试：命令、路径、网络端点与未知字段。"""
import socket
import unittest

from src.apps.core.validation.command_rules import validate_command_argument
from src.apps.core.validation.file_rules import resolve_allowed_path
from src.apps.core.validation import network_rules
from src.apps.core.validation.network_rules import validate_public_endpoint
from src.apps.core.validation.validators import reject_unknown_fields


class ValidationRuleTests(unittest.TestCase):
    """四类基础校验规则的命中与放行语义。"""

    def test_reject_unknown_fields(self):
        """请求体中的未知字段被标记为 UNKNOWN_FIELD。"""
        issues = reject_unknown_fields({"a": 1, "b": 2}, {"a"})
        self.assertEqual(issues[0].code, "UNKNOWN_FIELD")

    def test_path_traversal_blocked(self):
        """路径穿越（..）被拦截并返回 PATH_TRAVERSAL。"""
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as tmp:
            _, issues = resolve_allowed_path(Path(tmp), "../secret")
        self.assertTrue(issues)
        self.assertEqual(issues[0].code, "PATH_TRAVERSAL")

    def test_loopback_endpoint_allowed(self):
        """回环地址不做 IP 归属限制，URL 本身合法即通过。"""
        issues = validate_public_endpoint("http://127.0.0.1:8000")
        self.assertEqual(issues, [])

    def test_command_injection_blocked(self):
        """命令参数中的 shell 拼接被拦截并返回 COMMAND_INJECTION。"""
        issues = validate_command_argument("ls && rm -rf /")
        self.assertTrue(issues)
        self.assertEqual(issues[0].code, "COMMAND_INJECTION")


class TestOutboundExemptIps(unittest.TestCase):
    """部署层豁免 IP 列表（``TENON_OUTBOUND_EXEMPT_IPS``）解析语义。"""

    def setUp(self) -> None:
        """备份豁免网段常量，测试结束后自动还原。"""
        self._original = network_rules.EXEMPT_NETWORKS
        self.addCleanup(setattr, network_rules, "EXEMPT_NETWORKS", self._original)

    def test_invalid_entries_are_ignored(self):
        """格式非法的条目告警跳过；合法条目（含私网段）照常登记。"""
        import ipaddress
        import os
        from unittest import mock

        with mock.patch.dict(os.environ, {network_rules._EXEMPT_IP_ENV: "198.18.0.0/16, not-an-ip, ,10.0.0.0/8"}):
            networks = network_rules._load_exempt_networks()
        self.assertEqual(
            networks,
            (ipaddress.ip_network("198.18.0.0/16"), ipaddress.ip_network("10.0.0.0/8")),
        )


class TestOutboundResolution(unittest.TestCase):
    """出站目标解析：不做 IP 归属限制，保留格式/端口/DNS 固定校验。"""

    def test_private_ip_literal_allowed(self):
        """私网 IP 字面量允许直连（宿主侧出站不做归属限制）。"""
        resolved = network_rules.resolve_outbound_host("10.0.0.5", 5432)
        self.assertEqual(resolved.address, "10.0.0.5")

    def test_loopback_literal_allowed(self):
        """回环 IP 字面量允许直连。"""
        resolved = network_rules.resolve_outbound_host("127.0.0.1", 6379)
        self.assertEqual(resolved.address, "127.0.0.1")

    def test_metadata_ip_literal_allowed(self):
        """链路本地元数据地址同样不做归属拦截。"""
        resolved = network_rules.resolve_outbound_host("169.254.169.254", 80)
        self.assertEqual(resolved.address, "169.254.169.254")

    def test_dns_result_pinned_including_reserved(self):
        """解析到保留段时同样返回固定目标（不再按归属拒绝）。"""
        from unittest import mock

        with mock.patch("socket.getaddrinfo", return_value=[(2, 1, 6, "", ("198.18.0.38", 443))]):
            resolved = network_rules.resolve_outbound_host("mcp.deepwiki.com", 443)
        self.assertEqual(resolved.address, "198.18.0.38")

    def test_empty_host_rejected(self):
        """空主机名直接拒绝，不发起解析。"""
        with self.assertRaises(network_rules.SSRFBlockedError):
            network_rules.resolve_outbound_host("")

    def test_invalid_port_rejected(self):
        """端口越界（0）直接拒绝。"""
        with self.assertRaises(network_rules.SSRFBlockedError):
            network_rules.resolve_outbound_host("10.0.0.5", 0)

    def test_dns_failure_rejected(self):
        """DNS 解析失败时拒绝出站。"""
        from unittest import mock

        with mock.patch("socket.getaddrinfo", side_effect=socket.gaierror("nope")):
            with self.assertRaises(network_rules.SSRFBlockedError):
                network_rules.resolve_outbound_host("no-such-host.invalid", 80)


if __name__ == "__main__":
    unittest.main()
