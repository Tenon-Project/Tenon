import unittest

from src.apps.core.validation.command_rules import validate_command_argument
from src.apps.core.validation.file_rules import resolve_allowed_path
from src.apps.core.validation import network_rules
from src.apps.core.validation.network_rules import validate_public_endpoint
from src.apps.core.validation.validators import reject_unknown_fields


class ValidationRuleTests(unittest.TestCase):
    def test_reject_unknown_fields(self):
        issues = reject_unknown_fields({"a": 1, "b": 2}, {"a"})
        self.assertEqual(issues[0].code, "UNKNOWN_FIELD")

    def test_path_traversal_blocked(self):
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as tmp:
            _, issues = resolve_allowed_path(Path(tmp), "../secret")
        self.assertTrue(issues)
        self.assertEqual(issues[0].code, "PATH_TRAVERSAL")

    def test_ssrf_blocked_for_loopback(self):
        issues = validate_public_endpoint("http://127.0.0.1:8000")
        self.assertTrue(issues)
        self.assertEqual(issues[0].code, "SSRF_BLOCKED")

    def test_command_injection_blocked(self):
        issues = validate_command_argument("ls && rm -rf /")
        self.assertTrue(issues)
        self.assertEqual(issues[0].code, "COMMAND_INJECTION")


class TestOutboundExemptIps(unittest.TestCase):
    """部署层豁免 IP 列表：Fake-IP 代理栈放行，其余维持 SSRF 口径。"""

    def setUp(self) -> None:
        self._original = network_rules.EXEMPT_NETWORKS
        self.addCleanup(setattr, network_rules, "EXEMPT_NETWORKS", self._original)

    def test_no_exempt_keeps_private_blocked(self):
        """未登记豁免时保留段照旧拒绝（登记前行为不变）。"""
        network_rules.EXEMPT_NETWORKS = ()
        import ipaddress

        self.assertTrue(network_rules._is_forbidden_ip(ipaddress.ip_address("198.18.0.38")))
        self.assertTrue(network_rules._is_forbidden_ip(ipaddress.ip_address("127.0.0.1")))

    def test_exempt_range_allows_fake_ip(self):
        """登记 198.18.0.0/16 后该段放行，其他私网仍拒绝。"""
        import ipaddress

        network_rules.EXEMPT_NETWORKS = (ipaddress.ip_network("198.18.0.0/16"),)
        self.assertFalse(network_rules._is_forbidden_ip(ipaddress.ip_address("198.18.0.38")))
        self.assertTrue(network_rules._is_forbidden_ip(ipaddress.ip_address("10.0.0.8")))
        self.assertTrue(network_rules._is_forbidden_ip(ipaddress.ip_address("127.0.0.1")))
        self.assertTrue(network_rules._is_forbidden_ip(ipaddress.ip_address("169.254.169.254")))

    def test_single_ip_exempt(self):
        """单 IP 条目同样生效。"""
        import ipaddress

        network_rules.EXEMPT_NETWORKS = (ipaddress.ip_network("198.18.5.7/32"),)
        self.assertFalse(network_rules._is_forbidden_ip(ipaddress.ip_address("198.18.5.7")))
        self.assertTrue(network_rules._is_forbidden_ip(ipaddress.ip_address("198.18.5.8")))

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

    def test_resolve_outbound_url_uses_exemption(self):
        """解析到豁免 IP 时 resolve_outbound_host 成功返回固定目标。"""
        import ipaddress
        from unittest import mock

        network_rules.EXEMPT_NETWORKS = (ipaddress.ip_network("198.18.0.0/16"),)
        with mock.patch("socket.getaddrinfo", return_value=[(2, 1, 6, "", ("198.18.0.38", 443))]):
            resolved = network_rules.resolve_outbound_host("mcp.deepwiki.com", 443)
        self.assertEqual(resolved.address, "198.18.0.38")


if __name__ == "__main__":
    unittest.main()
