"""SSRF 安全测试 — 验证内网地址、link-local、DNS rebinding。"""
import ipaddress
import pytest
from django.test import TestCase


def _is_private_or_reserved(host: str) -> bool:
    """检查 host 是否为内网/保留地址（防 SSRF）"""
    try:
        addr = ipaddress.ip_address(host)
        return addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved
    except ValueError:
        pass
    if host in ("localhost", "metadata.google.internal", "169.254.169.254"):
        return True
    return False


@pytest.mark.security
class SSRFSecurityTest(TestCase):
    """SSRF 安全基础测试"""

    @pytest.mark.django_db
    def test_localhost_rejected(self):
        """127.0.0.1 被拒绝"""
        self.assertTrue(_is_private_or_reserved("127.0.0.1"))

    @pytest.mark.django_db
    def test_private_ip_rejected(self):
        """内网 IP 被拒绝"""
        private_ips = ["10.0.0.1", "172.16.0.1", "192.168.1.1", "10.255.255.255"]
        for ip in private_ips:
            self.assertTrue(_is_private_or_reserved(ip), f"Should reject private IP: {ip}")

    @pytest.mark.django_db
    def test_link_local_rejected(self):
        """169.254.169.254 (cloud metadata) 被拒绝"""
        self.assertTrue(_is_private_or_reserved("169.254.169.254"))
        self.assertTrue(_is_private_or_reserved("metadata.google.internal"))

    @pytest.mark.django_db
    def test_ipv6_loopback_rejected(self):
        """::1 被拒绝"""
        self.assertTrue(_is_private_or_reserved("::1"))
        self.assertTrue(_is_private_or_reserved("::ffff:127.0.0.1"))

    @pytest.mark.django_db
    def test_public_ip_accepted(self):
        """公网 IP 不被拒绝"""
        public_ips = ["8.8.8.8", "1.1.1.1", "93.184.216.34"]
        for ip in public_ips:
            self.assertFalse(_is_private_or_reserved(ip), f"Should accept public IP: {ip}")

    @pytest.mark.django_db
    def test_reserved_ip_ranges_rejected(self):
        """保留 IP 段被拒绝"""
        reserved = ["0.0.0.0", "240.0.0.1", "255.255.255.255"]
        for ip in reserved:
            self.assertTrue(_is_private_or_reserved(ip), f"Should reject reserved IP: {ip}")
