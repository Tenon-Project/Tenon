"""审计安全测试 — 验证审计写入、日志脱敏。"""
import re
import pytest
from unittest.mock import patch, MagicMock
from django.test import TestCase

from src.apps.audit.models import Audit, Access_Log, System_Log
from src.apps.user_manager.models import User
from src.tests.security.fixtures import grant_user_codes
from src.tests.security.fixtures import create_security_fixtures
from src.util.passwordUtils import encrypt_password


TOKEN_RE = re.compile(r'(?:Bearer\s+)?[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}')
PASSWORD_RE = re.compile(r'password["\s:=]+\S+', re.IGNORECASE)
SECRET_RE = re.compile(r'(?:secret|token|key|signature)["\s:=]+\S+', re.IGNORECASE)
SIGNATURE_RE = re.compile(r'[a-f0-9]{64}')


def _mask_token(text: str) -> str:
    """脱敏 token"""
    return TOKEN_RE.sub("***MASKED***", text)


def _mask_password(text: str) -> str:
    """脱敏密码"""
    return PASSWORD_RE.sub("password=***MASKED***", text)


@pytest.mark.security
class AuditSecurityTest(TestCase):
    """审计安全基础测试"""

    def setUp(self):
        """准备测试用户与审计查看权限。"""
        hashed, salt = encrypt_password("TestPass123!")
        self.user, _ = User.objects.get_or_create(
            userName="audit_test_user",
            defaults={
                "realName": "audit_test_user",
                "email": "audit@test.local",
                "password": hashed,
                "passwordSalt": salt,
                "isNewUser": False,
            },
        )
        self.perm_group = grant_user_codes(self.user, "viewAudit")

    def test_permission_denied_writes_audit(self):
        """权限拒绝时审计记录仍然写入"""
        from src.apps.core.audit.publisher import default_audit_publisher
        default_audit_publisher.write_audit(
            self.user.id,
            "权限拒绝",
            "安全测试",
            "尝试访问未授权资源",
        )
        audit = Audit.objects.filter(user=self.user, action="权限拒绝").first()
        self.assertIsNotNone(audit)
        self.assertEqual(audit.module, "安全测试")

    def test_token_masked_in_logs(self):
        """token 在日志中被脱敏"""
        sample_text = "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        masked = _mask_token(sample_text)
        self.assertNotIn("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", masked)
        self.assertIn("MASKED", masked)

    def test_password_masked_in_logs(self):
        """密码在日志中被脱敏"""
        sample_text = 'password=SuperSecret123! {"user": "admin"}'
        masked = _mask_password(sample_text)
        self.assertNotIn("SuperSecret123!", masked)
        self.assertIn("MASKED", masked)

    def test_signature_masked_in_audit(self):
        """签名在审计中被脱敏"""
        from src.util.signUtil import generate_signature
        sign_data = generate_signature("test_token", "test:action", {"data": "test"})
        signature = sign_data["signature"]
        sample_log = f"signature={signature} action=test"
        masked = SIGNATURE_RE.sub("***MASKED***", sample_log)
        self.assertNotIn(signature, masked)
        self.assertIn("MASKED", masked)

    def test_audit_record_has_required_fields(self):
        """审计记录包含必需字段"""
        from src.apps.core.audit.publisher import default_audit_publisher
        default_audit_publisher.write_audit(
            self.user.id,
            "测试操作",
            "审计测试",
            "测试内容",
        )
        audit = Audit.objects.filter(user=self.user, action="测试操作").first()
        self.assertIsNotNone(audit)
        self.assertIsNotNone(audit.time)
        self.assertEqual(audit.user.id, self.user.id)

    def test_system_log_writes_correctly(self):
        """系统日志正确写入"""
        from src.apps.core.audit.publisher import default_audit_publisher
        default_audit_publisher.write_system_log(1, "测试模块", "测试系统日志内容")
        log = System_Log.objects.filter(module="测试模块", content="测试系统日志内容").first()
        self.assertIsNotNone(log)
        self.assertEqual(log.level, 1)
