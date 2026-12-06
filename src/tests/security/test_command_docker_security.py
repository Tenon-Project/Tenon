"""命令注入/Docker 安全测试 — 验证 shell 注入、Docker 越权。"""
import re
import pytest
from django.test import TestCase


DANGEROUS_SHELL_CHARS = re.compile(r'[;&|`$(){}!\n\r]')


def _is_shell_safe(command: str) -> bool:
    """检查命令是否包含 shell 注入字符"""
    return not DANGEROUS_SHELL_CHARS.search(command)


def _is_command_substitution_safe(command: str) -> bool:
    """检查命令是否包含命令替换"""
    if '$(' in command:
        return False
    if '`' in command:
        return False
    return True


@pytest.mark.security
class CommandDockerSecurityTest(TestCase):
    """命令注入/Docker 安全基础测试"""

    @pytest.mark.django_db
    def test_shell_injection_semicolon_rejected(self):
        """shell 注入 ; 被拒绝"""
        self.assertFalse(_is_shell_safe("ls; rm -rf /"))
        self.assertFalse(_is_shell_safe("echo hello; cat /etc/passwd"))

    @pytest.mark.django_db
    def test_shell_injection_pipe_rejected(self):
        """shell 注入 | 被拒绝"""
        self.assertFalse(_is_shell_safe("ls | cat /etc/passwd"))
        self.assertFalse(_is_shell_safe("echo hello | sh"))

    @pytest.mark.django_db
    def test_shell_injection_and_rejected(self):
        """shell 注入 && 被拒绝"""
        self.assertFalse(_is_shell_safe("ls && rm -rf /"))

    @pytest.mark.django_db
    def test_shell_injection_backtick_rejected(self):
        """shell 注入 backtick 被拒绝"""
        self.assertFalse(_is_shell_safe("echo `whoami`"))

    @pytest.mark.django_db
    def test_command_substitution_dollar_rejected(self):
        """命令替换 $() 被拒绝"""
        self.assertFalse(_is_command_substitution_safe("echo $(whoami)"))
        self.assertFalse(_is_command_substitution_safe("cat $(find / -name secret)"))

    @pytest.mark.django_db
    def test_command_substitution_backtick_rejected(self):
        """命令替换 backtick 被拒绝"""
        self.assertFalse(_is_command_substitution_safe("echo `id`"))

    @pytest.mark.django_db
    def test_safe_commands_accepted(self):
        """安全命令被接受"""
        safe_commands = ["ls -la", "cat /proc/cpuinfo", "df -h", "free -m", "uptime"]
        for cmd in safe_commands:
            self.assertTrue(_is_shell_safe(cmd), f"Should accept: {cmd}")
            self.assertTrue(_is_command_substitution_safe(cmd), f"Should accept: {cmd}")

    @pytest.mark.django_db
    def test_newline_injection_rejected(self):
        """换行注入被拒绝"""
        self.assertFalse(_is_shell_safe("ls\nrm -rf /"))
        self.assertFalse(_is_shell_safe("ls\rcat /etc/passwd"))

    @pytest.mark.django_db
    def test_history_expansion_rejected(self):
        """history expansion !! 被拒绝"""
        self.assertFalse(_is_shell_safe("ls; !!"))

    @pytest.mark.django_db
    def test_docker_write_without_permission_rejected(self):
        """无 Docker 写权限的用户不能执行写操作"""
        from src.tests.security.fixtures import create_security_fixtures
        from src.apps.auth.service import get_permissions
        users, groups = create_security_fixtures()
        docker_reader = users["sec_docker_reader"]
        perms = get_permissions(docker_reader.id)
        self.assertIn("node.docker.read", perms)
        self.assertNotIn("node.docker.write", perms)
