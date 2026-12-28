"""部署模板占位密钥必须被拒绝，否则会得到公开已知的签名密钥。"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from unittest import TestCase

ROOT = Path(__file__).resolve().parents[3]


class PlaceholderSecretTests(TestCase):
    """部署模板占位密钥在启动阶段被 fail-fast 拒绝。"""

    def _boot_settings(self, extra_env: dict[str, str]) -> subprocess.CompletedProcess[str]:
        """在子进程中加载 settings，返回结果而不污染当前进程。"""

        environment = {
            "DJANGO_SETTINGS_MODULE": "Tenon.settings",
            "DEBUG": "False",
            "SKIP_READY_DB_ACCESS": "1",
            # 子进程的 sys.path 不含仓库根，必须显式提供才能导入 Tenon。
            "PYTHONPATH": str(ROOT),
        }
        return subprocess.run(
            [sys.executable, "-c", "import django; django.setup()"],
            cwd=str(ROOT),
            env={**os.environ, **environment, **extra_env},
            capture_output=True,
            text=True,
        )

    def test_placeholder_django_secret_key_is_rejected(self) -> None:
        """示例模板里的 change-me- 值长度足够，必须在启动阶段拒绝。"""

        completed = self._boot_settings({
            "DJANGO_SECRET_KEY": "change-me-django-secret-at-least-32-chars",
            "JWT_SECRET_KEY": "a" * 64,
        })

        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("DJANGO_SECRET_KEY 仍是部署模板占位值", completed.stderr + completed.stdout)

    def test_placeholder_jwt_secret_key_is_rejected(self) -> None:
        """JWT 密钥泄漏等价于可伪造任意管理员 token。"""

        completed = self._boot_settings({
            "DJANGO_SECRET_KEY": "a" * 64,
            "JWT_SECRET_KEY": "change-me-jwt-secret-at-least-32-chars",
        })

        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("JWT_SECRET_KEY 仍是部署模板占位值", completed.stderr + completed.stdout)

    def test_placeholder_marker_is_case_insensitive(self) -> None:
        """大小写变体同样是未替换的占位值。"""

        completed = self._boot_settings({
            "DJANGO_SECRET_KEY": "Change-Me-" + "x" * 48,
            "JWT_SECRET_KEY": "a" * 64,
        })

        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("占位值", completed.stderr + completed.stdout)

    def test_real_secret_key_is_accepted(self) -> None:
        """正常随机密钥必须能通过，避免把校验写成拒绝一切。"""

        completed = self._boot_settings({
            "DJANGO_SECRET_KEY": "S" * 64,
            "JWT_SECRET_KEY": "J" * 64,
        })

        self.assertEqual(completed.returncode, 0, completed.stderr[-800:])