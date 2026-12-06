"""check_test_matrix.py 脚本单元测试"""
import subprocess
import sys
from django.test import TestCase


class CheckTestMatrixTest(TestCase):
    def test_generate_runs(self):
        """generate 子命令可运行"""
        result = subprocess.run(
            [sys.executable, "scripts/check_test_matrix.py", "generate", "--report-only"],
            capture_output=True, text=True, timeout=30
        )
        self.assertEqual(result.returncode, 0)
