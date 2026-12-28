"""check_security.py 脚本单元测试"""
import json
import subprocess
import sys
from unittest import TestCase

from scripts.check_security import (
    COMPANION_SECURITY_CASES_PATH,
    ROOT,
    _security_case_mappings,
    _security_case_paths,
    generate_matrix,
)


class CheckSecurityTest(TestCase):
    """check_security 脚本的安全矩阵生成与案例映射测试。"""

    def test_generate_matrix_runs(self):
        """generate-matrix 子命令可运行"""
        result = subprocess.run(
            [sys.executable, "scripts/check_security.py", "generate-matrix", "--report-only"],
            capture_output=True, text=True, timeout=30
        )
        self.assertEqual(result.returncode, 0)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["checks"][0]["status"], "ok")

    def test_generate_matrix_requires_security_case_refs(self):
        """宿主与插件安全矩阵必须接入各自案例文件的真实测试映射。"""
        check = generate_matrix()

        self.assertEqual(check.status, "ok", check.findings)
        self.assertEqual(check.findings, [])
        self.assertGreaterEqual((check.metadata or {}).get("matrix_count", 0), 14)
        self.assertEqual(
            (check.metadata or {}).get("covered_count"),
            (check.metadata or {}).get("matrix_count"),
        )

    def test_companion_security_cases_come_from_the_node_submodule(self):
        """伴生安全案例必须取自仓内 node/ 子模块，不得依赖同级检出。"""
        self.assertEqual(
            COMPANION_SECURITY_CASES_PATH,
            ROOT / "node" / "tests" / "security" / "security_cases.yml",
        )
        self.assertIn(COMPANION_SECURITY_CASES_PATH, _security_case_paths())
        self.assertTrue(COMPANION_SECURITY_CASES_PATH.is_file())

    def test_node_only_matrix_refs_are_covered_by_the_submodule_cases(self):
        """仅由 Node 案例文件提供的 matrix_refs 必须实际进入覆盖集合。"""
        node_only_refs = {
            "node_release.build_context",
            "node_docker.byte_log_transport",
        }
        node_refs = {
            str(ref)
            for mapping in _security_case_mappings((COMPANION_SECURITY_CASES_PATH,))
            for ref in mapping.get("matrix_refs") or []
        }
        self.assertTrue(node_only_refs <= node_refs, node_only_refs - node_refs)
