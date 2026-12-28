"""镜像漏洞扫描服务 apps.container_image.services.scan_service 的单元测试。"""
from __future__ import annotations

import json
import subprocess
import uuid
from unittest.mock import patch, MagicMock

from django.test import TestCase, override_settings

from src.apps.container_image.services.scan_service import (
    DEFAULT_TRIVY_TIMEOUT,
    SEVERITY_CRITICAL,
    SEVERITY_HIGH,
    SEVERITY_MEDIUM,
    SEVERITY_LOW,
    _IMAGE_REF_SAFE_RE,
    _scan_timeout,
    _trivy_binary,
    _build_image_ref,
    _summarize_vulnerabilities,
    _execute_trivy,
    scan,
)
from src.apps.container_image.models import ContainerImage


class _FakeCompletedProcess:
    """伪 subprocess.CompletedProcess，用于替代真实 trivy 执行结果。"""

    def __init__(self, returncode=0, stdout=b"", stderr=b""):
        """保存返回码与标准输出、错误输出字节串。"""
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


def _make_image(**overrides):
    """构造带指定仓库与标签的镜像对象替身。"""
    img = MagicMock(spec=ContainerImage)
    img.id = overrides.get("id", str(uuid.uuid4()))
    img.repository = overrides.get("repository", "library/nginx")
    img.tag = overrides.get("tag", "latest")
    return img


class TestScanTimeout(TestCase):
    """扫描超时配置的取值与钳制测试。"""

    def test_default_when_not_configured(self):
        """未配置时应返回默认超时。"""
        self.assertEqual(_scan_timeout(), DEFAULT_TRIVY_TIMEOUT)

    @override_settings(TRIVY_SCAN_TIMEOUT=600)
    def test_custom_value(self):
        """合法自定义值应被采用。"""
        self.assertEqual(_scan_timeout(), 600)

    @override_settings(TRIVY_SCAN_TIMEOUT=10)
    def test_clamped_minimum(self):
        """过小配置应被钳制到下限。"""
        self.assertEqual(_scan_timeout(), 30)

    @override_settings(TRIVY_SCAN_TIMEOUT=100000)
    def test_clamped_maximum(self):
        """过大配置应被钳制到上限。"""
        self.assertEqual(_scan_timeout(), 24 * 3600)

    @override_settings(TRIVY_SCAN_TIMEOUT="bad")
    def test_non_numeric_falls_back(self):
        """非数字配置应回退到默认超时。"""
        self.assertEqual(_scan_timeout(), DEFAULT_TRIVY_TIMEOUT)


class TestTrivyBinary(TestCase):
    """trivy 可执行文件定位测试。"""

    @patch("src.apps.container_image.services.scan_service.shutil.which")
    def test_found(self, mock_which):
        """PATH 中存在 trivy 时应返回其路径。"""
        mock_which.return_value = "/usr/local/bin/trivy"
        self.assertEqual(_trivy_binary(), "/usr/local/bin/trivy")

    @patch("src.apps.container_image.services.scan_service.shutil.which")
    def test_not_found(self, mock_which):
        """未找到 trivy 时应返回 None。"""
        mock_which.return_value = None
        self.assertIsNone(_trivy_binary())

    @override_settings(TRIVY_BINARY="/opt/trivy/bin/trivy")
    @patch("src.apps.container_image.services.scan_service.shutil.which")
    def test_custom_binary(self, mock_which):
        """配置了自定义路径时应按该路径查找。"""
        mock_which.return_value = "/opt/trivy/bin/trivy"
        self.assertEqual(_trivy_binary(), "/opt/trivy/bin/trivy")
        mock_which.assert_called_with("/opt/trivy/bin/trivy")


class TestBuildImageRef(TestCase):
    """镜像引用构造与注入防护测试。"""

    def test_basic_ref(self):
        """常规仓库与标签应拼成标准镜像引用。"""
        img = _make_image(repository="library/nginx", tag="1.25")
        self.assertEqual(_build_image_ref(img), "library/nginx:1.25")

    def test_empty_tag_defaults_to_latest(self):
        """标签为空时应默认使用 latest。"""
        img = _make_image(repository="myimage", tag="")
        self.assertEqual(_build_image_ref(img), "myimage:latest")

    def test_none_tag_defaults_to_latest(self):
        """标签为 None 时应默认使用 latest。"""
        img = _make_image(repository="myimage", tag=None)
        self.assertEqual(_build_image_ref(img), "myimage:latest")

    def test_whitespace_stripped(self):
        """仓库与标签两侧空白应被去除。"""
        img = _make_image(repository="  myimage  ", tag="  v1  ")
        self.assertEqual(_build_image_ref(img), "myimage:v1")

    def test_empty_repository_raises(self):
        """仓库为空时应抛出异常。"""
        img = _make_image(repository="", tag="latest")
        with self.assertRaises(ValueError) as ctx:
            _build_image_ref(img)
        self.assertIn("不能为空", str(ctx.exception))

    def test_none_repository_raises(self):
        """仓库为 None 时应抛出异常。"""
        img = _make_image(repository=None, tag="latest")
        with self.assertRaises(ValueError) as ctx:
            _build_image_ref(img)
        self.assertIn("不能为空", str(ctx.exception))

    def test_whitespace_only_repository_raises(self):
        """仓库全为空白时应抛出异常。"""
        img = _make_image(repository="   ", tag="latest")
        with self.assertRaises(ValueError):
            _build_image_ref(img)

    def test_shell_semicolon_injection_blocked(self):
        """分号命令注入应被拦截。"""
        img = _make_image(repository="evil; rm -rf /", tag="latest")
        with self.assertRaises(ValueError) as ctx:
            _build_image_ref(img)
        self.assertIn("非法字符", str(ctx.exception))

    def test_dollar_sign_injection_blocked(self):
        """美元号命令替换注入应被拦截。"""
        img = _make_image(repository="img$(whoami)", tag="latest")
        with self.assertRaises(ValueError):
            _build_image_ref(img)

    def test_backtick_injection_blocked(self):
        """反引号命令注入应被拦截。"""
        img = _make_image(repository="img`whoami`", tag="latest")
        with self.assertRaises(ValueError):
            _build_image_ref(img)

    def test_pipe_injection_blocked(self):
        """管道符注入应被拦截。"""
        img = _make_image(repository="img|cat", tag="latest")
        with self.assertRaises(ValueError):
            _build_image_ref(img)

    def test_ampersand_injection_blocked(self):
        """与号后台执行注入应被拦截。"""
        img = _make_image(repository="img&echo", tag="latest")
        with self.assertRaises(ValueError):
            _build_image_ref(img)

    def test_registry_with_port_allowed(self):
        """带端口的私有仓库地址应被允许。"""
        img = _make_image(repository="registry.example.com:5000/myimage", tag="v1")
        self.assertEqual(_build_image_ref(img), "registry.example.com:5000/myimage:v1")

    def test_digest_reference_allowed(self):
        """摘要形式的引用应被允许。"""
        img = _make_image(repository="myimage", tag="sha256:abcdef1234567890")
        self.assertIn("sha256:", _build_image_ref(img))

    def test_image_ref_safe_regex_valid(self):
        """安全正则应匹配合法镜像引用。"""
        for ref in ["myrepo/myimg:v1.0", "registry.io:5000/img@sha256:abc123"]:
            self.assertIsNotNone(_IMAGE_REF_SAFE_RE.match(ref))

    def test_image_ref_safe_regex_invalid(self):
        """安全正则不应匹配含注入字符的引用。"""
        for ref in ["img;evil", "img$(cmd)", "img|pipe", "img&bg"]:
            self.assertIsNone(_IMAGE_REF_SAFE_RE.match(ref))


class TestSummarizeVulnerabilities(TestCase):
    """漏洞结果汇总的分支覆盖测试。"""

    def test_empty_dict(self):
        """空字典应汇总为零漏洞。"""
        result = _summarize_vulnerabilities({})
        self.assertEqual(result["total_vulnerabilities"], 0)

    def test_dict_with_results(self):
        """应按严重等级统计漏洞数量且大小写不敏感。"""
        payload = {
            "Results": [
                {
                    "Vulnerabilities": [
                        {"Severity": "CRITICAL"},
                        {"Severity": "HIGH"},
                        {"Severity": "critical"},
                    ]
                }
            ]
        }
        result = _summarize_vulnerabilities(payload)
        self.assertEqual(result["critical_count"], 2)
        self.assertEqual(result["high_count"], 1)

    def test_list_payload(self):
        """列表形式的载荷应被正确汇总。"""
        payload = [{"Vulnerabilities": [{"Severity": "MEDIUM"}, {"Severity": "LOW"}]}]
        result = _summarize_vulnerabilities(payload)
        self.assertEqual(result["medium_count"], 1)
        self.assertEqual(result["low_count"], 1)
        self.assertEqual(result["total_vulnerabilities"], 2)

    def test_empty_results(self):
        """Results 为空列表时应汇总为零。"""
        result = _summarize_vulnerabilities({"Results": []})
        self.assertEqual(result["total_vulnerabilities"], 0)

    def test_no_vulnerabilities_key(self):
        """缺少 Vulnerabilities 键时应汇总为零。"""
        result = _summarize_vulnerabilities({"Results": [{"Target": "nginx"}]})
        self.assertEqual(result["total_vulnerabilities"], 0)

    def test_non_dict_result_entries_skipped(self):
        """非字典的结果条目应被跳过。"""
        result = _summarize_vulnerabilities({"Results": ["not-a-dict", 42]})
        self.assertEqual(result["total_vulnerabilities"], 0)

    def test_non_dict_vuln_entries_skipped(self):
        """非字典的漏洞条目应被跳过。"""
        result = _summarize_vulnerabilities({"Results": [{"Vulnerabilities": ["not-a-dict"]}]})
        self.assertEqual(result["total_vulnerabilities"], 0)

    def test_unknown_severity_ignored(self):
        """未知严重等级应被忽略，仅统计已知等级。"""
        payload = {"Results": [{"Vulnerabilities": [{"Severity": "UNKNOWN"}, {"Severity": "CRITICAL"}]}]}
        result = _summarize_vulnerabilities(payload)
        self.assertEqual(result["critical_count"], 1)
        self.assertEqual(result["total_vulnerabilities"], 1)

    def test_missing_severity_key(self):
        """缺少 Severity 键的条目不应计数。"""
        result = _summarize_vulnerabilities({"Results": [{"Vulnerabilities": [{}]}]})
        self.assertEqual(result["total_vulnerabilities"], 0)

    def test_null_severity(self):
        """Severity 为 None 的条目不应计数。"""
        result = _summarize_vulnerabilities({"Results": [{"Vulnerabilities": [{"Severity": None}]}]})
        self.assertEqual(result["total_vulnerabilities"], 0)

    def test_all_four_severity_levels(self):
        """四个严重等级应分别计数且总数正确。"""
        payload = {
            "Results": [
                {"Vulnerabilities": [
                    {"Severity": "CRITICAL"},
                    {"Severity": "HIGH"},
                    {"Severity": "MEDIUM"},
                    {"Severity": "LOW"},
                ]}
            ]
        }
        result = _summarize_vulnerabilities(payload)
        self.assertEqual(result["critical_count"], 1)
        self.assertEqual(result["high_count"], 1)
        self.assertEqual(result["medium_count"], 1)
        self.assertEqual(result["low_count"], 1)
        self.assertEqual(result["total_vulnerabilities"], 4)

    def test_multiple_result_blocks(self):
        """多个结果块应累加统计。"""
        payload = {
            "Results": [
                {"Vulnerabilities": [{"Severity": "CRITICAL"}]},
                {"Vulnerabilities": [{"Severity": "HIGH"}, {"Severity": "HIGH"}]},
            ]
        }
        result = _summarize_vulnerabilities(payload)
        self.assertEqual(result["critical_count"], 1)
        self.assertEqual(result["high_count"], 2)

    def test_non_dict_non_list_payload(self):
        """既非字典也非列表的载荷应汇总为零。"""
        result = _summarize_vulnerabilities("just a string")
        self.assertEqual(result["total_vulnerabilities"], 0)


class TestExecuteTrivy(TestCase):
    """trivy 子进程调用的参数与超时测试。"""

    @patch("src.apps.container_image.services.scan_service.subprocess.run")
    def test_command_structure(self, mock_run):
        """命令结构应正确且禁用 shell 执行。"""
        mock_run.return_value = _FakeCompletedProcess()
        _execute_trivy("/usr/bin/trivy", "nginx:latest", 300)
        args, kwargs = mock_run.call_args
        cmd = args[0]
        self.assertEqual(cmd[0], "/usr/bin/trivy")
        self.assertEqual(cmd[1], "image")
        self.assertIn("--format=json", cmd)
        self.assertIn("--quiet", cmd)
        self.assertEqual(cmd[-1], "nginx:latest")
        self.assertFalse(kwargs.get("shell", False))

    @patch("src.apps.container_image.services.scan_service.subprocess.run")
    def test_timeout_passed(self, mock_run):
        """超时应透传给子进程调用。"""
        mock_run.return_value = _FakeCompletedProcess()
        _execute_trivy("/usr/bin/trivy", "nginx:latest", 600)
        _, kwargs = mock_run.call_args
        self.assertEqual(kwargs["timeout"], 600)


class TestScan(TestCase):
    """scan 入口的状态机与异常兜底测试。"""

    @patch("src.apps.container_image.services.scan_service._trivy_binary", return_value=None)
    @patch("src.apps.container_image.services.scan_service._persist_scan")
    def test_trivy_not_installed_returns_skipped(self, mock_persist, mock_bin):
        """trivy 未安装时应返回 skipped 并落库。"""
        result = scan("some-id")
        self.assertEqual(result["scan_status"], "skipped")
        mock_persist.assert_called_once()
        self.assertEqual(mock_persist.call_args[1]["scan_status"], "skipped")

    @patch("src.apps.container_image.services.scan_service._trivy_binary", return_value="/usr/bin/trivy")
    @patch("src.apps.container_image.services.scan_service._mark_running", return_value=None)
    @patch("src.apps.container_image.services.scan_service._persist_scan")
    def test_image_not_found_returns_failed(self, mock_persist, mock_running, mock_bin):
        """镜像记录不存在时应返回 failed。"""
        result = scan("nonexistent-id")
        self.assertEqual(result["scan_status"], "failed")
        self.assertEqual(result["error"], "image not found")

    @patch("src.apps.container_image.services.scan_service._trivy_binary", return_value="/usr/bin/trivy")
    @patch("src.apps.container_image.services.scan_service._mark_running")
    @patch("src.apps.container_image.services.scan_service._persist_scan")
    def test_invalid_image_ref_returns_failed(self, mock_persist, mock_running, mock_bin):
        """镜像引用非法时应返回 failed 并带校验信息。"""
        bad_image = _make_image(repository="", tag="latest")
        mock_running.return_value = bad_image
        result = scan("bad-image-id")
        self.assertEqual(result["scan_status"], "failed")
        self.assertIn("不能为空", result["error"])

    @patch("src.apps.container_image.services.scan_service._trivy_binary", return_value="/usr/bin/trivy")
    @patch("src.apps.container_image.services.scan_service._mark_running")
    @patch("src.apps.container_image.services.scan_service._execute_trivy")
    @patch("src.apps.container_image.services.scan_service._persist_scan")
    def test_trivy_timeout_returns_failed(self, mock_persist, mock_exec, mock_running, mock_bin):
        """trivy 执行超时应返回 failed 且错误为 timeout。"""
        mock_running.return_value = _make_image()
        mock_exec.side_effect = subprocess.TimeoutExpired("trivy", 300)
        result = scan("timeout-id")
        self.assertEqual(result["scan_status"], "failed")
        self.assertEqual(result["error"], "timeout")

    @patch("src.apps.container_image.services.scan_service._trivy_binary", return_value="/usr/bin/trivy")
    @patch("src.apps.container_image.services.scan_service._mark_running")
    @patch("src.apps.container_image.services.scan_service._execute_trivy")
    @patch("src.apps.container_image.services.scan_service._persist_scan")
    def test_trivy_file_not_found_returns_skipped(self, mock_persist, mock_exec, mock_running, mock_bin):
        """trivy 可执行文件缺失时应返回 skipped。"""
        mock_running.return_value = _make_image()
        mock_exec.side_effect = FileNotFoundError
        result = scan("missing-bin-id")
        self.assertEqual(result["scan_status"], "skipped")

    @patch("src.apps.container_image.services.scan_service._trivy_binary", return_value="/usr/bin/trivy")
    @patch("src.apps.container_image.services.scan_service._mark_running")
    @patch("src.apps.container_image.services.scan_service._execute_trivy")
    @patch("src.apps.container_image.services.scan_service._persist_scan")
    def test_trivy_generic_exception_returns_failed(self, mock_persist, mock_exec, mock_running, mock_bin):
        """未知异常应返回 failed 并携带错误信息。"""
        mock_running.return_value = _make_image()
        mock_exec.side_effect = RuntimeError("unexpected")
        result = scan("error-id")
        self.assertEqual(result["scan_status"], "failed")
        self.assertIn("unexpected", result["error"])

    @patch("src.apps.container_image.services.scan_service._trivy_binary", return_value="/usr/bin/trivy")
    @patch("src.apps.container_image.services.scan_service._mark_running")
    @patch("src.apps.container_image.services.scan_service._execute_trivy")
    @patch("src.apps.container_image.services.scan_service._persist_scan")
    def test_trivy_nonzero_returncode_returns_failed(self, mock_persist, mock_exec, mock_running, mock_bin):
        """trivy 返回非零码时应返回 failed 并带 stderr 摘要。"""
        mock_running.return_value = _make_image()
        mock_exec.return_value = _FakeCompletedProcess(
            returncode=1, stderr=b"image not found in registry"
        )
        result = scan("fail-rc-id")
        self.assertEqual(result["scan_status"], "failed")
        self.assertIn("image not found in registry", result["error"])

    @patch("src.apps.container_image.services.scan_service._trivy_binary", return_value="/usr/bin/trivy")
    @patch("src.apps.container_image.services.scan_service._mark_running")
    @patch("src.apps.container_image.services.scan_service._execute_trivy")
    @patch("src.apps.container_image.services.scan_service._persist_scan")
    def test_trivy_invalid_json_returns_failed(self, mock_persist, mock_exec, mock_running, mock_bin):
        """输出不是合法 JSON 时应返回 failed。"""
        mock_running.return_value = _make_image()
        mock_exec.return_value = _FakeCompletedProcess(
            returncode=0, stdout=b"not json at all"
        )
        result = scan("bad-json-id")
        self.assertEqual(result["scan_status"], "failed")
        self.assertEqual(result["error"], "invalid json")

    @patch("src.apps.container_image.services.scan_service._trivy_binary", return_value="/usr/bin/trivy")
    @patch("src.apps.container_image.services.scan_service._mark_running")
    @patch("src.apps.container_image.services.scan_service._execute_trivy")
    @patch("src.apps.container_image.services.scan_service._persist_scan")
    def test_trivy_successful_scan(self, mock_persist, mock_exec, mock_running, mock_bin):
        """扫描成功时应返回 completed 并给出各级计数。"""
        mock_running.return_value = _make_image()
        trivy_output = json.dumps({
            "Results": [
                {"Vulnerabilities": [
                    {"Severity": "CRITICAL"},
                    {"Severity": "HIGH"},
                    {"Severity": "MEDIUM"},
                ]}
            ]
        }).encode()
        mock_exec.return_value = _FakeCompletedProcess(returncode=0, stdout=trivy_output)
        result = scan("success-id")
        self.assertEqual(result["scan_status"], "completed")
        self.assertEqual(result["critical_count"], 1)
        self.assertEqual(result["high_count"], 1)
        self.assertEqual(result["medium_count"], 1)

    @patch("src.apps.container_image.services.scan_service._trivy_binary", return_value="/usr/bin/trivy")
    @patch("src.apps.container_image.services.scan_service._mark_running")
    @patch("src.apps.container_image.services.scan_service._execute_trivy")
    @patch("src.apps.container_image.services.scan_service._persist_scan")
    def test_trivy_empty_stdout_parses_as_empty_dict(self, mock_persist, mock_exec, mock_running, mock_bin):
        """空输出应解析为空结果并返回 completed。"""
        mock_running.return_value = _make_image()
        mock_exec.return_value = _FakeCompletedProcess(returncode=0, stdout=b"")
        result = scan("empty-id")
        self.assertEqual(result["scan_status"], "completed")
        self.assertEqual(result["total_vulnerabilities"], 0)

    @patch("src.apps.container_image.services.scan_service._trivy_binary", return_value="/usr/bin/trivy")
    @patch("src.apps.container_image.services.scan_service._mark_running")
    @patch("src.apps.container_image.services.scan_service._execute_trivy")
    @patch("src.apps.container_image.services.scan_service._persist_scan")
    def test_stderr_truncated_on_failure(self, mock_persist, mock_exec, mock_running, mock_bin):
        """失败时的错误信息应被截断到长度上限内。"""
        mock_running.return_value = _make_image()
        mock_exec.return_value = _FakeCompletedProcess(
            returncode=1, stderr=b"x" * 5000
        )
        result = scan("long-stderr-id")
        self.assertEqual(result["scan_status"], "failed")
        self.assertLessEqual(len(result["error"]), 2000)

    @patch("src.apps.container_image.services.scan_service._trivy_binary", return_value="/usr/bin/trivy")
    @patch("src.apps.container_image.services.scan_service._mark_running")
    @patch("src.apps.container_image.services.scan_service._execute_trivy")
    @patch("src.apps.container_image.services.scan_service._persist_scan")
    def test_scan_never_raises(self, mock_persist, mock_exec, mock_running, mock_bin):
        """scan 不应向调用方抛出异常，始终返回结果字典。"""
        mock_running.return_value = _make_image()
        mock_exec.side_effect = RuntimeError("unexpected")
        result = scan("never-raise-id")
        self.assertIsInstance(result, dict)
        self.assertEqual(result["scan_status"], "failed")

    @patch("src.apps.container_image.services.scan_service._trivy_binary", return_value="/usr/bin/trivy")
    @patch("src.apps.container_image.services.scan_service._mark_running")
    @patch("src.apps.container_image.services.scan_service._execute_trivy")
    @patch("src.apps.container_image.services.scan_service._persist_scan")
    def test_scan_persists_on_success(self, mock_persist, mock_exec, mock_running, mock_bin):
        """扫描成功后应落库状态与统计结果。"""
        mock_running.return_value = _make_image()
        trivy_output = json.dumps({"Results": [{"Vulnerabilities": [{"Severity": "CRITICAL"}]}]}).encode()
        mock_exec.return_value = _FakeCompletedProcess(returncode=0, stdout=trivy_output)
        scan("persist-id")
        mock_persist.assert_called_once()
        call_kwargs = mock_persist.call_args[1]
        self.assertEqual(call_kwargs["scan_status"], "completed")
        self.assertEqual(call_kwargs["critical_count"], 1)


class TestSeverityConstants(TestCase):
    """严重等级常量与默认超时常量测试。"""

    def test_values(self):
        """四个严重等级常量的取值应符合约定。"""
        self.assertEqual(SEVERITY_CRITICAL, "CRITICAL")
        self.assertEqual(SEVERITY_HIGH, "HIGH")
        self.assertEqual(SEVERITY_MEDIUM, "MEDIUM")
        self.assertEqual(SEVERITY_LOW, "LOW")

    def test_default_timeout_is_5_minutes(self):
        """默认扫描超时应为 5 分钟。"""
        self.assertEqual(DEFAULT_TRIVY_TIMEOUT, 300)
