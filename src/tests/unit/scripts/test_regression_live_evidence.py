"""回归测试证据脚本的单元测试。"""
from pathlib import Path

import pytest

from scripts.check_regression_junit import verify
from scripts.prepare_regression_object_storage import validate_endpoint


@pytest.mark.parametrize("endpoint", ["http://192.168.1.1:9000", "http://127.0.0.1:9000/path",
    "https://127.0.0.1:9000", "http://127.0.0.1:0", "http://127.0.0.1:99999",
    "http://127.0.0.1:9000@other.invalid", "http://localhost:9000"])
def test_regression_storage_rejects_non_loopback_fixture(endpoint):
    """回归存储拒绝非回环地址。"""
    with pytest.raises(ValueError, match="loopback"):
        validate_endpoint(endpoint)


def test_regression_storage_validates_explicit_loopback():
    """回归存储验证显式回环地址。"""
    assert validate_endpoint("http://127.0.0.1:9000") == "http://127.0.0.1:9000"


@pytest.mark.parametrize("body", ["", '<testcase name="x"><skipped/></testcase>',
    '<testcase name="x"><failure/></testcase>', '<testcase name="x"><error/></testcase>'])
def test_mandatory_report_does_not_accept_skip_empty_or_failure(tmp_path, body):
    """强制报告不接受跳过、空或失败。"""
    report = tmp_path/"report.xml"
    report.write_text("<testsuites><testsuite>" + body + "</testsuite></testsuites>")
    with pytest.raises(ValueError):
        verify(report)


def test_mandatory_report_counts_executed_cases(tmp_path):
    """强制报告计数已执行用例。"""
    report = tmp_path/"report.xml"
    report.write_text('<testsuites><testsuite><testcase name="one"/><testcase name="two"/></testsuite></testsuites>')
    assert verify(report) == 2
