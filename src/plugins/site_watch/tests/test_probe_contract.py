"""站点观测插件的探测、状态机与声明契约测试。"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from src.apps.plugin.core.manifest_v2 import normalize_api_v2_data_contract
from src.apps.plugin.ports.probe import (
    ProbeCertificate,
    ProbeOptions,
    ProbeResult,
    ProbeTarget,
)


PLUGIN_DIR = Path(__file__).resolve().parents[1]


def test_manifest_declares_expected_data_models() -> None:
    """插件必须声明站点、端点与告警规则三个模型。"""
    manifest = yaml.safe_load((PLUGIN_DIR / "plugin.yaml").read_text(encoding="utf-8"))
    contract = normalize_api_v2_data_contract(manifest)

    assert [model.name for model in contract.plugin_models] == [
        "Site",
        "Endpoint",
        "AlertRule",
    ]
    tables = {model.name: model.table for model in contract.plugin_models}
    assert tables == {
        "Site": "sites",
        "Endpoint": "endpoints",
        "AlertRule": "alert_rules",
    }


def test_endpoint_declares_status_and_certificate_as_writable() -> None:
    """探测结果必须能回写状态与证书预警标记，否则功能静默失效。"""
    manifest = yaml.safe_load((PLUGIN_DIR / "plugin.yaml").read_text(encoding="utf-8"))
    contract = normalize_api_v2_data_contract(manifest)
    endpoint = next(m for m in contract.plugin_models if m.name == "Endpoint")

    for field in ("status", "cert_expiry_notified", "consecutive_failures"):
        assert field in endpoint.writable_fields, f"{field} 必须可写"


def test_manifest_declares_probe_permission_and_egress() -> None:
    """探测能力与网络出口必须成对声明。"""
    manifest = yaml.safe_load((PLUGIN_DIR / "plugin.yaml").read_text(encoding="utf-8"))
    permission_names = {
        str(item["permission"]) for item in manifest["permissions"]
    }

    assert "plugin.probe.execute" in permission_names
    assert "network.access" in permission_names
    egress = manifest["network"]["egress"][0]
    assert egress["name"] == "site_probe"
    assert egress["allow_private_network"] is True


def test_manifest_does_not_disable_sandbox() -> None:
    """插件必须保持沙箱运行。"""
    manifest = yaml.safe_load((PLUGIN_DIR / "plugin.yaml").read_text(encoding="utf-8"))

    assert manifest.get("disable_sandbox") is not True
    assert manifest.get("runtime", {}).get("profile") != "trusted_builtin"


def test_scheduler_jobs_declare_worker_task_types() -> None:
    """周期任务必须投递给本插件命名空间内的 task_type。

    数据保留由 TDengine 建库 ``KEEP 180d`` 自动过期处理；插件没有数据
    删除端口，不再声明清理任务（避免留下无实际能力的半成品）。
    """
    manifest = yaml.safe_load((PLUGIN_DIR / "plugin.yaml").read_text(encoding="utf-8"))

    task_types = {job["task_type"] for job in manifest["scheduler_jobs"]}
    assert task_types == {"site_watch.probe_cycle"}
    for task_type in task_types:
        assert task_type.startswith("site_watch.")


def test_manifest_does_not_declare_data_cleanup_surface() -> None:
    """插件不得声明无执行能力的数据清理设置或任务。"""
    manifest = yaml.safe_load((PLUGIN_DIR / "plugin.yaml").read_text(encoding="utf-8"))

    setting_keys = {item["key"] for item in manifest.get("settings") or []}
    assert "log_retention_days" not in setting_keys
    job_ids = {job["id"] for job in manifest.get("scheduler_jobs") or []}
    assert "cleanup-old-data" not in job_ids


def test_probe_target_rejects_unknown_kind() -> None:
    """未支持的探测类型必须被拒绝。"""
    with pytest.raises(ValueError, match="ProbeTarget.kind"):
        ProbeTarget(kind="smb", host="example.com")


def test_probe_target_rejects_out_of_range_port() -> None:
    """端口必须在 1..65535。"""
    with pytest.raises(ValueError, match="ProbeTarget.port"):
        ProbeTarget(kind="tcp", host="example.com", port=70000)


def test_probe_options_clamp_lower_and_upper_timeout() -> None:
    """超时超出允许区间必须被拒绝，避免插件拖垮宿主。"""
    with pytest.raises(ValueError, match="timeout_ms"):
        ProbeOptions(timeout_ms=10)
    with pytest.raises(ValueError, match="timeout_ms"):
        ProbeOptions(timeout_ms=600_000)


def test_probe_options_reject_too_many_headers() -> None:
    """自定义请求头数量必须有界。"""
    headers = tuple((f"X-{index}", "v") for index in range(30))

    with pytest.raises(ValueError, match="custom_headers"):
        ProbeOptions(custom_headers=headers)


def test_probe_options_reject_unknown_dns_record_type() -> None:
    """DNS 记录类型必须是白名单值。"""
    with pytest.raises(ValueError, match="dns_record_type"):
        ProbeOptions(dns_record_type="SOA")


def test_probe_result_rejects_unknown_error_kind() -> None:
    """错误类别必须收敛到声明的枚举。"""
    with pytest.raises(ValueError, match="error_kind"):
        ProbeResult(ok=False, kind="http", error_kind="weird")


def test_probe_result_rejects_oversized_preview() -> None:
    """响应体前缀必须有长度上限。"""
    with pytest.raises(ValueError, match="body_preview"):
        ProbeResult(ok=True, kind="http", body_preview="x" * 600)


def test_probe_certificate_requires_integer_epochs() -> None:
    """证书时间戳必须是整数或 None。"""
    with pytest.raises(ValueError, match="not_after_epoch"):
        ProbeCertificate(
            subject="CN=example.com",
            issuer="CN=CA",
            not_before_epoch=1,
            not_after_epoch="soon",  # type: ignore[arg-type]
            days_remaining=10,
        )
