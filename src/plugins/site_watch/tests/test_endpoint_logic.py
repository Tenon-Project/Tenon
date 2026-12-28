"""站点观测插件探测判定与状态机测试。"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from plugins.site_watch.backend import (
    STATUS_DOWN,
    STATUS_PENDING,
    STATUS_UP,
    _endpoint_changes,
    _normalize_endpoint_payload,
    _probe_options,
    _probe_target,
)


class _FakeSiteRecord:
    """模拟仓储返回的站点记录。"""

    def __init__(self, domain: str):
        """初始化站点域名。

        Args:
            domain: 站点域名，可含 scheme 前缀。
        """
        self.fields = {"domain": domain}


class _FakeEndpointRecord:
    """模拟仓储返回的端点记录。"""

    def __init__(self, **overrides):
        """按默认探测配置初始化，可用关键字覆盖单个字段。

        Args:
            **overrides: 需要覆盖的字段值。
        """
        self.fields = {
            "name": "首页",
            "site_id": "site-1",
            "probe_kind": "http",
            "path": "/",
            "timeout_seconds": 10,
            "follow_redirects": True,
            "verify_tls": True,
            "expected_status": "200",
            "keyword": "",
            "keyword_invert": False,
            "custom_headers": "{}",
            "dns_server": "",
            "dns_record_type": "A",
            "tcp_port": None,
            **overrides,
        }


class _FakeRepository:
    """只提供 get 的站点仓储。"""

    def __init__(self, record):
        """绑定要返回的站点记录。

        Args:
            record: 站点记录；None 表示站点缺失。
        """
        self._record = record

    def get(self, key):  # noqa: ANN001 — 与仓储签名保持一致
        """返回绑定的站点记录，忽略键值。

        Args:
            key: 记录键，本伪仓储不使用。

        Returns:
            绑定的站点记录。
        """
        return self._record


class _FakeData:
    """模拟 ctx.data。"""

    def __init__(self, site_record):
        """绑定站点记录。

        Args:
            site_record: 站点记录。
        """
        self._site_record = site_record

    def repository(self, name: str):  # noqa: ANN001
        """只允许访问 Site 仓储，其它模型名视为用例错误。

        Args:
            name: 模型名，必须是 ``Site``。

        Returns:
            站点伪仓储。
        """
        assert name == "Site"
        return _FakeRepository(self._site_record)


class _FakeContext:
    """只暴露数据层的最小上下文。"""

    def __init__(self, site_record):
        """构造带数据层的上下文。

        Args:
            site_record: 站点记录。
        """
        self.data = _FakeData(site_record)


def test_probe_target_strips_scheme_from_site_domain() -> None:
    """站点域名中的 scheme 必须被剥离，交给探测选项控制。"""
    context = _FakeContext(_FakeSiteRecord("https://example.com"))

    target = _probe_target(context, _FakeEndpointRecord())

    assert target["host"] == "example.com"
    assert target["scheme"] == "https"


def test_probe_target_uses_http_scheme_when_domain_specifies_it() -> None:
    """站点声明 http 时必须按 http 探测，否则内网明文站点永远失败。"""
    context = _FakeContext(_FakeSiteRecord("http://internal.example"))

    target = _probe_target(context, _FakeEndpointRecord())

    assert target["scheme"] == "http"
    assert target["host"] == "internal.example"


def test_probe_target_returns_none_for_missing_site() -> None:
    """站点缺失时必须返回 None 而不是构造错误目标。"""
    context = _FakeContext(None)

    assert _probe_target(context, _FakeEndpointRecord()) is None


def test_probe_target_defaults_tcp_port_for_tcp_kind() -> None:
    """TCP 探测未配置端口时回落到 80，避免构造无端口目标。"""
    context = _FakeContext(_FakeSiteRecord("example.com"))

    target = _probe_target(context, _FakeEndpointRecord(probe_kind="tcp"))

    assert target["port"] == 80


def test_probe_options_convert_timeout_to_milliseconds() -> None:
    """端点超时秒数必须换算成毫秒，否则宿主按 10ms 处理。"""
    options = _probe_options(_FakeContext(_FakeSiteRecord('example.com')), _FakeEndpointRecord(timeout_seconds=30))

    assert options["timeout_ms"] == 30_000


def test_probe_options_clamps_timeout_to_host_limit() -> None:
    """端点超时超过宿主 30 秒上限时必须夹取，否则 DTO 构造抛错误报故障。"""
    options = _probe_options(_FakeContext(_FakeSiteRecord('example.com')), _FakeEndpointRecord(timeout_seconds=60))

    assert options["timeout_ms"] == 30_000


def test_probe_options_parse_expected_status_list() -> None:
    """预期状态码支持逗号分隔的多值。"""
    options = _probe_options(_FakeContext(_FakeSiteRecord('example.com')), _FakeEndpointRecord(expected_status="200,301,302"))

    assert options["expected_status"] == (200, 301, 302)


def test_probe_options_ignore_invalid_status_tokens() -> None:
    """非法状态码片段应被忽略而不是抛错中断探测。"""
    options = _probe_options(_FakeContext(_FakeSiteRecord('example.com')), _FakeEndpointRecord(expected_status="200,abc,"))

    assert options["expected_status"] == (200,)


def test_probe_options_forward_custom_headers() -> None:
    """自定义请求头必须透传给宿主。"""
    options = _probe_options(_FakeContext(_FakeSiteRecord('example.com')), _FakeEndpointRecord(custom_headers='{"X-Token": "abc"}'))

    assert options["custom_headers"] == (("X-Token", "abc"),)


def test_camel_case_payload_is_folded_to_internal_names() -> None:
    """前端驼峰字段必须折叠为内部字段名，否则配置静默失效。"""
    normalized = _normalize_endpoint_payload(
        {"failureThreshold": 5, "maxRetries": 1, "verifyTls": False}
    )

    assert normalized["failure_threshold"] == 5
    assert normalized["max_retries"] == 1
    assert normalized["verify_tls"] is False
    assert "failureThreshold" not in normalized


def test_snake_case_field_wins_over_camel_alias() -> None:
    """同时出现时以下划线字段为准，避免歧义覆盖。"""
    normalized = _normalize_endpoint_payload(
        {"failure_threshold": 2, "failureThreshold": 9}
    )

    assert normalized["failure_threshold"] == 2


def test_endpoint_changes_reject_out_of_range_threshold() -> None:
    """连续失败阈值超出范围必须报错而不是静默写入。"""
    with pytest.raises(ValueError, match="failure_threshold"):
        _endpoint_changes({"failureThreshold": 999})


def test_endpoint_changes_reject_unknown_probe_kind() -> None:
    """未知探测类型必须被拒绝。"""
    with pytest.raises(ValueError, match="探测类型非法"):
        _endpoint_changes({"probeKind": "smb"})


def test_endpoint_changes_serialize_headers_as_json() -> None:
    """请求头必须序列化为 JSON 文本以匹配仓储字段类型。"""
    changes = _endpoint_changes({"customHeaders": {"X-A": "1"}})

    assert changes["custom_headers"] == '{"X-A": "1"}'


def test_endpoint_changes_allow_clearing_nullable_fields() -> None:
    """可空数值字段显式传 null 时应写入 None（表示不启用）。"""
    changes = _endpoint_changes({"latencyThresholdMs": None})

    assert changes["latency_threshold_ms"] is None


def test_status_constants_are_distinct() -> None:
    """状态常量必须互不相同，避免状态机判定混淆。"""
    assert len({STATUS_UP, STATUS_DOWN, STATUS_PENDING}) == 3
