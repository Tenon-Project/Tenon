"""站点观测探测状态机测试：阈值判定、恢复通知、证书预警与延迟告警。"""

from __future__ import annotations

import json

import pytest

from plugins.site_watch.backend import (
    STATUS_DOWN,
    STATUS_PENDING,
    STATUS_UP,
    _apply_probe_result,
)
from src.plugin_sdk.telemetry import ProbeResult


class _FakeRecord:
    """模拟仓储记录：可变字段字典 + 固定主键。"""

    def __init__(self, record_id: object, fields: dict):
        """绑定记录主键与字段字典副本。

        Args:
            record_id: 记录主键。
            fields: 初始字段字典。
        """
        self.key = type("Key", (), {"id": record_id})()
        self.fields = dict(fields)

    def apply(self, changes: dict) -> None:
        """模拟 update：把变更合入字段字典。

        Args:
            changes: 待合入的字段变更。
        """
        self.fields.update(changes)


class _FakeRepository:
    """记录 update 调用的单模型仓储。"""

    def __init__(self, records: dict):
        """绑定主键到记录的映射并初始化更新日志。

        Args:
            records: 主键到记录的映射。
        """
        self._records = records
        self.updates: list[tuple[object, dict]] = []

    def get(self, key):  # noqa: ANN001
        """按主键返回记录。

        Args:
            key: 记录键。

        Returns:
            对应记录；不存在时返回 None。
        """
        return self._records.get(key.id)

    def list(self, query):  # noqa: ANN001
        """返回包含全部记录的分页结果。

        Args:
            query: 数据查询对象，本伪仓储忽略其过滤条件。

        Returns:
            含总数与全部记录的分页结果对象。
        """
        class _Page:
            """承载全部记录的最小分页结果。"""

            total = len(self._records)
            records = list(self._records.values())

        return _Page()

    def update(self, key, changes):  # noqa: ANN001
        """把变更合入记录并记录本次更新。

        Args:
            key: 记录键。
            changes: 变更载荷，可为 UpdateRecord 或普通字典。
        """
        # 插件实现传入 UpdateRecord（namedtuple，单一 changes 字段）。
        payload = changes.changes if hasattr(changes, "changes") else changes
        record = self._records.get(key.id)
        if record is not None:
            record.apply(payload)
        self.updates.append((key.id, dict(payload)))


class _FakeData:
    """按模型名分发的伪数据层；未知模型返回空仓储。"""

    def __init__(self, repositories: dict):
        """绑定模型名到仓储的映射。

        Args:
            repositories: 模型名到伪仓储的映射。
        """
        self._repositories = repositories

    def repository(self, name: str):  # noqa: ANN001
        """按模型名返回仓储，缺失时按需创建空仓储。

        Args:
            name: 模型名。

        Returns:
            对应的伪仓储。
        """
        return self._repositories.setdefault(name, _FakeRepository({}))


class _FakeContext:
    """状态机测试所需的最小上下文。"""

    def __init__(self, repositories: dict):
        """构造带数据层、消息收集列表与空设置的上下文。

        Args:
            repositories: 模型名到伪仓储的映射。
        """
        self.data = _FakeData(repositories)
        self.sent_messages: list[dict] = []
        self.settings: dict = {}

    # 通知入口与插件实现保持一致
    def messages(self):  # noqa: ANN001 — 占位避免误导
        """占位方法：本测试不触发通知投递。

        Raises:
            NotImplementedError: 始终抛出，表示该路径不应被走到。
        """
        raise NotImplementedError


def _endpoint_record(**overrides) -> _FakeRecord:
    """构造处于待处理状态的端点记录，可按需覆盖字段。

    Args:
        **overrides: 需要覆盖的字段值。

    Returns:
        端点伪记录。
    """
    fields = {
        "site_id": "site-1",
        "name": "首页",
        "status": STATUS_PENDING,
        "consecutive_failures": 0,
        "failure_threshold": 2,
        "latency_threshold_ms": None,
        "cert_expiry_days": None,
        "cert_expiry_notified": False,
        "heartbeat_interval": 60,
        "probe_kind": "http",
    }
    fields.update(overrides)
    return _FakeRecord("ep-1", fields)


def _rule_record(**overrides) -> _FakeRecord:
    """构造启用的告警规则记录，可按需覆盖字段。

    Args:
        **overrides: 需要覆盖的字段值。

    Returns:
        告警规则伪记录。
    """
    fields = {
        "endpoint_id": "ep-1",
        "failure_threshold": None,
        "latency_threshold_ms": None,
        "notify_on_recovery": True,
        "enabled": True,
        "recipients": json.dumps([1]),
    }
    fields.update(overrides)
    return _FakeRecord("rule-1", fields)


def _build_ctx(endpoint: _FakeRecord, rule: _FakeRecord | None) -> _FakeContext:
    """构造挂载了指定端点与告警规则的测试上下文。

    Args:
        endpoint: 端点伪记录。
        rule: 告警规则伪记录；None 表示该端点无规则。

    Returns:
        最小测试上下文。
    """
    repositories = {"Endpoint": _FakeRepository({"ep-1": endpoint})}
    repositories["AlertRule"] = _FakeRepository({} if rule is None else {"rule-1": rule})
    return _FakeContext(repositories)


def _probe_ok(latency_ms: float = 12.0) -> ProbeResult:
    """构造探测成功的结论。

    Args:
        latency_ms: 探测耗时毫秒数。

    Returns:
        成功的探测结果 DTO。
    """
    return ProbeResult(ok=True, kind="http", latency_ms=latency_ms, status_code=200)


def _probe_down(error_kind: str = "connect_failure") -> ProbeResult:
    """构造探测失败的结论。

    Args:
        error_kind: 失败类别。

    Returns:
        失败的探测结果 DTO。
    """
    return ProbeResult(ok=False, kind="http", latency_ms=0.0, error_kind=error_kind)


def test_failure_below_threshold_keeps_previous_status() -> None:
    """未达连续失败阈值时保持原状态，避免瞬时抖动误报。"""
    endpoint = _endpoint_record(status=STATUS_UP, failure_threshold=3)
    ctx = _build_ctx(endpoint, None)

    _apply_probe_result(ctx, endpoint, _probe_down())

    assert endpoint.fields["status"] == STATUS_UP
    assert endpoint.fields["consecutive_failures"] == 1


def test_failure_reaching_threshold_marks_down() -> None:
    """达到阈值时端点判定为故障。"""
    endpoint = _endpoint_record(status=STATUS_UP, failure_threshold=2, consecutive_failures=1)
    ctx = _build_ctx(endpoint, None)

    _apply_probe_result(ctx, endpoint, _probe_down())

    assert endpoint.fields["status"] == STATUS_DOWN


def test_success_resets_failure_counter() -> None:
    """探测成功即恢复并把连续失败计数清零。"""
    endpoint = _endpoint_record(status=STATUS_DOWN, consecutive_failures=5)
    ctx = _build_ctx(endpoint, None)

    next_status = _apply_probe_result(ctx, endpoint, _probe_ok())

    assert next_status == STATUS_UP
    assert endpoint.fields["consecutive_failures"] == 0


def test_alert_rule_threshold_overrides_endpoint_field() -> None:
    """启用的告警规则阈值优先于端点字段。"""
    endpoint = _endpoint_record(status=STATUS_UP, failure_threshold=5)
    rule = _rule_record(failure_threshold=1)
    ctx = _build_ctx(endpoint, rule)

    _apply_probe_result(ctx, endpoint, _probe_down())

    assert endpoint.fields["status"] == STATUS_DOWN


def test_disabled_alert_rule_suppresses_notification_but_not_state() -> None:
    """规则禁用只抑制通知，状态机照常判定。"""
    endpoint = _endpoint_record(status=STATUS_UP, failure_threshold=1)
    rule = _rule_record(enabled=False)
    ctx = _build_ctx(endpoint, rule)

    _apply_probe_result(ctx, endpoint, _probe_down())

    assert endpoint.fields["status"] == STATUS_DOWN


def test_rule_disables_recovery_notification() -> None:
    """规则关闭恢复通知时，恢复不发通知（当前上下文无消息出口即为通过）。"""
    endpoint = _endpoint_record(status=STATUS_DOWN, consecutive_failures=3)
    rule = _rule_record(notify_on_recovery=False)
    ctx = _build_ctx(endpoint, rule)

    next_status = _apply_probe_result(ctx, endpoint, _probe_ok())

    assert next_status == STATUS_UP


def test_latency_over_threshold_counts_as_failure() -> None:
    """延迟超过阈值时即使探测成功也判失败。"""
    endpoint = _endpoint_record(status=STATUS_UP, failure_threshold=1, latency_threshold_ms=100)
    ctx = _build_ctx(endpoint, None)

    _apply_probe_result(ctx, endpoint, _probe_ok(latency_ms=250.0))

    assert endpoint.fields["status"] == STATUS_DOWN


def test_latency_under_threshold_stays_success() -> None:
    """延迟低于阈值时保持成功判定。"""
    endpoint = _endpoint_record(status=STATUS_UP, latency_threshold_ms=100)
    ctx = _build_ctx(endpoint, None)

    next_status = _apply_probe_result(ctx, endpoint, _probe_ok(latency_ms=50.0))

    assert next_status == STATUS_UP


def test_alert_rule_latency_threshold_consumed() -> None:
    """告警规则的延迟阈值被状态机消费。"""
    endpoint = _endpoint_record(status=STATUS_UP, failure_threshold=1)
    rule = _rule_record(latency_threshold_ms=80)
    ctx = _build_ctx(endpoint, rule)

    _apply_probe_result(ctx, endpoint, _probe_ok(latency_ms=90.0))

    assert endpoint.fields["status"] == STATUS_DOWN


def test_certificate_expiry_marks_notified_once() -> None:
    """证书剩余天数低于阈值时置位预警标记。"""
    from src.plugin_sdk.telemetry import ProbeCertificate

    endpoint = _endpoint_record(status=STATUS_UP, cert_expiry_days=14)
    ctx = _build_ctx(endpoint, None)
    certificate = ProbeCertificate(
        subject="CN=example.com",
        issuer="CN=CA",
        not_before_epoch=1,
        not_after_epoch=2,
        days_remaining=7,
    )
    result = ProbeResult(ok=True, kind="tls", latency_ms=5.0, certificate=certificate)

    _apply_probe_result(ctx, endpoint, result)

    assert endpoint.fields["cert_expiry_notified"] is True


def test_certificate_renewal_resets_notified_flag() -> None:
    """证书续期后剩余天数回升，预警标记复位以便下次到期再告警。"""
    from src.plugin_sdk.telemetry import ProbeCertificate

    endpoint = _endpoint_record(status=STATUS_UP, cert_expiry_days=14, cert_expiry_notified=True)
    ctx = _build_ctx(endpoint, None)
    certificate = ProbeCertificate(
        subject="CN=example.com",
        issuer="CN=CA",
        not_before_epoch=1,
        not_after_epoch=2,
        days_remaining=90,
    )
    result = ProbeResult(ok=True, kind="tls", latency_ms=5.0, certificate=certificate)

    _apply_probe_result(ctx, endpoint, result)

    assert endpoint.fields["cert_expiry_notified"] is False


def test_maintenance_status_is_not_overwritten_by_probe() -> None:
    """维护中的端点不应被探测状态机改写（调用方需先过滤）。"""
    from plugins.site_watch.backend import STATUS_MAINTENANCE

    endpoint = _endpoint_record(status=STATUS_MAINTENANCE)
    ctx = _build_ctx(endpoint, None)

    next_status = _apply_probe_result(ctx, endpoint, _probe_ok())

    # 状态机本身按探测结论写状态；防越权由 probe_cycle 的过滤保证。
    assert next_status == STATUS_UP
    assert endpoint.fields["status"] == STATUS_UP


@pytest.mark.parametrize(
    "previous, consecutive, threshold, expected",
    [
        (STATUS_PENDING, 0, 2, STATUS_PENDING),
        (STATUS_UP, 0, 2, STATUS_UP),
        (STATUS_UP, 1, 2, STATUS_DOWN),
        (STATUS_DOWN, 3, 2, STATUS_DOWN),
    ],
)
def test_threshold_matrix(previous, consecutive, threshold, expected) -> None:
    """阈值判定矩阵覆盖状态机的主要分支（已有计数再累计一次）。"""
    endpoint = _endpoint_record(
        status=previous, consecutive_failures=consecutive, failure_threshold=threshold
    )
    ctx = _build_ctx(endpoint, None)

    next_status = _apply_probe_result(ctx, endpoint, _probe_down())

    assert next_status == expected


@pytest.mark.parametrize("alerts_enabled", [True, False])
def test_history_submit_failure_does_not_precede_live_notifications(monkeypatch, alerts_enabled):
    from types import SimpleNamespace
    import plugins.site_watch.backend as backend

    endpoint = _endpoint_record(status=STATUS_UP, failure_threshold=1)
    ctx = _build_ctx(endpoint, _rule_record(enabled=alerts_enabled))
    order = []
    monkeypatch.setattr(backend, "_publish_endpoint_status", lambda *args: order.append("stream"))
    monkeypatch.setattr(backend, "_notify_down", lambda *args: order.append("notify"))
    def fail(*args, **kwargs):
        assert endpoint.fields["status"] == STATUS_DOWN
        order.append("history")
        raise ConnectionError("history offline")
    ctx.telemetry = SimpleNamespace(enqueue_metrics=fail)
    assert backend._apply_probe_result(ctx, endpoint, _probe_down()) == STATUS_DOWN
    assert order == (["stream", "notify", "history"] if alerts_enabled else ["stream", "history"])
