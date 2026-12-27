"""外部审批后端健康巡检测试。"""
from __future__ import annotations

import pytest
from django.core.cache import cache

from src.apps.core.guard.approval.backend import BackendHandle, BackendStatus
from src.apps.core.guard.registry import GuardBackendRegistration, build_registry
from src.apps.core.guard.services.backend_health import (
    _health_key,
    backend_available,
    open_backend,
    read_health,
    record_failure,
    record_success,
    sweep_backend_health,
)

pytestmark = pytest.mark.django_db


class _FakeBackend:
    """可配置成功/失败的审批后端。"""

    backend_id = "fake"

    def __init__(self, *, fail: bool = False) -> None:
        """初始化失败开关与 open 调用计数。"""
        self.fail = fail
        self.open_calls = 0

    def open(self, req) -> BackendHandle:
        """打开外部单。"""
        self.open_calls += 1
        if self.fail:
            raise RuntimeError("backend down")
        return BackendHandle(
            backend_id=self.backend_id,
            request_id=req.request_id,
            external_ref="ext-1",
        )

    def cancel(self, handle: BackendHandle, reason: str) -> None:
        """取消外部单。"""
        return None

    def status(self, handle: BackendHandle) -> BackendStatus:
        """查询外部单；失败模式抛错。"""
        if self.fail:
            raise RuntimeError("backend down")
        return BackendStatus(status="pending", external_ref=handle.external_ref)


def _registry(backend: _FakeBackend):
    """构造只含 fake 后端的注册表。"""
    return build_registry(
        kinds=(),
        backends=(
            GuardBackendRegistration(
                backend_id="fake",
                owner="test",
                factory=lambda: backend,
            ),
        ),
    )


def _request(*, backend_id: str = "fake") -> object:
    """创建一条外部后端在途审批。"""
    from src.apps.core.guard.models import GuardRequest

    return GuardRequest.objects.create(
        kind_id="test.kind",
        requester_kind="user",
        requester_user_id=1,
        risk=2,
        payload={},
        payload_hash="a" * 64,
        policy_snapshot={},
        status="pending",
        summary="fake",
        idempotency_key="fake-request-1",
        backend_id=backend_id,
    )


def test_open_backend_success_and_failure() -> None:
    """成功返回句柄；失败记录健康并返回 None。"""
    cache.delete(_health_key("fake"))
    ok = _FakeBackend()
    handle = open_backend(
        "fake",
        request_id="r-1",
        kind_id="test.kind",
        risk=2,
        summary="s",
        scope_kind="system",
        scope_id="test",
        policy_snapshot={},
        registry=_registry(ok),
    )
    assert handle is not None
    assert handle.external_ref == "ext-1"
    assert ok.open_calls == 1

    bad = _FakeBackend(fail=True)
    assert open_backend(
        "fake",
        request_id="r-2",
        kind_id="test.kind",
        risk=2,
        summary="s",
        scope_kind="system",
        scope_id="test",
        policy_snapshot={},
        registry=_registry(bad),
    ) is None
    assert read_health("fake").failures == 1
    assert backend_available("fake") is True


def test_three_failures_mark_backend_unavailable_and_error_requests() -> None:
    """连续三次对账失败后，在途请求转 errored 并写终态 outbox。"""
    from src.apps.core.guard.models import GuardOutbox

    cache.delete(_health_key("fake"))
    request = _request()
    backend = _FakeBackend(fail=True)
    registry = _registry(backend)
    assert record_failure("fake") is False
    assert record_failure("fake") is False

    result = sweep_backend_health(registry, limit=10)

    request.refresh_from_db()
    assert backend_available("fake") is False
    assert result["unavailable"] == 1
    assert result["errored"] == 1
    assert request.status == "errored"
    assert request.invalidation_reason == "backend_unavailable:fake"
    assert GuardOutbox.objects.filter(
        guard_id=str(request.id),
        action="terminal",
    ).exists()


def test_success_resets_failure_counter() -> None:
    """一次成功对账清零连续失败计数。"""
    cache.delete(_health_key("fake"))
    record_failure("fake")
    record_success("fake")
    assert backend_available("fake") is True


def test_already_unavailable_backend_still_converges_changes_requested() -> None:
    """后端已标记不可用时，巡检仍应收敛 changes_requested 在途单。"""
    cache.delete(_health_key("fake"))
    for _ in range(3):
        record_failure("fake")
    assert backend_available("fake") is False
    request = _request()
    from src.apps.core.guard.models import GuardRequest

    GuardRequest.objects.filter(id=request.id).update(status="changes_requested")

    result = sweep_backend_health(_registry(_FakeBackend(fail=True)), limit=10)

    request.refresh_from_db()
    assert result["errored"] == 1
    assert request.status == "errored"
