"""全链路诊断引擎、低频基础设施采样与分级并发准入（含防饥饿）回归测试。"""
from __future__ import annotations

import asyncio
import json
import os
import time
from pathlib import Path
from unittest.mock import patch

import pytest

from src.apps.core.contracts.modules import ModuleManifest, PermissionRequirement, RouteSpec
from src.apps.performance.diagnostics import (
    DiagnosticsConfig,
    DiagnosticsEngine,
    RequestTimingTrace,
    sanitize_diag_path,
)
from src.apps.performance.http_admission import HttpAdmission
from src.apps.performance.infra_sampler import collect_infra_snapshot, sample_postgresql, sample_redis
from src.apps.performance.route_classification import RouteAdmissionClassifier


def _read_jsonl(log_dir: Path) -> list[dict]:
    records: list[dict] = []
    for path in sorted(log_dir.glob("*.jsonl")):
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                records.append(json.loads(line))
    return records


def test_diagnostics_summary_anomaly_window_and_sanitization(tmp_path):
    cfg = DiagnosticsConfig(
        enabled=True,
        log_dir=str(tmp_path),
        summary_interval_seconds=60.0,
        anomaly_window_seconds=30.0,
        queue_warn_ms=500.0,
        slow_request_ms=1000.0,
        fault_cooldown_seconds=5.0,
    )
    engine = DiagnosticsEngine(cfg)

    # 正常样本进入 30s 环缓冲，查询串与敏感票据必须被剥离/脱敏。
    normal = RequestTimingTrace(
        request_id="req-normal-1",
        method="GET",
        path="/api/s3/storage/object/super-secret-ticket?token=secret123&password=abc",
        lane="standard",
        asgi_queue_ms=5.0,
        asgi_exec_ms=42.0,
        django_auth_ms=3.5,
        django_db_ms=12.2,
        django_db_queries=2,
        sandbox_wait_ms=1.1,
        sandbox_exec_ms=18.4,
        sandbox_calls=1,
        status_code=200,
    )
    engine.record_http_trace(normal)

    # 慢请求触发异常，应当刷出前 30s 上下文与 incident start。
    slow = RequestTimingTrace(
        request_id="req-slow-1",
        method="GET",
        path="/api/plugins/demo/heavy?secret=xyz",
        lane="heavy",
        asgi_queue_ms=620.0,
        asgi_exec_ms=1150.0,
        status_code=200,
    )
    engine.record_http_trace(slow)

    # SSE 长连接单独记录，不计入慢请求
    engine.record_stream_event(kind="sse", phase="connect", path="/api/events?ws_ticket=abc", request_id="sse-1")
    engine.record_stream_event(kind="sse", phase="first_byte", path="/api/events?ws_ticket=abc", request_id="sse-1", duration_ms=15.0)
    engine.record_stream_event(kind="sse", phase="disconnect", path="/api/events?ws_ticket=abc", request_id="sse-1", duration_ms=600000.0)

    # 事件循环停顿记录
    engine.record_loop_lag(350.0, pid=os.getpid(), thread_id=1)

    engine.drain_sync(flush_summary=True)
    records = _read_jsonl(tmp_path)
    raw_text = "\n".join(json.dumps(r) for r in records)

    assert "secret123" not in raw_text
    assert "password=abc" not in raw_text
    assert "super-secret-ticket" not in raw_text
    assert "ws_ticket=abc" not in raw_text
    assert any(r["type"] == "window_sample" and r["window"] == "pre" and r["request_id"] == "req-normal-1" for r in records)
    assert any(r["type"] == "incident" and r["state"] == "start" and r["fault_kind"] == "http" for r in records)
    assert any(r["type"] == "incident" and r["state"] == "start" and r["fault_kind"] == "loop_lag" for r in records)
    summaries = [r for r in records if r["type"] == "summary"]
    assert len(summaries) == 1
    summary = summaries[0]
    assert summary["lanes"]["standard"]["count"] == 1
    assert summary["lanes"]["heavy"]["count"] == 1
    assert summary["streams"]["sse"]["connects"] == 1
    assert summary["streams"]["sse"]["disconnects"] == 1
    assert summary["loop_lag"]["max_ms"] >= 350.0


def test_diagnostics_queue_overflow_and_disk_failure_never_break_requests(tmp_path):
    cfg = DiagnosticsConfig(enabled=True, log_dir=str(tmp_path), queue_size=2)
    engine = DiagnosticsEngine(cfg)

    # 填满有界队列并触发丢弃计数（不启动写线程，验证非阻塞丢弃）
    for idx in range(10):
        engine.record_http_trace(
            RequestTimingTrace(request_id=f"r-{idx}", method="GET", path="/api/ping", lane="base", status_code=200)
        )
    assert engine.dropped_samples == 8

    # 模拟磁盘写满（ENOSPC）时写盘失败不抛异常并记录缺失区间
    with patch("builtins.open", side_effect=OSError(28, "No space left on device")):
        engine.drain_sync(flush_summary=True)
    assert engine._writer.write_errors >= 1

    # 磁盘恢复后写入成功并带出 missing_intervals
    engine.record_http_trace(RequestTimingTrace(request_id="after", method="GET", path="/api/ping", lane="base", status_code=200))
    engine.drain_sync(flush_summary=True)
    records = _read_jsonl(tmp_path)
    assert any(r["type"] == "summary" and r["missing_intervals"] for r in records)


def test_diagnostics_disabled_is_noop(tmp_path):
    engine = DiagnosticsEngine(DiagnosticsConfig(enabled=False, log_dir=str(tmp_path)))
    engine.record_http_trace(RequestTimingTrace(request_id="x", method="GET", path="/api/a", status_code=500))
    engine.drain_sync(flush_summary=False)
    assert list(tmp_path.glob("*.jsonl")) == []
    assert sanitize_diag_path("/api/x?token=1") == "/api/x"


def test_infra_sampler_marks_unavailable_dependencies_unknown():
    with patch("src.util.redis_client.get_redis_client", side_effect=RuntimeError("redis down")):
        redis_snap = sample_redis()
    assert redis_snap["status"] == "unknown"
    pg_snap = sample_postgresql()
    # SQLite 测试环境下必须标为 unknown 而不是报错
    assert pg_snap["status"] in {"unknown", "ok"}
    full = collect_infra_snapshot()
    assert set(full.keys()) == {"postgresql", "redis", "host"}


def test_route_classification_uses_manifest_and_plugin_declarations():
    manifest = ModuleManifest(
        module_id="core_demo",
        label="Demo",
        routes=(
            RouteSpec("auth", "api/auth/", admission_class="base"),
            RouteSpec("report", "api/reports/heavy", methods=("GET",), admission_class="heavy"),
        ),
    )
    classifier = RouteAdmissionClassifier(manifests=(manifest,))
    assert classifier.classify("GET", "/api/auth/status") == "base"
    assert classifier.classify("POST", "/api/auth/login") == "write"
    assert classifier.classify("GET", "/api/reports/heavy") == "heavy"
    assert classifier.classify("GET", "/api/other/list") == "standard"
    assert classifier.classify("GET", "/api/plugins/demo/static/app.js") == "plugin_static"


async def _run_http(app, method="GET", path="/api/std"):
    messages = []

    async def receive():
        return {"type": "http.request", "body": b""}

    async def send(msg):
        messages.append(msg)

    await app({"type": "http", "method": method, "path": path, "headers": []}, receive, send)
    return messages


async def test_tiered_admission_reserves_base_slots_and_bounds_static():
    entered = asyncio.Event()
    release = asyncio.Event()
    static_entered = asyncio.Event()
    static_release = asyncio.Event()

    async def app(scope, receive, send):
        if scope["path"] == "/api/heavy":
            entered.set()
            await release.wait()
        elif scope["path"].startswith("/api/plugins/p/static/"):
            static_entered.set()
            await static_release.wait()
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    def classify(method, path):
        if path.startswith("/api/plugins/p/static/"):
            return "plugin_static"
        if method != "GET":
            return "write"
        if path == "/api/base":
            return "base"
        if path == "/api/heavy":
            return "heavy"
        return "standard"

    # 总读槽位=2：1 个 base 保留 + 1 个共享槽位；heavy 上限=1；plugin_static 上限=1，排队=0
    gate = HttpAdmission(
        app,
        read_slots=2,
        write_slots=1,
        pending=0,
        timeout=1.0,
        base_reserved_slots=1,
        heavy_slots=1,
        plugin_static_slots=1,
        classifier=classify,
    )

    heavy_task = asyncio.create_task(_run_http(gate, "GET", "/api/heavy"))
    await entered.wait()

    # 共享读槽位被 heavy 占满，但 base 仍可通过保留名额立即成功
    base_res = await _run_http(gate, "GET", "/api/base")
    assert base_res[0]["status"] == 200

    # 普通读共享槽位已满且 pending=0 -> 503
    std_res = await _run_http(gate, "GET", "/api/std")
    assert std_res[0]["status"] == 503

    # 插件静态资源独立有界并发：第 1 个占满，第 2 个立即 503
    st1 = asyncio.create_task(_run_http(gate, "GET", "/api/plugins/p/static/a.js"))
    await static_entered.wait()
    st2 = await _run_http(gate, "GET", "/api/plugins/p/static/b.js")
    assert st2[0]["status"] == 503

    release.set()
    static_release.set()
    assert (await heavy_task)[0]["status"] == 200
    assert (await st1)[0]["status"] == 200


async def test_heavy_queries_do_not_starve_under_continuous_standard_traffic():
    order: list[str] = []
    gates: dict[str, asyncio.Event] = {}

    async def app(scope, receive, send):
        tag = scope["path"].rsplit("/", 1)[-1]
        order.append(tag)
        ev = gates.get(tag)
        if ev is not None:
            await ev.wait()
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    def classify(method, path):
        if "/heavy/" in path:
            return "heavy"
        return "standard"

    # 共享读槽位=1，每连续放行 2 个 standard 后必须优先调度排队中的 heavy
    gate = HttpAdmission(
        app,
        read_slots=1,
        write_slots=1,
        pending=16,
        timeout=2.0,
        base_reserved_slots=0,
        heavy_slots=1,
        heavy_fair_interval=2,
        classifier=classify,
    )
    gates["s0"] = asyncio.Event()
    gates["s1"] = asyncio.Event()
    gates["s2"] = asyncio.Event()

    t_s0 = asyncio.create_task(_run_http(gate, "GET", "/api/std/s0"))
    await asyncio.sleep(0)
    # 排入 1 个 heavy 和 3 个 standard
    t_h1 = asyncio.create_task(_run_http(gate, "GET", "/api/heavy/h1"))
    t_s1 = asyncio.create_task(_run_http(gate, "GET", "/api/std/s1"))
    t_s2 = asyncio.create_task(_run_http(gate, "GET", "/api/std/s2"))
    t_s3 = asyncio.create_task(_run_http(gate, "GET", "/api/std/s3"))
    await asyncio.sleep(0)

    # 释放 s0 -> consecutive_non_heavy 已经=1，放行 s1 (变为2) -> 下一次释放必须先放行 h1 而非 s2/s3！
    gates["s0"].set()
    await asyncio.sleep(0.01)
    gates["s1"].set()
    await asyncio.sleep(0.01)
    gates["s2"].set()

    results = await asyncio.gather(t_s0, t_h1, t_s1, t_s2, t_s3)
    assert all(r[0]["status"] == 200 for r in results)
    assert order.index("h1") < order.index("s2")
