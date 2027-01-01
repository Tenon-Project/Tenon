#!/usr/bin/env python3
"""Tenon 复测期专用多客户端对照探测与受控压测脚本（仅在复测期间手动运行，不常驻）。

按方案实现：
- 独立对照客户端低频访问：静态首页、已登录普通业务接口、待测业务/插件接口；
- 实时执行停止条件：对照普通接口连续 2 次 > 1000ms、任一次 > 3000ms 或超时、
  或出现 5xx 服务端错误时立即停止施压并保留现场记录；
- 输出结构化验收指标：卡顿次数、最长持续时间、超时率、P50/P95/max、拒绝率 (503) 与恢复用时；
- 绝不在日志或输出中打印任何凭证、Authorization 头、查询参数或响应正文。
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any


@dataclass
class ProbeSample:
    ts: float
    kind: str  # "static" | "control_api" | "target_api"
    status: int
    latency_ms: float
    timed_out: bool = False
    request_id: str = ""
    error: str = ""


@dataclass
class ProbeSummary:
    started_at: float
    stopped_at: float = 0.0
    stop_reason: str = "completed"
    samples: list[ProbeSample] = field(default_factory=list)
    stall_events: list[dict[str, float]] = field(default_factory=list)


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = max(0, min(len(ordered) - 1, int(round((pct / 100.0) * (len(ordered) - 1)))))
    return round(ordered[idx], 2)


def _probe_once(url: str, *, token: str = "", timeout: float = 4.0) -> tuple[int, float, bool, str, str]:
    headers = {"Accept": "application/json, text/html"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers, method="GET")
    started = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read(2 * 1024 * 1024)
            if token:
                data = json.loads(raw)
                if not isinstance(data, dict) or data.get("status") != 1:
                    return 0, (time.monotonic() - started) * 1000, False, "", "invalid_response"
            elapsed_ms = (time.monotonic() - started) * 1000.0
            req_id = str(resp.headers.get("X-Request-ID") or "")
            return int(resp.status), elapsed_ms, False, req_id, ""
    except urllib.error.HTTPError as exc:
        elapsed_ms = (time.monotonic() - started) * 1000.0
        req_id = str(exc.headers.get("X-Request-ID") or "") if exc.headers else ""
        return int(exc.code), elapsed_ms, False, req_id, f"http_{exc.code}"
    except TimeoutError:
        elapsed_ms = (time.monotonic() - started) * 1000.0
        return 0, elapsed_ms, True, "", "timeout"
    except Exception as exc:
        elapsed_ms = (time.monotonic() - started) * 1000.0
        timed_out = "timed out" in str(exc).lower()
        return 0, elapsed_ms, timed_out, "", type(exc).__name__


def run_controlled_probe(
    *,
    base_url: str,
    token: str,
    control_path: str,
    target_path: str,
    static_path: str,
    duration_seconds: float,
    interval_seconds: float,
    timeout_seconds: float,
    consecutive_slow_limit: int = 2,
    slow_threshold_ms: float = 1000.0,
    hard_threshold_ms: float = 3000.0,
) -> dict[str, Any]:
    if not token.strip():
        raise ValueError("缺少探测凭证")
    base = base_url.rstrip("/")
    summary = ProbeSummary(started_at=time.time())
    consecutive_slow = 0
    current_stall_start: float | None = None
    deadline = time.monotonic() + max(1.0, duration_seconds)

    targets: list[tuple[str, str, bool]] = [
        ("static", f"{base}/{static_path.lstrip('/')}", False),
        ("control_api", f"{base}/{control_path.lstrip('/')}", True),
    ]
    if target_path:
        targets.append(("target_api", f"{base}/{target_path.lstrip('/')}", True))

    while time.monotonic() < deadline:
        round_started = time.monotonic()
        should_stop = False

        for kind, url, use_auth in targets:
            status, latency_ms, timed_out, req_id, err = _probe_once(
                url,
                token=token if use_auth else "",
                timeout=timeout_seconds,
            )
            now = time.time()
            summary.samples.append(
                ProbeSample(
                    ts=round(now, 3),
                    kind=kind,
                    status=status,
                    latency_ms=round(latency_ms, 2),
                    timed_out=timed_out,
                    request_id=req_id,
                    error=err,
                )
            )

            if not 200 <= status < 300 or timed_out:
                summary.stop_reason = f"{kind}_failed:{status}:{err}"
                if current_stall_start is None:
                    current_stall_start = now - latency_ms / 1000
                should_stop = True
                break
            if kind == "control_api":
                is_stall = timed_out or latency_ms >= slow_threshold_ms or status >= 500
                if is_stall and current_stall_start is None:
                    current_stall_start = now - latency_ms / 1000
                elif not is_stall and current_stall_start is not None:
                    summary.stall_events.append({
                        "start": round(current_stall_start, 3),
                        "end": round(now, 3),
                        "duration_s": round(now - current_stall_start, 2),
                    })
                    current_stall_start = None

                if timed_out or latency_ms >= hard_threshold_ms:
                    summary.stop_reason = f"control_api_hard_threshold:{latency_ms:.1f}ms"
                    should_stop = True
                    break
                if status >= 500:
                    summary.stop_reason = f"control_api_server_error:{status}"
                    should_stop = True
                    break
                if latency_ms >= slow_threshold_ms:
                    consecutive_slow += 1
                    if consecutive_slow >= consecutive_slow_limit:
                        summary.stop_reason = f"control_api_consecutive_slow:{consecutive_slow}"
                        should_stop = True
                        break
                else:
                    consecutive_slow = 0

        if should_stop:
            break
        sleep_left = interval_seconds - (time.monotonic() - round_started)
        if sleep_left > 0:
            time.sleep(min(sleep_left, max(0.0, deadline - time.monotonic())))

    summary.stopped_at = time.time()
    if current_stall_start is not None:
        summary.stall_events.append({
            "start": round(current_stall_start, 3),
            "end": round(summary.stopped_at, 3),
            "duration_s": round(summary.stopped_at - current_stall_start, 2),
        })

    by_kind: dict[str, Any] = {}
    for kind in ("static", "control_api", "target_api"):
        group = [s for s in summary.samples if s.kind == kind]
        if not group:
            continue
        latencies = [s.latency_ms for s in group]
        total = len(group)
        timeouts = sum(1 for s in group if s.timed_out)
        rejected = sum(1 for s in group if s.status == 503)
        errors_5xx = sum(1 for s in group if s.status >= 500)
        by_kind[kind] = {
            "count": total,
            "p50_ms": _percentile(latencies, 50),
            "p95_ms": _percentile(latencies, 95),
            "max_ms": round(max(latencies), 2),
            "timeout_rate": round(timeouts / total, 4),
            "reject_503_rate": round(rejected / total, 4),
            "error_5xx_count": errors_5xx,
        }

    return {
        "started_at": round(summary.started_at, 3),
        "stopped_at": round(summary.stopped_at, 3),
        "elapsed_s": round(summary.stopped_at - summary.started_at, 2),
        "stop_reason": summary.stop_reason,
        "recovered": current_stall_start is None,
        "stall_count": len(summary.stall_events),
        "max_stall_duration_s": max((e["duration_s"] for e in summary.stall_events), default=0.0),
        "stall_events": summary.stall_events,
        "metrics_by_kind": by_kind,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Tenon 复测期受控对照探测脚本")
    parser.add_argument("--base-url", required=True, help="面板基址，如 https://panel.example.com")
    parser.add_argument("--token-env", default="TENON_PROBE_ACCESS_TOKEN", help="存放 Bearer JWT 的环境变量名（不通过命令行传明文）")
    parser.add_argument("--static-path", default="/", help="静态首页探测路径")
    parser.add_argument("--control-path", default="/api/users/me", help="普通已登录业务对照接口路径")
    parser.add_argument("--target-path", default="", help="可选待测业务或插件接口路径")
    parser.add_argument("--duration", type=float, default=120.0, help="探测总时长（秒）")
    parser.add_argument("--interval", type=float, default=2.0, help="每轮探测间隔（秒）")
    parser.add_argument("--timeout", type=float, default=4.0, help="单次请求超时（秒）")
    args = parser.parse_args()

    token = os.getenv(args.token_env, "").strip()
    report = run_controlled_probe(
        base_url=args.base_url,
        token=token,
        control_path=args.control_path,
        target_path=args.target_path,
        static_path=args.static_path,
        duration_seconds=args.duration,
        interval_seconds=args.interval,
        timeout_seconds=args.timeout,
    )
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report["stop_reason"] == "completed" else 2


if __name__ == "__main__":
    raise SystemExit(main())
