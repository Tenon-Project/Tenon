"""针对 MCP 沙箱孤儿容器的清扫测试（P1-11）。

``run_stdio_session`` 的 finally 会按名字 ``docker kill`` 自己的容器，但
执行进程被 ``kill -9``（worker 崩溃 / OOM）时 finally 不会执行，容器由
daemon 保留成孤儿。``sweep_orphan_mcp_containers`` 由调度器周期调用：
按 ``sm-mcp-`` 前缀枚举运行容器，超龄的强制 ``rm -f``，新鲜的（当前会话
可能仍在跑）一律不动。
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone as datetime_timezone
from unittest.mock import patch

from src.apps.agent.services.mcp_sandbox import (
    ORPHAN_CONTAINER_MAX_AGE_SECONDS,
    _SWEEP_MAX_CONTAINERS,
    sweep_orphan_mcp_containers,
)


def _started_at(seconds_ago: float, now: float) -> str:
    """构造 docker inspect 的 StartedAt（ISO8601 UTC）。"""
    moment = datetime.fromtimestamp(now - seconds_ago, tz=datetime_timezone.utc)
    return moment.isoformat().replace("+00:00", "Z")


class _FakeDocker:
    """按序号响应 docker 子进程调用的替身（记录全部 argv）。"""

    def __init__(self, ps_output: str, inspect_output: str, ps_fail: bool = False):
        """初始化替身：配置 ps/inspect 的预置输出与 ps 失败开关。"""
        self.calls: list[list[str]] = []
        self._ps_output = ps_output
        self._inspect_output = inspect_output
        self._ps_fail = ps_fail

    def run(self, argv: list[str], **_kwargs: object):
        """执行 docker 子命令：记录 argv 并按子命令返回预置输出。"""
        self.calls.append(list(argv))
        if argv[1] == "ps":
            rc = 1 if self._ps_fail else 0
            return type("R", (), {"returncode": rc, "stdout": self._ps_output.encode()})()
        if argv[1] == "inspect":
            return type("R", (), {"returncode": 0, "stdout": self._inspect_output.encode()})()
        # 其余分支为 rm -f 强制删除
        return type("R", (), {"returncode": 0, "stdout": b""})()

    def rm_calls(self) -> list[str]:
        """收集所有 rm 调用针对的容器名。"""
        return [argv[3] for argv in self.calls if argv[1] == "rm"]


def _patch_docker(monkeypatch, fake: _FakeDocker) -> None:
    """把 subprocess.run 换成替身，拦截全部 docker 调用。"""
    monkeypatch.setattr("src.apps.agent.services.mcp_sandbox.subprocess.run", fake.run)


def test_sweep_removes_stale_orphans(monkeypatch):
    """超龄的 sm-mcp-* 容器被 rm -f，返回清理数量。"""
    now = 1_800_000_000.0
    fake = _FakeDocker(
        ps_output="sm-mcp-123-100\nsm-mcp-456-200\n",
        inspect_output=(
            f"sm-mcp-123-100\t{_started_at(7200, now)}\n"
            f"sm-mcp-456-200\t{_started_at(7200, now)}\n"
        ),
    )
    _patch_docker(monkeypatch, fake)

    swept = sweep_orphan_mcp_containers(max_age_seconds=600, now=now)

    assert swept == 2
    assert fake.rm_calls() == ["sm-mcp-123-100", "sm-mcp-456-200"]


def test_sweep_keeps_fresh_containers(monkeypatch):
    """新鲜容器（年龄 < 阈值）不动：当前会话可能仍在跑。"""
    now = 1_800_000_000.0
    fake = _FakeDocker(
        ps_output="sm-mcp-123-100\n",
        inspect_output=f"sm-mcp-123-100\t{_started_at(30, now)}\n",
    )
    _patch_docker(monkeypatch, fake)

    swept = sweep_orphan_mcp_containers(max_age_seconds=600, now=now)

    assert swept == 0
    assert fake.rm_calls() == []


def test_sweep_boundary_age_exactly_at_threshold_is_removed(monkeypatch):
    """恰好等于阈值的容器按孤儿清理（``<`` 阈值才保留）。"""
    now = 1_800_000_000.0
    fake = _FakeDocker(
        ps_output="sm-mcp-123-100\n",
        inspect_output=f"sm-mcp-123-100\t{_started_at(ORPHAN_CONTAINER_MAX_AGE_SECONDS, now)}\n",
    )
    _patch_docker(monkeypatch, fake)

    swept = sweep_orphan_mcp_containers(now=now)

    assert swept == 1


def test_sweep_inspects_only_sandbox_prefix(monkeypatch):
    """防御 docker 过滤失效：inspect 返回混入非前缀名时跳过。"""
    now = 1_800_000_000.0
    fake = _FakeDocker(
        ps_output="sm-mcp-123-100\n",
        inspect_output=(
            f"sm-mcp-123-100\t{_started_at(7200, now)}\n"
            f"nginx-proxy\t{_started_at(7200, now)}\n"
        ),
    )
    _patch_docker(monkeypatch, fake)

    swept = sweep_orphan_mcp_containers(now=now)

    assert swept == 1
    assert fake.rm_calls() == ["sm-mcp-123-100"]


def test_sweep_unparseable_started_at_treated_as_orphan(monkeypatch):
    """启动时间字段 StartedAt 无法解析时按孤儿清理（该前缀容器无长期运行合法场景）。"""
    now = 1_800_000_000.0
    fake = _FakeDocker(
        ps_output="sm-mcp-123-100\n",
        inspect_output="sm-mcp-123-100\tnot-a-timestamp\n",
    )
    _patch_docker(monkeypatch, fake)

    swept = sweep_orphan_mcp_containers(now=now)

    assert swept == 1


def test_sweep_docker_unavailable_returns_zero(monkeypatch):
    """当 docker 不可用（ps 失败/超时/OSError）时静默返回 0，不抛给调度轮。"""
    fake = _FakeDocker(ps_output="", inspect_output="", ps_fail=True)
    _patch_docker(monkeypatch, fake)
    assert sweep_orphan_mcp_containers() == 0

    def _boom(argv: list[str], **_kwargs: object):
        """抛 OSError 模拟 docker 二进制缺失。"""
        raise OSError("docker missing")

    monkeypatch.setattr("src.apps.agent.services.mcp_sandbox.subprocess.run", _boom)
    assert sweep_orphan_mcp_containers() == 0


def test_sweep_no_running_containers_returns_zero(monkeypatch):
    """无运行容器时直接返回 0，不发起 inspect。"""
    fake = _FakeDocker(ps_output="", inspect_output="")
    _patch_docker(monkeypatch, fake)

    assert sweep_orphan_mcp_containers() == 0
    assert all(argv[1] != "inspect" for argv in fake.calls)


def test_sweep_caps_inspect_batch(monkeypatch):
    """单轮 inspect 最多处理 _SWEEP_MAX_CONTAINERS 个容器。"""
    now = 1_800_000_000.0
    names = [f"sm-mcp-{i}-{i}" for i in range(_SWEEP_MAX_CONTAINERS + 10)]
    fake = _FakeDocker(
        ps_output="\n".join(names),
        inspect_output="\n".join(
            f"{name}\t{_started_at(7200, now)}" for name in names[:_SWEEP_MAX_CONTAINERS]
        ),
    )
    _patch_docker(monkeypatch, fake)

    swept = sweep_orphan_mcp_containers(now=now)

    inspect_calls = [argv for argv in fake.calls if argv[1] == "inspect"]
    assert len(inspect_calls) == 1
    assert len(inspect_calls[0]) - 4 == _SWEEP_MAX_CONTAINERS  # docker inspect 的 --format 格式参数加 N 个容器名
    assert swept == _SWEEP_MAX_CONTAINERS
