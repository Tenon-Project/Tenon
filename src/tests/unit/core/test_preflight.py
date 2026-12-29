"""启动前外部环境检查（preflight）服务与管理命令测试。"""
from __future__ import annotations

import threading
import time
from io import StringIO
from typing import Any

import pytest
from django.core.management import call_command
from django.core.management.base import CommandError

from src.apps.core.preflight import (
    PREFLIGHT_CRITICAL_CHECKS,
    SKIP_ENVIRONMENT_CHECK_VAR,
    PreflightBlockingError,
    PreflightReport,
    _probe_s3,
    ensure_preflight_passed,
    format_report,
    run_preflight,
)
from src.apps.core.management.commands import check_environment as command_module


def test_s3_probe_accepts_local_storage_mode(settings):
    """未配置 S3 端点时探测视为通过，回落本地对象存储。"""
    settings.S3 = {**settings.S3, "ENDPOINT": ""}

    assert _probe_s3() == (True, "未配置 S3，使用本地对象存储")


def _ok_probe(label: str = "通过"):
    """构造恒通过的假探测函数。"""

    def _probe() -> tuple[bool, str]:
        """恒返回通过结果与给定标签。"""
        return True, label

    return _probe


def _fail_probe(label: str = "失败"):
    """构造恒失败的假探测函数。"""

    def _probe() -> tuple[bool, str]:
        """恒返回失败结果与给定标签。"""
        return False, label

    return _probe


def _fake_probes(**overrides: Any) -> dict:
    """构造四项假探测映射，可按名称覆盖。"""
    probes = {
        "database": _ok_probe("数据库探针通过"),
        "redis": _ok_probe("Redis 探针通过"),
        "tdengine": _ok_probe("TDengine 探针通过"),
        "s3": _ok_probe("对象存储探针通过"),
    }
    probes.update(overrides)
    return probes


class TestRunPreflight:
    """run_preflight 汇总逻辑测试（全部使用假探测，不触发真实网络）。"""

    def test_skip_env_var_returns_skipped_report(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """设置 SKIP_ENVIRONMENT_CHECK（任意值）即跳过，跳过视为通过。"""
        monkeypatch.setenv(SKIP_ENVIRONMENT_CHECK_VAR, "1")
        report = run_preflight(probes=_fake_probes())
        assert report.skipped is True
        assert report.results == ()
        assert report.passed is True

    def test_no_skip_without_env_var(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """未设置跳过变量时执行检查。"""
        monkeypatch.delenv(SKIP_ENVIRONMENT_CHECK_VAR, raising=False)
        report = run_preflight(probes=_fake_probes())
        assert report.skipped is False
        assert len(report.results) == 4

    def test_default_required_includes_criticals(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """必需集合缺省 = settings.PREFLIGHT_REQUIRED_CHECKS ∪ database + redis。"""
        monkeypatch.delenv(SKIP_ENVIRONMENT_CHECK_VAR, raising=False)
        from django.conf import settings

        expected = frozenset(settings.PREFLIGHT_REQUIRED_CHECKS) | PREFLIGHT_CRITICAL_CHECKS
        report = run_preflight(probes=_fake_probes())
        required_names = {r.name for r in report.results if r.required}
        assert required_names == expected

    def test_critical_checks_cannot_be_demoted_by_config(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """database/redis 属 critical：即使配置把 REQUIRED 收窄到只剩 tdengine，
        二者仍保持必需（并集语义，防止用户配置误降级核心依赖）。"""
        monkeypatch.delenv(SKIP_ENVIRONMENT_CHECK_VAR, raising=False)
        from django.conf import settings

        monkeypatch.setattr(settings, "PREFLIGHT_REQUIRED_CHECKS", ("tdengine",), raising=False)
        report = run_preflight(probes=_fake_probes())
        required_names = {r.name for r in report.results if r.required}
        assert required_names == {"tdengine", "database", "redis"}
        assert PREFLIGHT_CRITICAL_CHECKS <= required_names

    def test_unknown_required_name_raises(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """必需集合含未知依赖名时显式抛错（对齐 HEALTH_REQUIRED_CHECKS 的行为）。"""
        monkeypatch.delenv(SKIP_ENVIRONMENT_CHECK_VAR, raising=False)
        with pytest.raises(ValueError, match="未知检查项"):
            run_preflight(
                required=frozenset({"database", "redis", "moonbase"}),
                probes=_fake_probes(),
            )

    def test_blocking_failure_sets_failed_report(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """必需依赖失败 → passed=False 且进入 blocking_failures。"""
        monkeypatch.delenv(SKIP_ENVIRONMENT_CHECK_VAR, raising=False)
        report = run_preflight(
            probes=_fake_probes(redis=_fail_probe("Redis 不可达")),
        )
        blocking = report.blocking_failures
        assert len(blocking) == 1
        assert blocking[0].name == "redis"
        assert blocking[0].detail == "Redis 不可达"
        assert blocking[0].hint
        assert report.passed is False

    def test_optional_failure_does_not_block(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """可选依赖失败仅告警：passed 仍为 True，失败项在 optional_failures。"""
        monkeypatch.delenv(SKIP_ENVIRONMENT_CHECK_VAR, raising=False)
        report = run_preflight(
            probes=_fake_probes(
                tdengine=_fail_probe("TDengine 未启动"),
                s3=_fail_probe("对象存储未启动"),
            ),
        )
        assert report.passed is True
        assert {r.name for r in report.optional_failures} == {"tdengine", "s3"}
        assert report.blocking_failures == ()

    def test_green_report_passes(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """全部通过时报告通过且无失败项。"""
        monkeypatch.delenv(SKIP_ENVIRONMENT_CHECK_VAR, raising=False)
        report = run_preflight(probes=_fake_probes())
        assert report.passed is True
        assert report.blocking_failures == ()
        assert report.optional_failures == ()

    def test_probing_exception_counted_as_failure(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """单项探测抛异常按失败计入（不中断其余项汇总）。"""

        def bad_prober() -> tuple[bool, str]:
            """探测时抛出内部故障异常。"""
            raise RuntimeError("探测内部故障")

        monkeypatch.delenv(SKIP_ENVIRONMENT_CHECK_VAR, raising=False)
        report = run_preflight(probes=_fake_probes(redis=bad_prober))
        assert report.passed is False
        failure = report.blocking_failures[0]
        assert failure.detail.startswith("RuntimeError: 探测内部故障")

    def test_slow_probe_hits_watchdog(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """超看门狗时限的探测按超时失败（这里直接以 9s 下限造成必然超时）。"""
        monkeypatch.delenv(SKIP_ENVIRONMENT_CHECK_VAR, raising=False)
        from src.apps.core import preflight as preflight_module

        monkeypatch.setattr(preflight_module, "PROBE_WATCHDOG_SECONDS", 0.2)

        def slow_prober() -> tuple[bool, str]:
            """睡眠超过看门狗时限后才返回的慢探测。"""
            time.sleep(2)
            return True, "还没醒"

        report = run_preflight(probes=_fake_probes(database=slow_prober))
        assert report.passed is False
        assert "探测超时" in report.blocking_failures[0].detail

    def test_slow_probe_leaves_no_blocking_thread(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """看门狗超时后不得遗留非 daemon 的探测线程：CPython 解释器退出
        会 join 所有非 daemon 线程，挂死的驱动探测会把 fail-fast 拒启
        （check_environment / worker / scheduler 的必需依赖失败路径）拖成
        按驱动自身超时慢慢退出。"""
        monkeypatch.delenv(SKIP_ENVIRONMENT_CHECK_VAR, raising=False)
        from src.apps.core import preflight as preflight_module

        monkeypatch.setattr(preflight_module, "PROBE_WATCHDOG_SECONDS", 0.2)

        def slow_prober() -> tuple[bool, str]:
            """睡眠超过看门狗时限后才返回的慢探测。"""
            time.sleep(2)
            return True, "还没醒"

        start = time.perf_counter()
        report = run_preflight(probes=_fake_probes(database=slow_prober))
        elapsed = time.perf_counter() - start
        assert report.passed is False
        # 看门狗生效：总耗时远小于挂死探测自身时长，且已收集到全部四项结果
        assert elapsed < 1.5
        assert len(report.results) == 4
        time.sleep(0.3)
        lingering = [t for t in threading.enumerate() if t.name.startswith("preflight-") and not t.daemon]
        assert lingering == [], f"存在非 daemon 残留探测线程: {[(t.name, t.daemon) for t in lingering]}"

    def test_detail_truncated(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """失败原因截断到 200 字符，避免驱动长文本刷屏。"""
        monkeypatch.delenv(SKIP_ENVIRONMENT_CHECK_VAR, raising=False)
        long_detail = "字" * 500

        report = run_preflight(probes=_fake_probes(redis=_fail_probe(long_detail)))
        assert len(report.blocking_failures[0].detail) <= 200


class TestEnsurePreflightPassed:
    """ensure_preflight_passed 的阻断/放行语义。"""

    def test_passing_report_returns_report(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """全部通过时直接返回报告对象，不抛异常。"""
        monkeypatch.delenv(SKIP_ENVIRONMENT_CHECK_VAR, raising=False)
        report = ensure_preflight_passed(probes=_fake_probes())
        assert isinstance(report, PreflightReport)
        assert report.passed is True

    def test_blocking_failure_raises_with_report(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """必需依赖失败时抛 PreflightBlockingError，并携带完整报告。"""
        monkeypatch.delenv(SKIP_ENVIRONMENT_CHECK_VAR, raising=False)
        with pytest.raises(PreflightBlockingError) as exc_info:
            ensure_preflight_passed(probes=_fake_probes(redis=_fail_probe("Redis 不可达")))
        assert "redis" in str(exc_info.value)
        assert isinstance(exc_info.value.report, PreflightReport)
        assert len(exc_info.value.report.blocking_failures) == 1

    def test_skip_still_returns_report(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """设置跳过变量时同样返回报告，且标记为已跳过并通过。"""
        monkeypatch.setenv(SKIP_ENVIRONMENT_CHECK_VAR, "1")
        report = ensure_preflight_passed()
        assert report.skipped is True
        assert report.passed is True


class TestFormatReport:
    """报告格式化文本的人读语义。"""

    def test_skipped_report_mentions_skip_var(self) -> None:
        """跳过报告需点名导致跳过的环境变量，便于排障。"""
        report = PreflightReport(results=(), skipped=True, skip_reason=SKIP_ENVIRONMENT_CHECK_VAR)
        text = format_report(report)
        assert SKIP_ENVIRONMENT_CHECK_VAR in text

    def test_passing_report_has_conclusion(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """通过报告需带明确结论行。"""
        monkeypatch.delenv(SKIP_ENVIRONMENT_CHECK_VAR, raising=False)
        report = run_preflight(probes=_fake_probes())
        text = format_report(report)
        assert "结论：通过" in text

    def test_failing_report_lists_hint_and_conclusion(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """失败报告同时列出修复提示、拒启结论与可选依赖告警。"""
        monkeypatch.delenv(SKIP_ENVIRONMENT_CHECK_VAR, raising=False)
        report = run_preflight(
            probes=_fake_probes(
                redis=_fail_probe("Redis 不可达"),
                s3=_fail_probe("对象存储未启动"),
            ),
        )
        text = format_report(report)
        assert "修复提示" in text
        assert "进程不允许启动" in text
        assert "对象存储未启动" in text


class TestCheckEnvironmentCommand:
    """check_environment 管理命令的行为。"""

    def test_passing_command_writes_stdout_and_no_error(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """检查通过时把结论写到标准输出，标准错误保持为空。"""
        from io import StringIO

        monkeypatch.delenv(SKIP_ENVIRONMENT_CHECK_VAR, raising=False)
        monkeypatch.setattr(command_module, "ensure_preflight_passed", lambda *a, **k: run_preflight(probes=_fake_probes()))
        out, err = StringIO(), StringIO()
        call_command("check_environment", stdout=out, stderr=err)
        assert "结论：通过" in out.getvalue()
        assert "✗" not in out.getvalue()
        assert err.getvalue() == ""

    def test_failing_command_raises_command_error_with_report(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """检查失败时抛 CommandError，报告写到标准错误而非标准输出。"""
        from io import StringIO

        monkeypatch.delenv(SKIP_ENVIRONMENT_CHECK_VAR, raising=False)
        report = run_preflight(probes=_fake_probes(redis=_fail_probe("Redis 不可达")))
        raise_error = PreflightBlockingError("启动前环境检查失败：必需依赖 redis 不可用", report)

        def _raise() -> PreflightReport:
            """模拟 ensure_preflight_passed 抛出阻断异常。"""
            raise raise_error

        monkeypatch.setattr(command_module, "ensure_preflight_passed", _raise)
        out, err = StringIO(), StringIO()
        with pytest.raises(CommandError):
            call_command("check_environment", stdout=out, stderr=err)
        assert "Redis 不可达" in err.getvalue()
        assert "进程不允许启动" in err.getvalue()
        assert out.getvalue() == ""

    def test_skip_writes_skipped_report(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """设置跳过变量时命令输出整体跳过说明。"""
        from io import StringIO

        monkeypatch.setenv(SKIP_ENVIRONMENT_CHECK_VAR, "1")
        out = StringIO()
        call_command("check_environment", stdout=out)
        assert "整体跳过" in out.getvalue()


class TestCommandHook:
    """worker / scheduler 入口的 preflight 挂钩契约（fail-fast）。"""

    def test_worker_handle_blocks_on_blocking_failure(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """run_worker 预检必需依赖失败时透传 PreflightBlockingError，且不装配任何队列线程。"""
        import src.apps.workers.management.commands.run_worker as worker_module

        report = run_preflight(probes=_fake_probes(redis=_fail_probe("Redis 不可达")))

        def _ensure(**_kwargs: Any) -> PreflightReport:
            """模拟 worker 预检失败并抛出阻断异常。"""
            raise PreflightBlockingError("启动前环境检查失败：必需依赖 redis 不可用", report)

        monkeypatch.setattr(worker_module, "ensure_preflight_passed", _ensure)
        # 若 hook 被绕过/顺序错误，WorkerRunner 会走到构造函数、由桩抛 AssertionError，
        # 此处断言失败类型只能是 PreflightBlockingError，即证明 hook 在队列装配之前生效。
        monkeypatch.setattr(
            worker_module, "WorkerRunner",
            lambda *a, **k: (_ for _ in ()).throw(AssertionError("预检通过后不应到达 WorkerRunner 装配")),
        )
        with pytest.raises(PreflightBlockingError):
            call_command("run_worker", stdout=StringIO(), stderr=StringIO())

    def test_scheduler_once_blocks_on_blocking_failure(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """run_scheduler --once 预检失败时不执行任何收敛任务，直接抛出。"""
        import src.apps.scheduler.management.commands.run_scheduler as scheduler_module

        report = run_preflight(probes=_fake_probes(redis=_fail_probe("Redis 不可达")))

        def _ensure(**_kwargs: Any) -> PreflightReport:
            """模拟 scheduler 预检失败并抛出阻断异常。"""
            raise PreflightBlockingError("启动前环境检查失败：必需依赖 redis 不可用", report)

        monkeypatch.setattr(scheduler_module, "ensure_preflight_passed", _ensure)
        calls: list[str] = []
        monkeypatch.setattr(
            scheduler_module.NodeManagerTasks,
            "handle_alarm_trends",
            lambda self: calls.append("alarm_trends") or 0,
        )
        with pytest.raises(PreflightBlockingError):
            call_command("run_scheduler", "--once", stdout=StringIO(), stderr=StringIO())
        assert calls == []


class TestDbConnectTimeout:
    """settings 的 _apply_db_connect_timeout：非 SQLite 引擎补驱动级 TCP
    连接超时，SQLite 不受影响，调用方显式值不被覆盖。"""

    def _helper(self):
        """从 settings 模块取出待测的 _apply_db_connect_timeout。"""
        from Tenon.settings import _apply_db_connect_timeout

        return _apply_db_connect_timeout

    def test_non_sqlite_engines_get_default_timeout(self) -> None:
        """非 SQLite 引擎（PostgreSQL / MySQL / OceanBase）补上驱动级连接超时。"""
        helper = self._helper()
        for engine in (
            "django.db.backends.postgresql",
            "django.db.backends.mysql",
            "Tenon.db_backends.oceanbase",
        ):
            databases = {"default": {"ENGINE": engine}}
            helper(databases, 5)
            assert databases["default"]["OPTIONS"]["connect_timeout"] == 5

    def test_sqlite_is_untouched(self) -> None:
        """SQLite 引擎不注入 connect_timeout，保持原有 OPTIONS。"""
        helper = self._helper()
        databases = {"default": {
            "ENGINE": "django.db.backends.sqlite3",
            "NAME": "/tmp/db.sqlite3",
            "OPTIONS": {"transaction_mode": "IMMEDIATE"},
        }}
        helper(databases, 5)
        assert "connect_timeout" not in databases["default"]["OPTIONS"]

    def test_caller_set_value_is_respected(self) -> None:
        """调用方已显式设置的 connect_timeout 不被默认值覆盖。"""
        helper = self._helper()
        databases = {"default": {
            "ENGINE": "django.db.backends.postgresql",
            "OPTIONS": {"connect_timeout": 10},
        }}
        helper(databases, 5)
        assert databases["default"]["OPTIONS"]["connect_timeout"] == 10


class TestS3PublicEndpointWarning:
    """S3 对外地址指向回环时给出告警（不阻断启动）。"""

    @pytest.mark.parametrize('endpoint', [
        'localhost:9000',
        'http://localhost:9000',
        '127.0.0.1:9000',
        'http://127.0.0.1:9000/bucket',
        '0.0.0.0:9000',
    ])
    def test_loopback_endpoints_are_flagged(self, settings, endpoint: str) -> None:
        """S3 对外地址指向回环时产生告警文案。"""
        settings.S3 = {**settings.S3, 'PUBLIC_ENDPOINT': endpoint}
        from src.apps.core.preflight import _public_endpoint_warning
        warning = _public_endpoint_warning()
        assert warning
        assert 'localhost' in warning or '节点' in warning

    @pytest.mark.parametrize('endpoint', [
        '',
        's3.example.com:9000',
        'https://objects.internal:9443',
        'rustfs:9000',
    ])
    def test_non_loopback_endpoints_are_quiet(self, settings, endpoint: str) -> None:
        """非回环地址或留空时不产生告警。"""
        settings.S3 = {**settings.S3, 'PUBLIC_ENDPOINT': endpoint}
        from src.apps.core.preflight import _public_endpoint_warning
        assert _public_endpoint_warning() == ''
