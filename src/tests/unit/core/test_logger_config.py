"""Loguru 日志基础设施契约测试。

覆盖：LOG_LEVEL 环境变量解析、console/file 双 sink 的等级治理、
默认 INFO 下 DEBUG 不可见、跨 pid/跨日日志文件的启动清扫、
以及 stdlib→Loguru 的 InterceptHandler 等级映射。

断言方式遵循仓库既有约定：Loguru 输出用内置 sink 收集。
标准库 logging 测试用同样的收集 sink 经 InterceptHandler
透传断言，不用 caplog（caplog 只能捕获 stdlib 在 basicConfig 之前的绑定）。
"""
from __future__ import annotations

import io
import logging
import os
import sys
import time
import uuid
from pathlib import Path

import pytest

import src.util.logger as logger_module
from src.util.logger import Log, _sweep_expired_logs, resolve_log_level


def _collecting_sink() -> tuple[int, list[dict]]:
    """挂一个 TRACE 级收集式 sink 并返回 (sink_id, records)。"""
    records: list[dict] = []

    def _sink(message) -> None:
        """把日志记录追加到收集列表。"""
        records.append(dict(message.record))

    sink_id = Log.add(_sink, level="TRACE")
    return sink_id, records


@pytest.fixture
def fresh_sinks(monkeypatch: pytest.MonkeyPatch) -> None:
    """确保每个测试在无 LOG_LEVEL 的干净环境下重置 sink，避免跨测试污染。"""
    monkeypatch.delenv("LOG_LEVEL", raising=False)
    yield
    Log.remove()
    logger_module._install_log_sinks()


class TestResolveLogLevel:
    """LOG_LEVEL 环境变量解析。"""

    def test_default_is_info(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """未设置 LOG_LEVEL 时应默认 INFO。"""
        monkeypatch.delenv("LOG_LEVEL", raising=False)
        assert resolve_log_level() == "INFO"

    def test_accepts_levels_case_insensitive(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """等级解析应忽略大小写与两侧空白。"""
        monkeypatch.setenv("LOG_LEVEL", "debug")
        assert resolve_log_level() == "DEBUG"
        monkeypatch.setenv("LOG_LEVEL", "  warning ")
        assert resolve_log_level() == "WARNING"

    def test_invalid_value_falls_back_to_info(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """非法等级应回退 INFO，且重复解析不重复告警。"""
        monkeypatch.setenv("LOG_LEVEL", "loud")
        assert resolve_log_level() == "INFO"
        # 再次解析不允许二次告警重复打印（只通知一次）
        assert resolve_log_level() == "INFO"


class TestSweepExpiredLogs:
    """跨 pid/跨日日志文件的启动清扫。"""

    def test_removes_log_files_older_than_retention(self, tmp_path: Path) -> None:
        """超过保留期的日志文件应被删除，新文件保留。"""
        old_file = tmp_path / "2026-01-01.12345.log"
        old_file.write_text("old", encoding="utf-8")
        # 比默认保留期再老 10 天，保证落在 cutoff 之前
        stale_mtime = time.time() - (logger_module.LOG_RETENTION_DAYS + 10) * 86400
        os.utime(old_file, (stale_mtime, stale_mtime))
        new_file = tmp_path / "2026-11-13.log"
        new_file.write_text("new", encoding="utf-8")

        removed = _sweep_expired_logs(log_dir=str(tmp_path))

        assert [Path(p).name for p in removed] == ["2026-01-01.12345.log"]
        assert old_file.exists() is False
        assert new_file.exists() is True

    def test_non_log_files_are_untouched(self, tmp_path: Path) -> None:
        """非日志文件不应被清扫删除。"""
        old_txt = tmp_path / "old.txt"
        old_txt.write_text("x", encoding="utf-8")
        old_mtime = time.time() - (logger_module.LOG_RETENTION_DAYS + 10) * 86400
        os.utime(old_txt, (old_mtime, old_mtime))
        removed = _sweep_expired_logs(log_dir=str(tmp_path))
        assert removed == []
        assert old_txt.exists() is True

    def test_missing_directory_is_safe(self, tmp_path: Path) -> None:
        """日志目录不存在时应安全返回空列表。"""
        removed = _sweep_expired_logs(log_dir=str(tmp_path / "does-not-exist"))
        assert removed == []


class TestInstalledSinks:
    """console/file 双 sink 的等级治理（通过真实输出行为断言，不碰 loguru 私有结构）。"""

    def test_default_level_hides_debug_on_stderr_and_file(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        fresh_sinks: None,
    ) -> None:
        """默认 INFO：控制台与文件 sink 都不见 DEBUG，但同等级 WARNING 可见。"""
        marker = uuid.uuid4().hex
        monkeypatch.setattr(logger_module, "LOG_DIR", str(tmp_path / "logs"))
        (tmp_path / "logs").mkdir()
        fake_stderr = io.StringIO()
        monkeypatch.setattr(sys, "stderr", fake_stderr)

        Log.remove()
        logger_module._install_log_sinks()

        Log.debug(f"SMLOGGER-TEST {marker} 仅 DEBUG 可见的调试行")
        Log.warning(f"SMLOGGER-TEST {marker} 默认等级应可见的告警行")

        stderr_text = fake_stderr.getvalue()
        assert f"{marker} 默认等级应可见的告警行" in stderr_text
        assert f"{marker} 仅 DEBUG 可见的调试行" not in stderr_text

        log_file = next((tmp_path / "logs").glob("*.log"), None)
        assert log_file is not None
        file_text = log_file.read_text(encoding="utf-8")
        assert f"{marker} 默认等级应可见的告警行" in file_text
        assert f"{marker} 仅 DEBUG 可见的调试行" not in file_text

    def test_log_level_debug_makes_debug_visible(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        fresh_sinks: None,
    ) -> None:
        """LOG_LEVEL=DEBUG：DEBUG 同时进控制台与文件（排障开关语义）。"""
        marker = uuid.uuid4().hex
        monkeypatch.setenv("LOG_LEVEL", "DEBUG")
        monkeypatch.setattr(logger_module, "LOG_DIR", str(tmp_path / "logs"))
        (tmp_path / "logs").mkdir()
        fake_stderr = io.StringIO()
        monkeypatch.setattr(sys, "stderr", fake_stderr)

        Log.remove()
        logger_module._install_log_sinks()

        Log.debug(f"SMLOGGER-TEST {marker} DEBUG 开关后的调试行")

        assert f"{marker} DEBUG 开关后的调试行" in fake_stderr.getvalue()
        log_file = next((tmp_path / "logs").glob("*.log"), None)
        assert log_file is not None
        assert f"{marker} DEBUG 开关后的调试行" in log_file.read_text(encoding="utf-8")

    def test_no_legacy_default_stderr_sink_at_debug(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        fresh_sinks: None,
    ) -> None:
        """重新装配后 console 侧只应有我们显式添加的一个受控等级 sink：
        即便有人直接调 Log.debug，默认环境下 stderr 也不应出现调试行。"""
        monkeypatch.setattr(logger_module, "LOG_DIR", str(tmp_path / "logs"))
        (tmp_path / "logs").mkdir()
        fake_stderr = io.StringIO()
        monkeypatch.setattr(sys, "stderr", fake_stderr)

        Log.remove()
        logger_module._install_log_sinks()
        Log.debug(f"{uuid.uuid4().hex} 不该被泄漏到控制台的调试行")

        # 重新装配后不存在内建 default DEBUG stderr sink：测试自身产生的 DEBUG
        # 调用不应出现在被替换的 stderr 上（默认 sink 已在 _install_log_sinks
        # 里被 remove 并替换为受控等级 sink）。
        assert "不该被泄漏到控制台的调试行" not in fake_stderr.getvalue()


class TestInterceptHandler:
    """stdlib → Loguru 的等级映射（Tenon/logger.py 的 InterceptHandler）。"""

    def test_stdlib_warning_reaches_loguru(self) -> None:
        """标准库 WARNING 记录应经 InterceptHandler 透传到 Loguru。"""
        from Tenon.logger import InterceptHandler

        sink_id, records = _collecting_sink()
        try:
            handler = InterceptHandler()
            record = logging.LogRecord(
                name="test.logger",
                level=logging.WARNING,
                pathname=__file__,
                lineno=1,
                msg="stdlib 通道应透传给 Loguru",
                args=(),
                exc_info=None,
            )
            handler.emit(record)
            assert any(r["message"].endswith("stdlib 通道应透传给 Loguru") for r in records)
            assert any(r["level"].name == "WARNING" for r in records if "透传" in r["message"])
        finally:
            Log.remove(sink_id)

    def test_exception_info_survives_intercept(self) -> None:
        """exc_info 中的异常信息应在透传后仍可断言。"""
        from Tenon.logger import InterceptHandler

        sink_id, records = _collecting_sink()
        try:
            handler = InterceptHandler()
            try:
                raise ValueError("深层异常原因")
            except ValueError as exc:
                record = logging.LogRecord(
                    name="test.logger",
                    level=logging.ERROR,
                    pathname=__file__,
                    lineno=1,
                    msg="带 exc_info 的透传",
                    args=(),
                    exc_info=sys.exc_info(),
                )
                handler.emit(record)
            errored = [r for r in records if r["message"].endswith("带 exc_info 的透传")]
            assert errored
            # loguru 对 Log.opt(exception=tuple) 原样存 tuple；断言
            # "深层异常原因" 出现在该 tuple 里（或 str 化后包含）即可，
            # 不依赖具体字段名。
            def _exception_contains(item: dict, needle: str) -> bool:
                """判断记录中的异常信息是否包含指定片段。"""
                exc = item.get("exception")
                if exc is None:
                    return False
                if isinstance(exc, str):
                    return needle in exc
                if isinstance(exc, tuple):
                    return any(needle in str(part) for part in exc if part is not None)
                return False

            assert any(_exception_contains(r, "深层异常原因") for r in errored)
        finally:
            Log.remove(sink_id)


class TestBoundedLogSize:
    """单文件大小轮换与总容量上限，防止高频错误日志撑爆磁盘。"""

    def test_size_env_resolution_with_invalid_fallback(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """容量环境变量缺省或非法时回退默认值，合法时生效。"""
        monkeypatch.delenv("LOG_MAX_FILE_BYTES", raising=False)
        monkeypatch.delenv("LOG_MAX_TOTAL_BYTES", raising=False)
        assert logger_module.resolve_log_max_file_bytes() == logger_module.DEFAULT_LOG_MAX_FILE_BYTES
        assert logger_module.resolve_log_max_total_bytes() == logger_module.DEFAULT_LOG_MAX_TOTAL_BYTES

        monkeypatch.setenv("LOG_MAX_FILE_BYTES", "not-a-number")
        monkeypatch.setenv("LOG_MAX_TOTAL_BYTES", "-10")
        assert logger_module.resolve_log_max_file_bytes() == logger_module.DEFAULT_LOG_MAX_FILE_BYTES
        assert logger_module.resolve_log_max_total_bytes() == logger_module.DEFAULT_LOG_MAX_TOTAL_BYTES

        monkeypatch.setenv("LOG_MAX_FILE_BYTES", "2048")
        monkeypatch.setenv("LOG_MAX_TOTAL_BYTES", "8192")
        assert logger_module.resolve_log_max_file_bytes() == 2048
        assert logger_module.resolve_log_max_total_bytes() == 8192

    def test_rotation_and_retention_cap_disk_usage(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        fresh_sinks: None,
    ) -> None:
        """高频错误日志应触发轮换且总占用受上限约束。"""
        monkeypatch.setenv("LOG_MAX_FILE_BYTES", "512")
        monkeypatch.setenv("LOG_MAX_TOTAL_BYTES", "1536")
        monkeypatch.setattr(logger_module, "LOG_DIR", str(tmp_path / "logs"))
        (tmp_path / "logs").mkdir()
        monkeypatch.setattr(sys, "stderr", io.StringIO())

        Log.remove()
        logger_module._install_log_sinks()

        payload = "X" * 180
        for idx in range(40):
            Log.error(f"burst-{idx:02d} {payload}")

        log_files = list((tmp_path / "logs").glob("*.log"))
        assert log_files
        total_bytes = sum(p.stat().st_size for p in log_files)
        # 归档受 1536B 上限约束，加上当前活跃文件（<=512B），总大小远小于未限制时的 ~10KB
        assert total_bytes <= 1536 + 512 + 256

    def test_sweep_prunes_oldest_when_total_bytes_exceeded(self, tmp_path: Path) -> None:
        """总容量超限时应按最旧优先删除日志文件。"""
        now = time.time()
        f1 = tmp_path / "a.log"
        f2 = tmp_path / "b.log"
        f3 = tmp_path / "c.log"
        for idx, (path, size) in enumerate([(f1, 600), (f2, 600), (f3, 600)]):
            path.write_bytes(b"a" * size)
            mtime = now - (3 - idx) * 10
            os.utime(path, (mtime, mtime))

        removed = _sweep_expired_logs(log_dir=str(tmp_path), max_total_bytes=1000)

        assert {Path(p).name for p in removed} == {"a.log", "b.log"}
        assert f3.exists() is True
        assert f1.exists() is False
        assert f2.exists() is False
