"""瞬时数据库锁冲突的重试能力测试。

为什么需要这层：SQLite 在 ``transaction_mode=IMMEDIATE`` 下并发
``BEGIN IMMEDIATE`` 会直接抛 ``database table is locked``，该错误发生在
``transaction.atomic()`` 的 ``__enter__``，不受 ``busy_timeout`` 保护。抢占类
短事务必须能重试，否则开发环境（SQLite 是 DEBUG 默认后端）并发提交即失败。
"""
from __future__ import annotations

import pytest
from django.db import OperationalError

from src.apps.core.persistence.transactions import (
    is_retryable_lock_error,
    run_with_lock_retry,
)


class TestIsRetryableLockError:
    """只把瞬时锁冲突判为可重试，其它错误一律不重试。"""

    def test_sqlite_locked_error_code_is_retryable(self):
        error = OperationalError("database table is locked")
        error.sqlite_errorcode = 6
        assert is_retryable_lock_error(error) is True

    def test_sqlite_busy_error_code_is_retryable(self):
        error = OperationalError("database is locked")
        error.sqlite_errorcode = 5
        assert is_retryable_lock_error(error) is True

    def test_messages_without_error_code_are_recognised(self):
        assert is_retryable_lock_error(OperationalError("database table is locked")) is True
        assert is_retryable_lock_error(OperationalError("database is locked")) is True

    def test_other_operational_errors_are_not_retryable(self):
        assert is_retryable_lock_error(OperationalError("no such table: foo")) is False

    def test_non_operational_errors_are_not_retryable(self):
        assert is_retryable_lock_error(ValueError("boom")) is False
        assert is_retryable_lock_error(RuntimeError("database is locked")) is False


class TestRunWithLockRetry:
    """重试只针对瞬时锁冲突，且必须在成功时立刻返回。"""

    def test_returns_value_without_retry_when_first_attempt_succeeds(self):
        calls: list[int] = []

        def work() -> str:
            calls.append(1)
            return "ok"

        assert run_with_lock_retry(work) == "ok"
        assert len(calls) == 1

    def test_retries_then_succeeds_on_transient_lock(self, monkeypatch):
        monkeypatch.setattr(
            "src.apps.core.persistence.transactions.time.sleep", lambda _delay: None,
        )
        attempts: list[int] = []

        def flaky() -> str:
            attempts.append(1)
            if len(attempts) < 3:
                raise OperationalError("database table is locked")
            return "ok"

        assert run_with_lock_retry(flaky, attempts=5) == "ok"
        assert len(attempts) == 3

    def test_raises_after_exhausting_attempts(self, monkeypatch):
        monkeypatch.setattr(
            "src.apps.core.persistence.transactions.time.sleep", lambda _delay: None,
        )
        attempts: list[int] = []

        def always_locked() -> str:
            attempts.append(1)
            raise OperationalError("database table is locked")

        with pytest.raises(OperationalError):
            run_with_lock_retry(always_locked, attempts=3)
        assert len(attempts) == 3

    def test_non_lock_error_raises_immediately(self, monkeypatch):
        """非锁错误不得重试，否则会掩盖真实缺陷。"""
        monkeypatch.setattr(
            "src.apps.core.persistence.transactions.time.sleep", lambda _delay: None,
        )
        attempts: list[int] = []

        def broken() -> str:
            attempts.append(1)
            raise OperationalError("no such table: container_image_build_task")

        with pytest.raises(OperationalError):
            run_with_lock_retry(broken, attempts=5)
        assert len(attempts) == 1