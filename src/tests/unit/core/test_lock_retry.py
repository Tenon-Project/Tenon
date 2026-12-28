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
        """SQLite 错误码 6（表被锁）应判为可重试。"""
        error = OperationalError("database table is locked")
        error.sqlite_errorcode = 6
        assert is_retryable_lock_error(error) is True

    def test_sqlite_busy_error_code_is_retryable(self):
        """SQLite 错误码 5（库忙）应判为可重试。"""
        error = OperationalError("database is locked")
        error.sqlite_errorcode = 5
        assert is_retryable_lock_error(error) is True

    def test_messages_without_error_code_are_recognised(self):
        """缺少错误码时应按错误消息识别锁冲突。"""
        assert is_retryable_lock_error(OperationalError("database table is locked")) is True
        assert is_retryable_lock_error(OperationalError("database is locked")) is True

    def test_other_operational_errors_are_not_retryable(self):
        """其它 OperationalError 不应触发重试。"""
        assert is_retryable_lock_error(OperationalError("no such table: foo")) is False

    def test_non_operational_errors_are_not_retryable(self):
        """非 OperationalError 一律不重试，即使消息相似。"""
        assert is_retryable_lock_error(ValueError("boom")) is False
        assert is_retryable_lock_error(RuntimeError("database is locked")) is False


class TestRunWithLockRetry:
    """重试只针对瞬时锁冲突，且必须在成功时立刻返回。"""

    def test_returns_value_without_retry_when_first_attempt_succeeds(self):
        """首次即成功时应直接返回值且不重试。"""
        calls: list[int] = []

        def work() -> str:
            """记录调用次数并返回固定结果。"""
            calls.append(1)
            return "ok"

        assert run_with_lock_retry(work) == "ok"
        assert len(calls) == 1

    def test_retries_then_succeeds_on_transient_lock(self, monkeypatch):
        """瞬时锁冲突应重试到成功为止。"""
        monkeypatch.setattr(
            "src.apps.core.persistence.transactions.time.sleep", lambda _delay: None,
        )
        attempts: list[int] = []

        def flaky() -> str:
            """前两次抛锁冲突，第三次成功。"""
            attempts.append(1)
            if len(attempts) < 3:
                raise OperationalError("database table is locked")
            return "ok"

        assert run_with_lock_retry(flaky, attempts=5) == "ok"
        assert len(attempts) == 3

    def test_raises_after_exhausting_attempts(self, monkeypatch):
        """重试次数耗尽后应抛出最后一次异常。"""
        monkeypatch.setattr(
            "src.apps.core.persistence.transactions.time.sleep", lambda _delay: None,
        )
        attempts: list[int] = []

        def always_locked() -> str:
            """每次都抛锁冲突，用于耗尽重试次数。"""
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
            """抛出非锁类 OperationalError。"""
            attempts.append(1)
            raise OperationalError("no such table: container_image_build_task")

        with pytest.raises(OperationalError):
            run_with_lock_retry(broken, attempts=5)
        assert len(attempts) == 1