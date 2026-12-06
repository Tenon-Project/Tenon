"""Unit tests for apps.group.group_task.services.run_protection.

Covers: compute_next_run, should_skip_run, acquire/release_run_lock,
has_active_batch, _compute_cycle_next_run, _normalize_week_token,
and _lock_key.
"""
from __future__ import annotations

import hashlib
import uuid
from datetime import datetime, timedelta, timezone as dt_timezone
from unittest.mock import patch

from django.core.cache import cache
from django.test import TestCase
from django.utils import timezone

from src.apps.group.group_task.services.run_protection import (
    RUN_LOCK_TTL_SECONDS,
    DAY_NAME_TO_CRON,
    _lock_key,
    _normalize_week_token,
    _compute_cycle_next_run,
    acquire_run_lock,
    release_run_lock,
    has_active_batch,
    should_skip_run,
    consume_exec_count,
    consume_exec_count_of_row,
    compute_next_run,
)
from src.apps.group.group_task.models import GroupTask, GroupTaskRunBatch
from src.apps.group.manager.models import Node_Group
from src.apps.user_manager.models import User


def _make_user() -> User:
    return User.objects.create(
        userName=f"u-{uuid.uuid4().hex[:8]}",
        realName="Tester",
        email=f"{uuid.uuid4().hex[:8]}@example.com",
        password=hashlib.md5(b"Test@123456").hexdigest(),
        passwordSalt="testsalt",
        disable=False,
        isNewUser=False,
    )


def _make_group() -> Node_Group:
    leader = _make_user()
    return Node_Group.objects.create(
        name=f"test-group-{uuid.uuid4().hex[:8]}",
        leader=leader,
    )


def _make_task(**overrides) -> GroupTask:
    group = overrides.pop("node_group", None) or _make_group()
    defaults = dict(
        name=f"task-{uuid.uuid4().hex[:8]}",
        node_group=group,
        exec_type="interval",
        interval=30,
        command="echo hello",
        enable=True,
        skip_if_running=True,
    )
    defaults.update(overrides)
    return GroupTask.objects.create(**defaults)


def _make_batch(task: GroupTask, completed: bool = False) -> GroupTaskRunBatch:
    kw = dict(group_task=task, trigger_source="cron")
    if completed:
        kw["completed_at"] = timezone.now()
    return GroupTaskRunBatch.objects.create(**kw)


class TestLockKey(TestCase):
    def test_format_includes_prefix(self):
        key = _lock_key("abc-123")
        self.assertTrue(key.startswith("sm:group_task:run_lock:"))
        self.assertIn("abc-123", key)


class TestAcquireReleaseRunLock(TestCase):
    def setUp(self):
        cache.clear()

    def test_acquire_succeeds_first_time(self):
        task_uuid = str(uuid.uuid4())
        self.assertTrue(acquire_run_lock(task_uuid))

    def test_acquire_fails_when_already_held(self):
        task_uuid = str(uuid.uuid4())
        acquire_run_lock(task_uuid)
        self.assertFalse(acquire_run_lock(task_uuid))

    def test_acquire_respects_custom_ttl(self):
        task_uuid = str(uuid.uuid4())
        self.assertTrue(acquire_run_lock(task_uuid, ttl=60))

    def test_release_allows_reacquire(self):
        task_uuid = str(uuid.uuid4())
        acquire_run_lock(task_uuid)
        release_run_lock(task_uuid)
        self.assertTrue(acquire_run_lock(task_uuid))

    def test_release_nonexistent_lock_is_noop(self):
        release_run_lock(str(uuid.uuid4()))


class TestHasActiveBatch(TestCase):
    def test_no_batch_returns_false(self):
        task = _make_task()
        self.assertFalse(has_active_batch(task))

    def test_active_batch_returns_true(self):
        task = _make_task()
        _make_batch(task, completed=False)
        self.assertTrue(has_active_batch(task))

    def test_completed_batch_returns_false(self):
        task = _make_task()
        _make_batch(task, completed=True)
        self.assertFalse(has_active_batch(task))

    def test_mixed_batches_returns_true(self):
        task = _make_task()
        _make_batch(task, completed=True)
        _make_batch(task, completed=False)
        self.assertTrue(has_active_batch(task))


class TestShouldSkipRun(TestCase):
    def setUp(self):
        cache.clear()

    def test_skip_if_running_false_always_executes(self):
        task = _make_task(skip_if_running=False)
        _make_batch(task, completed=False)
        self.assertFalse(should_skip_run(task))

    def test_no_active_batch_no_lock_executes(self):
        task = _make_task(skip_if_running=True)
        self.assertFalse(should_skip_run(task))

    def test_active_batch_skips(self):
        task = _make_task(skip_if_running=True)
        _make_batch(task, completed=False)
        self.assertTrue(should_skip_run(task))

    def test_lock_held_skips(self):
        task = _make_task(skip_if_running=True)
        acquire_run_lock(str(task.uuid))
        self.assertTrue(should_skip_run(task))

    def test_no_active_batch_acquires_lock(self):
        task = _make_task(skip_if_running=True)
        result = should_skip_run(task)
        self.assertFalse(result)
        self.assertFalse(acquire_run_lock(str(task.uuid)))


class TestNormalizeWeekToken(TestCase):
    def test_string_monday(self):
        self.assertEqual(_normalize_week_token("monday"), "monday")

    def test_string_sunday(self):
        self.assertEqual(_normalize_week_token("sunday"), "sunday")

    def test_string_uppercase_returns_none(self):
        self.assertIsNone(_normalize_week_token("Monday"))
        self.assertIsNone(_normalize_week_token("FRIDAY"))

    def test_string_invalid(self):
        self.assertIsNone(_normalize_week_token("funday"))

    def test_int_1_monday(self):
        self.assertEqual(_normalize_week_token(1), "monday")

    def test_int_7_sunday(self):
        self.assertEqual(_normalize_week_token(7), "sunday")

    def test_int_out_of_range(self):
        self.assertIsNone(_normalize_week_token(0))
        self.assertIsNone(_normalize_week_token(8))
        self.assertIsNone(_normalize_week_token(-1))

    def test_non_string_non_int(self):
        self.assertIsNone(_normalize_week_token(None))
        self.assertIsNone(_normalize_week_token(1.5))
        self.assertIsNone(_normalize_week_token([]))


class TestComputeCycleNextRun(TestCase):
    def test_basic_weekly_cycle(self):
        base = datetime(2025, 1, 6, 10, 0, 0, tzinfo=dt_timezone.utc)
        result = _compute_cycle_next_run(
            {"time": "14:30", "week": ["monday"]},
            base=base,
        )
        self.assertIsNotNone(result)
        self.assertIn("14:30", result)

    def test_empty_week_returns_none(self):
        result = _compute_cycle_next_run({"time": "10:00", "week": []})
        self.assertIsNone(result)

    def test_no_week_key_returns_none(self):
        result = _compute_cycle_next_run({"time": "10:00"})
        self.assertIsNone(result)

    def test_invalid_time_format_returns_none(self):
        result = _compute_cycle_next_run(
            {"time": "not-a-time", "week": ["monday"]},
        )
        self.assertIsNone(result)

    def test_missing_time_defaults_to_midnight(self):
        base = datetime(2025, 1, 6, 10, 0, 0, tzinfo=dt_timezone.utc)
        result = _compute_cycle_next_run(
            {"week": ["monday"]},
            base=base,
        )
        self.assertIsNotNone(result)
        self.assertIn("00:00", result)

    def test_integer_week_tokens(self):
        base = datetime(2025, 1, 6, 10, 0, 0, tzinfo=dt_timezone.utc)
        result = _compute_cycle_next_run(
            {"time": "09:00", "week": [1, 3, 5]},
            base=base,
        )
        self.assertIsNotNone(result)

    def test_all_invalid_week_tokens_returns_none(self):
        result = _compute_cycle_next_run(
            {"time": "09:00", "week": ["funday", 0, 99]},
        )
        self.assertIsNone(result)

    def test_multiple_days(self):
        base = datetime(2025, 1, 6, 10, 0, 0, tzinfo=dt_timezone.utc)
        result = _compute_cycle_next_run(
            {"time": "09:00", "week": ["friday", "monday"]},
            base=base,
        )
        self.assertIsNotNone(result)


class TestComputeNextRun(TestCase):
    def setUp(self):
        cache.clear()

    def test_interval_no_previous_batch(self):
        task = _make_task(exec_type="interval", interval=60)
        result = compute_next_run(task)
        self.assertIsNotNone(result)

    def test_interval_with_previous_batch(self):
        task = _make_task(exec_type="interval", interval=30)
        batch = _make_batch(task, completed=True)
        batch.started_at = timezone.now() - timedelta(minutes=10)
        batch.save()
        result = compute_next_run(task)
        self.assertIsNotNone(result)

    def test_interval_none_returns_none(self):
        task = _make_task(exec_type="interval", interval=None)
        self.assertIsNone(compute_next_run(task))

    def test_interval_zero_minutes(self):
        task = _make_task(exec_type="interval", interval=0)
        result = compute_next_run(task)
        self.assertIsNotNone(result)

    def test_interval_negative_minutes(self):
        task = _make_task(exec_type="interval", interval=-5)
        result = compute_next_run(task)
        self.assertIsNotNone(result)

    def test_cycle_returns_iso_string(self):
        task = _make_task(exec_type="cycle")
        result = compute_next_run(
            task, exec_cycle={"time": "09:00", "week": ["monday"]}
        )
        self.assertIsNotNone(result)

    def test_cycle_no_exec_cycle_returns_none(self):
        task = _make_task(exec_type="cycle")
        result = compute_next_run(task, exec_cycle={})
        self.assertIsNone(result)

    def test_date_time_future(self):
        future = timezone.now() + timedelta(days=7)
        task = _make_task(exec_type="date-time", that_time=future)
        result = compute_next_run(task)
        self.assertIsNotNone(result)
        self.assertIn(str(future.year), result)

    def test_date_time_past_returns_none(self):
        past = timezone.now() - timedelta(days=7)
        task = _make_task(exec_type="date-time", that_time=past)
        self.assertIsNone(compute_next_run(task))

    def test_date_time_no_that_time_returns_none(self):
        task = _make_task(exec_type="date-time", that_time=None)
        self.assertIsNone(compute_next_run(task))

    def test_unknown_exec_type_returns_none(self):
        task = _make_task(exec_type="unknown-type")
        self.assertIsNone(compute_next_run(task))


class TestDayNameToCron(TestCase):
    def test_all_seven_days(self):
        expected = {
            "monday": "1",
            "tuesday": "2",
            "wednesday": "3",
            "thursday": "4",
            "friday": "5",
            "saturday": "6",
            "sunday": "0",
        }
        self.assertEqual(DAY_NAME_TO_CRON, expected)

    def test_run_lock_ttl_is_one_day(self):
        self.assertEqual(RUN_LOCK_TTL_SECONDS, 86400)


class TestConsumeExecCount(TestCase):
    """P1-4：exec_count 是剩余执行轮次配额，每实际执行一轮原子扣减一次，
    耗尽即禁用。历史口径只判 <=0 从不递减，"只跑 N 次"的任务无限执行。"""

    def test_quotas_consumed_one_per_round(self):
        task = _make_task(exec_count=3)
        self.assertTrue(consume_exec_count(str(task.uuid)))
        self.assertTrue(consume_exec_count(str(task.uuid)))
        self.assertFalse(consume_exec_count(str(task.uuid)))
        task.refresh_from_db()
        self.assertEqual(task.exec_count, 0)

    def test_quota_exhaustion_disables_task(self):
        task = _make_task(exec_count=1, enable=True)
        # exec_count=1 表示"最多跑 1 次"：这一次执行消耗后即耗尽，
        # 返回值语义是"消耗后是否仍有剩余配额"（耗尽那次为 False）。
        consumed = consume_exec_count(str(task.uuid))
        self.assertFalse(consumed)
        task.refresh_from_db()
        self.assertFalse(task.enable)
        self.assertEqual(task.exec_count, 0)

    def test_unlimited_task_never_disabled(self):
        task = _make_task(exec_count=None, enable=True)
        self.assertTrue(consume_exec_count(str(task.uuid)))
        self.assertTrue(consume_exec_count(str(task.uuid)))
        task.refresh_from_db()
        self.assertIsNone(task.exec_count)
        self.assertTrue(task.enable)

    def test_missing_task_raises_value_error(self):
        with self.assertRaises(ValueError):
            consume_exec_count(str(uuid.uuid4()))

    def test_of_row_decrements_per_round_without_reacquiring_lock(self):
        """节点自定时路径：已持行锁时直接扣减（不自取锁），逐轮递减至耗尽。

        并发去重由调用方 ``_resolve_current_batch`` 的行锁事务保证（仅开新批
        时扣一次）；本内核按"每次调用扣一次"，此处验证逐轮语义与耗尽禁用。
        """
        task = _make_task(exec_count=2)
        locked = GroupTask.objects.select_for_update().get(pk=task.pk)
        self.assertTrue(consume_exec_count_of_row(locked))
        locked.refresh_from_db()
        self.assertEqual(locked.exec_count, 1)
        self.assertFalse(consume_exec_count_of_row(locked))
        locked.refresh_from_db()
        self.assertEqual(locked.exec_count, 0)
        self.assertFalse(locked.enable)
