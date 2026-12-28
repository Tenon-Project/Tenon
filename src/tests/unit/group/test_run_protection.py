"""group_task 运行保护服务的单元测试。

覆盖 compute_next_run、should_skip_run、acquire/release_run_lock、
has_active_batch、_compute_cycle_next_run、_normalize_week_token
与 _lock_key。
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
    """创建一个随机命名的测试用户。"""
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
    """创建带随机名称与组长的测试节点组。"""
    leader = _make_user()
    return Node_Group.objects.create(
        name=f"test-group-{uuid.uuid4().hex[:8]}",
        leader=leader,
    )


def _make_task(**overrides) -> GroupTask:
    """创建一个间隔型集群任务，可用 overrides 覆盖任意字段。"""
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
    """创建一条执行批次；completed=True 时同时写入完成时间。"""
    kw = dict(group_task=task, trigger_source="cron")
    if completed:
        kw["completed_at"] = timezone.now()
    return GroupTaskRunBatch.objects.create(**kw)


class TestLockKey(TestCase):
    """运行锁缓存键的构造格式。"""

    def test_format_includes_prefix(self):
        """键名带统一前缀并包含任务 UUID。"""
        key = _lock_key("abc-123")
        self.assertTrue(key.startswith("sm:group_task:run_lock:"))
        self.assertIn("abc-123", key)


class TestAcquireReleaseRunLock(TestCase):
    """运行锁的获取、互斥与释放。"""

    def setUp(self):
        """清空缓存，保证锁状态从零开始。"""
        cache.clear()

    def test_acquire_succeeds_first_time(self):
        """首次获取运行锁成功。"""
        task_uuid = str(uuid.uuid4())
        self.assertTrue(acquire_run_lock(task_uuid))

    def test_acquire_fails_when_already_held(self):
        """锁已被持有时再次获取失败。"""
        task_uuid = str(uuid.uuid4())
        acquire_run_lock(task_uuid)
        self.assertFalse(acquire_run_lock(task_uuid))

    def test_acquire_respects_custom_ttl(self):
        """支持自定义锁的 TTL。"""
        task_uuid = str(uuid.uuid4())
        self.assertTrue(acquire_run_lock(task_uuid, ttl=60))

    def test_release_allows_reacquire(self):
        """释放后可以重新获取同一把锁。"""
        task_uuid = str(uuid.uuid4())
        acquire_run_lock(task_uuid)
        release_run_lock(task_uuid)
        self.assertTrue(acquire_run_lock(task_uuid))

    def test_release_nonexistent_lock_is_noop(self):
        """释放不存在的锁是空操作，不抛异常。"""
        release_run_lock(str(uuid.uuid4()))


class TestHasActiveBatch(TestCase):
    """按未完成批次判定任务是否正在运行。"""

    def test_no_batch_returns_false(self):
        """没有任何批次时判定为未运行。"""
        task = _make_task()
        self.assertFalse(has_active_batch(task))

    def test_active_batch_returns_true(self):
        """存在未完成批次时判定为正在运行。"""
        task = _make_task()
        _make_batch(task, completed=False)
        self.assertTrue(has_active_batch(task))

    def test_completed_batch_returns_false(self):
        """批次已完成后判定为未运行。"""
        task = _make_task()
        _make_batch(task, completed=True)
        self.assertFalse(has_active_batch(task))

    def test_mixed_batches_returns_true(self):
        """已完成与未完成批次混合时仍判定为正在运行。"""
        task = _make_task()
        _make_batch(task, completed=True)
        _make_batch(task, completed=False)
        self.assertTrue(has_active_batch(task))


class TestShouldSkipRun(TestCase):
    """skip_if_running 开关下的跳过判定与顺带加锁行为。"""

    def setUp(self):
        """清空缓存，保证锁状态从零开始。"""
        cache.clear()

    def test_skip_if_running_false_always_executes(self):
        """关闭 skip_if_running 时即使有活动批次也不跳过。"""
        task = _make_task(skip_if_running=False)
        _make_batch(task, completed=False)
        self.assertFalse(should_skip_run(task))

    def test_no_active_batch_no_lock_executes(self):
        """既无活动批次也未持锁时不跳过。"""
        task = _make_task(skip_if_running=True)
        self.assertFalse(should_skip_run(task))

    def test_active_batch_skips(self):
        """存在活动批次时跳过本次运行。"""
        task = _make_task(skip_if_running=True)
        _make_batch(task, completed=False)
        self.assertTrue(should_skip_run(task))

    def test_lock_held_skips(self):
        """运行锁已被持有时跳过本次运行。"""
        task = _make_task(skip_if_running=True)
        acquire_run_lock(str(task.uuid))
        self.assertTrue(should_skip_run(task))

    def test_no_active_batch_acquires_lock(self):
        """判定为可执行时顺带占住运行锁，阻止并发重复执行。"""
        task = _make_task(skip_if_running=True)
        result = should_skip_run(task)
        self.assertFalse(result)
        self.assertFalse(acquire_run_lock(str(task.uuid)))


class TestNormalizeWeekToken(TestCase):
    """星期标识归一化：仅接受小写英文名与 1-7 整数。"""

    def test_string_monday(self):
        """小写 monday 原样返回。"""
        self.assertEqual(_normalize_week_token("monday"), "monday")

    def test_string_sunday(self):
        """小写 sunday 原样返回。"""
        self.assertEqual(_normalize_week_token("sunday"), "sunday")

    def test_string_uppercase_returns_none(self):
        """大写英文名不被接受，返回 None。"""
        self.assertIsNone(_normalize_week_token("Monday"))
        self.assertIsNone(_normalize_week_token("FRIDAY"))

    def test_string_invalid(self):
        """非法英文名返回 None。"""
        self.assertIsNone(_normalize_week_token("funday"))

    def test_int_1_monday(self):
        """整数 1 归一化为 monday。"""
        self.assertEqual(_normalize_week_token(1), "monday")

    def test_int_7_sunday(self):
        """整数 7 归一化为 sunday。"""
        self.assertEqual(_normalize_week_token(7), "sunday")

    def test_int_out_of_range(self):
        """超出 1-7 范围的整数返回 None。"""
        self.assertIsNone(_normalize_week_token(0))
        self.assertIsNone(_normalize_week_token(8))
        self.assertIsNone(_normalize_week_token(-1))

    def test_non_string_non_int(self):
        """非字符串非整数类型一律返回 None。"""
        self.assertIsNone(_normalize_week_token(None))
        self.assertIsNone(_normalize_week_token(1.5))
        self.assertIsNone(_normalize_week_token([]))


class TestComputeCycleNextRun(TestCase):
    """按周与时刻计算周期型任务的下次运行时间。"""

    def test_basic_weekly_cycle(self):
        """基本周周期配置能算出含指定时刻的下次运行。"""
        base = datetime(2025, 1, 6, 10, 0, 0, tzinfo=dt_timezone.utc)
        result = _compute_cycle_next_run(
            {"time": "14:30", "week": ["monday"]},
            base=base,
        )
        self.assertIsNotNone(result)
        self.assertIn("14:30", result)

    def test_empty_week_returns_none(self):
        """week 为空列表时无法确定周期，返回 None。"""
        result = _compute_cycle_next_run({"time": "10:00", "week": []})
        self.assertIsNone(result)

    def test_no_week_key_returns_none(self):
        """缺少 week 键时返回 None。"""
        result = _compute_cycle_next_run({"time": "10:00"})
        self.assertIsNone(result)

    def test_invalid_time_format_returns_none(self):
        """时刻格式非法时返回 None。"""
        result = _compute_cycle_next_run(
            {"time": "not-a-time", "week": ["monday"]},
        )
        self.assertIsNone(result)

    def test_missing_time_defaults_to_midnight(self):
        """缺少 time 时按零点计算。"""
        base = datetime(2025, 1, 6, 10, 0, 0, tzinfo=dt_timezone.utc)
        result = _compute_cycle_next_run(
            {"week": ["monday"]},
            base=base,
        )
        self.assertIsNotNone(result)
        self.assertIn("00:00", result)

    def test_integer_week_tokens(self):
        """整数形式的星期标识同样可用。"""
        base = datetime(2025, 1, 6, 10, 0, 0, tzinfo=dt_timezone.utc)
        result = _compute_cycle_next_run(
            {"time": "09:00", "week": [1, 3, 5]},
            base=base,
        )
        self.assertIsNotNone(result)

    def test_all_invalid_week_tokens_returns_none(self):
        """全部星期标识都非法时返回 None。"""
        result = _compute_cycle_next_run(
            {"time": "09:00", "week": ["funday", 0, 99]},
        )
        self.assertIsNone(result)

    def test_multiple_days(self):
        """配置多个星期时也能算出下次运行。"""
        base = datetime(2025, 1, 6, 10, 0, 0, tzinfo=dt_timezone.utc)
        result = _compute_cycle_next_run(
            {"time": "09:00", "week": ["friday", "monday"]},
            base=base,
        )
        self.assertIsNotNone(result)


class TestComputeNextRun(TestCase):
    """按 exec_type 分派计算下次运行时间。"""

    def setUp(self):
        """清空缓存，避免跨用例的锁与配额干扰。"""
        cache.clear()

    def test_interval_no_previous_batch(self):
        """间隔型任务在无历史批次时也能算出下次运行。"""
        task = _make_task(exec_type="interval", interval=60)
        result = compute_next_run(task)
        self.assertIsNotNone(result)

    def test_interval_with_previous_batch(self):
        """有历史批次时基于上次开始时间推算下次运行。"""
        task = _make_task(exec_type="interval", interval=30)
        batch = _make_batch(task, completed=True)
        batch.started_at = timezone.now() - timedelta(minutes=10)
        batch.save()
        result = compute_next_run(task)
        self.assertIsNotNone(result)

    def test_interval_none_returns_none(self):
        """间隔为 None 时无法推算，返回 None。"""
        task = _make_task(exec_type="interval", interval=None)
        self.assertIsNone(compute_next_run(task))

    def test_interval_zero_minutes(self):
        """间隔为 0 分钟时仍返回一个时间，不崩溃。"""
        task = _make_task(exec_type="interval", interval=0)
        result = compute_next_run(task)
        self.assertIsNotNone(result)

    def test_interval_negative_minutes(self):
        """间隔为负数时仍返回一个时间，不崩溃。"""
        task = _make_task(exec_type="interval", interval=-5)
        result = compute_next_run(task)
        self.assertIsNotNone(result)

    def test_cycle_returns_iso_string(self):
        """周期型任务返回可解析的 ISO 时间字符串。"""
        task = _make_task(exec_type="cycle")
        result = compute_next_run(
            task, exec_cycle={"time": "09:00", "week": ["monday"]}
        )
        self.assertIsNotNone(result)

    def test_cycle_no_exec_cycle_returns_none(self):
        """周期型任务缺少周期配置时返回 None。"""
        task = _make_task(exec_type="cycle")
        result = compute_next_run(task, exec_cycle={})
        self.assertIsNone(result)

    def test_date_time_future(self):
        """指定时刻在未来时返回该时刻。"""
        future = timezone.now() + timedelta(days=7)
        task = _make_task(exec_type="date-time", that_time=future)
        result = compute_next_run(task)
        self.assertIsNotNone(result)
        self.assertIn(str(future.year), result)

    def test_date_time_past_returns_none(self):
        """指定时刻已过时返回 None（不再重复执行）。"""
        past = timezone.now() - timedelta(days=7)
        task = _make_task(exec_type="date-time", that_time=past)
        self.assertIsNone(compute_next_run(task))

    def test_date_time_no_that_time_returns_none(self):
        """未指定时刻时返回 None。"""
        task = _make_task(exec_type="date-time", that_time=None)
        self.assertIsNone(compute_next_run(task))

    def test_unknown_exec_type_returns_none(self):
        """未知的 exec_type 返回 None，不猜测语义。"""
        task = _make_task(exec_type="unknown-type")
        self.assertIsNone(compute_next_run(task))


class TestDayNameToCron(TestCase):
    """星期名到 cron 数字的映射与运行锁 TTL 常量。"""

    def test_all_seven_days(self):
        """七天映射完整且周日对应 0。"""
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
        """运行锁 TTL 固定为一天。"""
        self.assertEqual(RUN_LOCK_TTL_SECONDS, 86400)


class TestConsumeExecCount(TestCase):
    """P1-4：exec_count 是剩余执行轮次配额，每实际执行一轮原子扣减一次，
    耗尽即禁用。历史口径只判 <=0 从不递减，"只跑 N 次"的任务无限执行。"""

    def test_quotas_consumed_one_per_round(self):
        """每执行一轮扣减一次配额，扣完返回 False 并归零。"""
        task = _make_task(exec_count=3)
        self.assertTrue(consume_exec_count(str(task.uuid)))
        self.assertTrue(consume_exec_count(str(task.uuid)))
        self.assertFalse(consume_exec_count(str(task.uuid)))
        task.refresh_from_db()
        self.assertEqual(task.exec_count, 0)

    def test_quota_exhaustion_disables_task(self):
        """配额耗尽时任务被自动禁用。"""
        task = _make_task(exec_count=1, enable=True)
        # exec_count=1 表示"最多跑 1 次"：这一次执行消耗后即耗尽，
        # 返回值语义是"消耗后是否仍有剩余配额"（耗尽那次为 False）。
        consumed = consume_exec_count(str(task.uuid))
        self.assertFalse(consumed)
        task.refresh_from_db()
        self.assertFalse(task.enable)
        self.assertEqual(task.exec_count, 0)

    def test_unlimited_task_never_disabled(self):
        """exec_count 为 None 表示不限次数，任务不会被禁用。"""
        task = _make_task(exec_count=None, enable=True)
        self.assertTrue(consume_exec_count(str(task.uuid)))
        self.assertTrue(consume_exec_count(str(task.uuid)))
        task.refresh_from_db()
        self.assertIsNone(task.exec_count)
        self.assertTrue(task.enable)

    def test_missing_task_raises_value_error(self):
        """任务不存在时抛 ValueError，不静默放行。"""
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
