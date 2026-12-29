"""插件宿主 SchedulerPort 单元测试。

验证通用调度端口的核心契约：
- 命名空间化的 job_id（plugin:<plugin_id>:<job_id>）
- 命中 tick 时入队 worker（不内联执行 payload）
- 幂等键格式 sched:<plugin_id>:<job_id>:<tick_ts>
- 单实例锁防止重复派发
- 跨插件注销被拒绝
- manifest 校验拒绝未知字段
- schedule 字段：interval_seconds 与 cron 互斥
"""
from __future__ import annotations

import time
from typing import Any
from unittest.mock import patch

import pytest

from src.apps.plugin.core.port_adapters import SchedulerPortAdapter, _InProcessSchedulerRunner
from src.apps.plugin.ports.scheduler import (
    CronSchedule,
    IntervalSchedule,
    SchedulerJobSpec,
)


class _FakeRunner:
    """假调度 Runner：记录 interval/cron 注册与移除调用，支持手动触发。"""

    def __init__(self):
        """初始化调用记录与 job 存储。"""
        self.interval_calls: list[dict[str, Any]] = []
        self.cron_calls: list[dict[str, Any]] = []
        self.removed: list[str] = []
        self._jobs: dict[str, callable] = {}

    def add_interval_job(self, func, job_id, seconds, *, owner='scheduler'):
        """记录 interval job 注册请求。"""
        self.interval_calls.append({
            'func': func, 'job_id': job_id, 'seconds': seconds, 'owner': owner,
        })
        self._jobs[job_id] = func

    def add_cron_job(self, func, job_id, *, hour='*', minute='0', day_of_week='*', owner='scheduler'):
        """记录 cron job 注册请求。"""
        self.cron_calls.append({
            'func': func, 'job_id': job_id, 'hour': hour, 'minute': minute,
            'day_of_week': day_of_week, 'owner': owner,
        })
        self._jobs[job_id] = func

    def remove_job(self, job_id):
        """记录移除请求并返回 job 是否存在。"""
        self.removed.append(job_id)
        return self._jobs.pop(job_id, None) is not None

    def fire(self, job_id):
        """手动触发已注册的 job 回调。"""
        self._jobs[job_id]()


class _FakeScheduler:
    """假 APScheduler：记录 start/shutdown 调用与运行状态。"""

    def __init__(self):
        """初始化运行状态与调用计数。"""
        self.running = False
        self.start_calls = 0
        self.shutdown_calls = 0

    def start(self):
        """标记调度器为运行中。"""
        self.start_calls += 1
        self.running = True

    def shutdown(self, *, wait=False):
        """标记调度器停止并记录调用。"""
        self.shutdown_calls += 1
        self.running = False


class _FakeSchedulerLock:
    """假分布式锁：按预置结果响应 acquire 并记录各调用次数。"""

    def __init__(self, *, acquire_result: bool):
        """初始化预置的 acquire 结果与调用计数。"""
        self.acquire_result = acquire_result
        self.acquire_calls = 0
        self.refresh_calls = 0
        self.release_calls = 0

    def acquire(self) -> bool:
        """返回预置的获取锁结果。"""
        self.acquire_calls += 1
        return self.acquire_result

    def refresh(self) -> bool:
        """记录续期调用并恒返回成功。"""
        self.refresh_calls += 1
        return True

    def release(self) -> bool:
        """记录释放调用并恒返回成功。"""
        self.release_calls += 1
        return True


class _FakeTaskQueue:
    """假任务队列：类级记录入队请求并返回伪任务 ID。"""

    enqueued: list[dict[str, Any]] = []

    @classmethod
    def enqueue(cls, *, queue, task_type, payload, idempotency_key=None):
        """记录入队请求并返回伪任务 ID。"""
        cls.enqueued.append({
            'queue': queue,
            'task_type': task_type,
            'payload': dict(payload),
            'idempotency_key': idempotency_key,
        })
        return f"task-{len(cls.enqueued)}"

    @classmethod
    def reset(cls):
        """清空入队记录。"""
        cls.enqueued = []


@pytest.fixture
def fake_runner():
    """提供假调度 Runner。"""
    return _FakeRunner()


@pytest.fixture
def fake_queue():
    """提供清空后的假任务队列。"""
    _FakeTaskQueue.reset()
    return _FakeTaskQueue


@pytest.fixture
def adapter(fake_runner, fake_queue):
    """提供绑定假 Runner 与假队列的调度端口适配器，用毕重置单例。"""
    SchedulerPortAdapter.reset()
    instance = SchedulerPortAdapter(runner=fake_runner, task_queue_cls=fake_queue, queue_grant_resolver=lambda spec: None)
    yield instance
    SchedulerPortAdapter.reset()


class TestSchedulerPortAdapter:
    """SchedulerPortAdapter 行为测试：单实例锁、命名空间注册与注销隔离。"""

    def test_in_process_runner_requires_single_instance_lock(self):
        """进程内 Runner 启动必须取得单实例锁，停止时释放。"""
        denied_lock = _FakeSchedulerLock(acquire_result=False)
        denied_scheduler = _FakeScheduler()
        denied_runner = _InProcessSchedulerRunner(lock=denied_lock)
        denied_runner._scheduler = denied_scheduler

        assert denied_runner.start() is False
        assert denied_lock.acquire_calls == 1
        assert denied_scheduler.start_calls == 0

        acquired_lock = _FakeSchedulerLock(acquire_result=True)
        acquired_scheduler = _FakeScheduler()
        acquired_runner = _InProcessSchedulerRunner(lock=acquired_lock)
        acquired_runner._scheduler = acquired_scheduler

        assert acquired_runner.start() is True
        assert acquired_lock.acquire_calls == 1
        assert acquired_scheduler.start_calls == 1

        acquired_runner.stop()
        assert acquired_scheduler.shutdown_calls == 1
        assert acquired_lock.release_calls == 1

    def test_register_namespaced_job_enqueues_via_worker(self, adapter, fake_runner, fake_queue):
        """带插件命名空间注册 interval job：触发后按幂等键经 worker 入队。"""
        spec = SchedulerJobSpec(
            plugin_id='plugin-a',
            job_id='heartbeat',
            schedule=IntervalSchedule(seconds=1),
            task_type='plugin_a.tick',
            payload={'foo': 'bar'},
        )
        adapter.register_job(spec)

        assert len(fake_runner.interval_calls) == 1
        registration = fake_runner.interval_calls[0]
        assert registration['job_id'] == 'plugin:plugin-a:heartbeat'
        assert registration['seconds'] == 1
        assert registration['owner'] == 'plugin-a'

        with patch('time.time', return_value=1_700_000_000):
            fake_runner.fire('plugin:plugin-a:heartbeat')

        assert len(fake_queue.enqueued) == 1
        enqueued = fake_queue.enqueued[0]
        assert enqueued['queue'] == 'plugin-scheduler'
        assert enqueued['task_type'] == 'plugin_a.tick'
        assert enqueued['payload'] == {'foo': 'bar'}
        assert enqueued['idempotency_key'] == 'sched:plugin-a:heartbeat:1700000000'

    def test_single_instance_lock_prevents_double_dispatch(self, adapter, fake_runner, fake_queue):
        """两次同 tick 触发的等价：同一 idempotency_key 被 TaskQueue 去重。

        通过实际 Redis 的 SETNX 行为已在 TaskQueue 层验证；
        本测试断言两次 tick 在同一秒内传入同一 idempotency_key（lock 由 TaskQueue 保证）。
        """
        spec = SchedulerJobSpec(
            plugin_id='plugin-a',
            job_id='heartbeat',
            schedule=IntervalSchedule(seconds=1),
            task_type='plugin_a.tick',
            payload={},
        )
        adapter.register_job(spec)

        with patch('time.time', return_value=1_700_000_000):
            fake_runner.fire('plugin:plugin-a:heartbeat')
            fake_runner.fire('plugin:plugin-a:heartbeat')

        keys = [item['idempotency_key'] for item in fake_queue.enqueued]
        assert keys == [
            'sched:plugin-a:heartbeat:1700000000',
            'sched:plugin-a:heartbeat:1700000000',
        ]

        with patch('time.time', return_value=1_700_000_001):
            fake_runner.fire('plugin:plugin-a:heartbeat')
        assert fake_queue.enqueued[-1]['idempotency_key'] == 'sched:plugin-a:heartbeat:1700000001'

    def test_unregister_only_own_jobs(self, adapter, fake_runner):
        """只能注销自己命名空间下的 job，越权注销抛权限错误且不影响他人任务。"""
        adapter.register_job(SchedulerJobSpec(
            plugin_id='plugin-a',
            job_id='shared-name',
            schedule=IntervalSchedule(seconds=60),
            task_type='plugin_a.t',
            payload={},
        ))
        adapter.register_job(SchedulerJobSpec(
            plugin_id='plugin-b',
            job_id='shared-name',
            schedule=IntervalSchedule(seconds=60),
            task_type='plugin_b.t',
            payload={},
        ))

        with pytest.raises(PermissionError, match='无权'):
            adapter.unregister_job('plugin-attacker', 'shared-name')

        adapter.unregister_job('plugin-a', 'shared-name')
        assert adapter.list_jobs('plugin-a') == ()
        assert {spec.job_id for spec in adapter.list_jobs('plugin-b')} == {'shared-name'}
        assert 'plugin:plugin-a:shared-name' in fake_runner.removed
        assert 'plugin:plugin-b:shared-name' not in fake_runner.removed

        adapter.unregister_job('plugin-c', 'job-that-never-existed')

    def test_list_jobs_returns_only_owned(self, adapter):
        """job 列表只返回指定插件自己注册的任务。"""
        adapter.register_job(SchedulerJobSpec(
            plugin_id='plugin-a', job_id='j1',
            schedule=IntervalSchedule(seconds=10), task_type='a.t1', payload={},
        ))
        adapter.register_job(SchedulerJobSpec(
            plugin_id='plugin-a', job_id='j2',
            schedule=CronSchedule(hour='*', minute='0'), task_type='a.t2', payload={},
        ))
        adapter.register_job(SchedulerJobSpec(
            plugin_id='plugin-b', job_id='j3',
            schedule=IntervalSchedule(seconds=5), task_type='b.t', payload={},
        ))

        jobs_a = adapter.list_jobs('plugin-a')
        assert {spec.job_id for spec in jobs_a} == {'j1', 'j2'}
        assert all(spec.plugin_id == 'plugin-a' for spec in jobs_a)

    def test_register_cron_schedule(self, adapter, fake_runner, fake_queue):
        """cron job 的 hour/minute/day_of_week 完整注册，触发后入队载荷与幂等键正确。"""
        spec = SchedulerJobSpec(
            plugin_id='plugin-c',
            job_id='nightly',
            schedule=CronSchedule(hour='2', minute='30', day_of_week='mon-fri'),
            task_type='plugin_c.nightly',
            payload={'mode': 'full'},
        )
        adapter.register_job(spec)
        assert len(fake_runner.cron_calls) == 1
        assert fake_runner.cron_calls[0]['hour'] == '2'
        assert fake_runner.cron_calls[0]['minute'] == '30'
        assert fake_runner.cron_calls[0]['day_of_week'] == 'mon-fri'
        with patch('time.time', return_value=1_700_000_500):
            fake_runner.fire('plugin:plugin-c:nightly')
        assert fake_queue.enqueued[0]['idempotency_key'] == 'sched:plugin-c:nightly:1700000500'
        assert fake_queue.enqueued[0]['payload'] == {'mode': 'full'}

    def test_register_duplicate_rejected(self, adapter):
        """同一插件重复注册同名 job 被拒绝。"""
        spec = SchedulerJobSpec(
            plugin_id='plugin-a', job_id='only-once',
            schedule=IntervalSchedule(seconds=30), task_type='a.t', payload={},
        )
        adapter.register_job(spec)
        with pytest.raises(ValueError):
            adapter.register_job(spec)

    def test_register_job_with_replace_overwrites_own_definition(self, adapter):
        """插件重载时可用 replace 覆盖自身旧定义，不产生重复 job。"""
        first = SchedulerJobSpec(
            plugin_id='plugin-a', job_id='reload-me',
            schedule=IntervalSchedule(seconds=30), task_type='a.t', payload={'v': 1},
        )
        second = SchedulerJobSpec(
            plugin_id='plugin-a', job_id='reload-me',
            schedule=IntervalSchedule(seconds=60), task_type='a.t2', payload={'v': 2},
        )
        adapter.register_job(first)
        adapter.register_job(second, replace=True)

        jobs = adapter.list_jobs('plugin-a')
        assert len(jobs) == 1
        assert jobs[0].task_type == 'a.t2'
        assert jobs[0].schedule == IntervalSchedule(seconds=60)

    def test_replace_does_not_affect_other_plugins_namespace(self, adapter):
        """job id 含插件命名空间，replace 不会覆盖其它插件的同名 job。"""
        adapter.register_job(SchedulerJobSpec(
            plugin_id='plugin-a', job_id='shared-id',
            schedule=IntervalSchedule(seconds=30), task_type='a.t', payload={},
        ))
        adapter.register_job(
            SchedulerJobSpec(
                plugin_id='plugin-b', job_id='shared-id',
                schedule=IntervalSchedule(seconds=45), task_type='b.t', payload={},
            ),
            replace=True,
        )

        own_a = adapter.list_jobs('plugin-a')
        own_b = adapter.list_jobs('plugin-b')
        assert len(own_a) == 1 and own_a[0].task_type == 'a.t'
        assert len(own_b) == 1 and own_b[0].task_type == 'b.t'

    def test_failed_replace_restores_previous_job(self, adapter):
        """替换失败时必须保留旧 job，不能留下"插件失去定时任务"的空窗。"""
        original = SchedulerJobSpec(
            plugin_id='plugin-a', job_id='keep-on-failure',
            schedule=IntervalSchedule(seconds=30), task_type='a.original', payload={},
        )
        adapter.register_job(original)
        # 非 Interval/Cron 的 schedule 会触发 "不支持的调度类型"。
        broken = SchedulerJobSpec(
            plugin_id='plugin-a', job_id='keep-on-failure',
            schedule=IntervalSchedule(seconds=30), task_type='a.broken', payload={},
        )
        object.__setattr__(broken, 'schedule', object())

        with pytest.raises(ValueError):
            adapter.register_job(broken, replace=True)

        jobs = adapter.list_jobs('plugin-a')
        assert len(jobs) == 1
        assert jobs[0].task_type == 'a.original'


class TestSchedulerJobSpecDataclass:
    """SchedulerJobSpec 数据类测试：冻结语义与字段校验。"""

    def test_frozen(self):
        """SchedulerJobSpec 为冻结数据类，构造后字段不可修改。"""
        spec = SchedulerJobSpec(
            plugin_id='p', job_id='j',
            schedule=IntervalSchedule(seconds=1), task_type='t', payload={},
        )
        with pytest.raises(Exception):
            spec.plugin_id = 'other'  # type: ignore[misc]

    def test_validates_required_fields(self):
        """缺失 plugin_id、job_id、task_type 或非法 schedule 类型均被拒绝。"""
        with pytest.raises(ValueError):
            SchedulerJobSpec(
                plugin_id='', job_id='j',
                schedule=IntervalSchedule(seconds=1), task_type='t', payload={},
            )
        with pytest.raises(ValueError):
            SchedulerJobSpec(
                plugin_id='p', job_id='',
                schedule=IntervalSchedule(seconds=1), task_type='t', payload={},
            )
        with pytest.raises(ValueError):
            SchedulerJobSpec(
                plugin_id='p', job_id='j',
                schedule='not-a-schedule', task_type='t', payload={},  # type: ignore[arg-type]
            )
        with pytest.raises(ValueError):
            SchedulerJobSpec(
                plugin_id='p', job_id='j',
                schedule=IntervalSchedule(seconds=1), task_type='', payload={},
            )

    def test_interval_validates_positive(self):
        """interval 秒数必须为正数，0 与负值被拒绝。"""
        with pytest.raises(ValueError):
            IntervalSchedule(seconds=0)
        with pytest.raises(ValueError):
            IntervalSchedule(seconds=-5)


class TestManifestSchedulerJobs:
    """manifest 校验测试 — 覆盖未知字段拒绝和 interval/cron 互斥规则。"""

    def _base_manifest(self, *, scheduler_jobs):
        """构造含 scheduler.register 与 worker.enqueue 权限的测试 manifest 骨架。"""
        from src.apps.plugin.tests import perm_decl
        return {
            'id': 'sched-plugin',
            'name': 'Scheduler Plugin',
            'version': '1.0.0',
            'api_version': 2,
            'sdk_version': '^3.0',
            'permissions': [perm_decl('plugin.scheduler.register'), perm_decl('worker.enqueue')],
            'scheduler_jobs': scheduler_jobs,
        }

    def test_manifest_scheduler_jobs_unknown_fields_rejected(self):
        """job 声明中的未知字段被 manifest 校验拒绝。"""
        from src.apps.plugin.core.loader import PluginLoader
        loader = PluginLoader()
        manifest = self._base_manifest(scheduler_jobs=[{
            'id': 'job-a',
            'schedule': {'interval_seconds': 60},
            'task_type': 'plugin.t',
            'payload': {},
            'unknown_field': 'bogus',
        }])
        with pytest.raises(ValueError, match='未知字段'):
            loader._validate_manifest(manifest)

    def test_manifest_scheduler_jobs_unknown_schedule_field_rejected(self):
        """schedule 子对象中的未知字段同样被拒绝。"""
        from src.apps.plugin.core.loader import PluginLoader
        loader = PluginLoader()
        manifest = self._base_manifest(scheduler_jobs=[{
            'id': 'job-a',
            'schedule': {'interval_seconds': 60, 'rogue_key': 1},
            'task_type': 'plugin.t',
            'payload': {},
        }])
        with pytest.raises(ValueError, match='未知字段'):
            loader._validate_manifest(manifest)

    def test_manifest_interval_and_cron_mutually_exclusive(self):
        """interval_seconds 与 cron 互斥：同时声明或都不声明均被拒绝。"""
        from src.apps.plugin.core.loader import PluginLoader
        loader = PluginLoader()
        manifest_both = self._base_manifest(scheduler_jobs=[{
            'id': 'job-a',
            'schedule': {'interval_seconds': 60, 'cron': {'hour': '*', 'minute': '0'}},
            'task_type': 'plugin.t',
            'payload': {},
        }])
        with pytest.raises(ValueError, match='interval_seconds.*cron'):
            loader._validate_manifest(manifest_both)

        manifest_neither = self._base_manifest(scheduler_jobs=[{
            'id': 'job-a',
            'schedule': {},
            'task_type': 'plugin.t',
            'payload': {},
        }])
        with pytest.raises(ValueError, match='interval_seconds.*cron'):
            loader._validate_manifest(manifest_neither)

    def test_manifest_requires_scheduler_register_permission(self):
        """声明 scheduler_jobs 必须同时具备 plugin.scheduler.register 权限。"""
        from src.apps.plugin.core.loader import PluginLoader
        from src.apps.plugin.tests import perm_decl
        loader = PluginLoader()
        manifest = {
            'id': 'sched-plugin',
            'name': 'Scheduler Plugin',
            'version': '1.0.0',
            'api_version': 2,
            'sdk_version': '^3.0',
            'permissions': [perm_decl('worker.enqueue')],
            'scheduler_jobs': [{
                'id': 'job-a',
                'schedule': {'interval_seconds': 60},
                'task_type': 'plugin.t',
                'payload': {},
            }],
        }
        with pytest.raises(ValueError, match='plugin.scheduler.register'):
            loader._validate_manifest(manifest)

    def test_manifest_accepts_valid_interval_and_cron(self):
        """合法的 interval 与 cron 声明通过 manifest 校验。"""
        from src.apps.plugin.core.loader import PluginLoader
        loader = PluginLoader()
        manifest = self._base_manifest(scheduler_jobs=[
            {
                'id': 'job-interval',
                'schedule': {'interval_seconds': 30},
                'task_type': 'plugin.t1',
                'payload': {'k': 1},
            },
            {
                'id': 'job-cron',
                'schedule': {'cron': {'hour': '3', 'minute': '15'}},
                'task_type': 'plugin.t2',
                'payload': {},
                'single_instance': False,
            },
        ])
        loader._validate_manifest(manifest)
        assert manifest['scheduler_jobs'][0]['schedule'] == {'interval_seconds': 30}
        assert manifest['scheduler_jobs'][1]['schedule']['cron']['hour'] == '3'
        assert manifest['scheduler_jobs'][1]['single_instance'] is False
