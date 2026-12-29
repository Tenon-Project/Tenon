"""SchedulerPort 隔离安全测试。

每个测试都是安全边界：跨插件越权、缺少权限、未知载荷字段拒绝。
"""
from __future__ import annotations

import pytest

from src.plugin_sdk.testing import FakeHost
from src.apps.plugin.core.port_adapters import SchedulerPortAdapter
from src.apps.plugin.ports.scheduler import (
    IntervalSchedule,
    SchedulerJobSpec,
)


class _FakeRunner:
    """伪调度执行器：用字典记录已注册任务。"""

    def __init__(self):
        """初始化空任务表。"""
        self.jobs: dict[str, callable] = {}

    def add_interval_job(self, func, job_id, seconds, *, owner='scheduler'):
        """登记固定间隔任务。"""
        self.jobs[job_id] = func

    def add_cron_job(self, func, job_id, *, hour='*', minute='0', day_of_week='*', owner='scheduler'):
        """登记 Cron 任务。"""
        self.jobs[job_id] = func

    def remove_job(self, job_id):
        """移除任务并返回是否存在。"""
        return self.jobs.pop(job_id, None) is not None


class _FakeTaskQueue:
    """伪任务队列：入队一律返回固定任务 id。"""

    @classmethod
    def enqueue(cls, **kwargs):
        """入队并返回 'task-id'。"""
        return 'task-id'


@pytest.fixture
def adapter():
    """构造并复位调度端口适配器，供各用例使用。"""
    SchedulerPortAdapter.reset()
    instance = SchedulerPortAdapter(runner=_FakeRunner(), task_queue_cls=_FakeTaskQueue, queue_grant_resolver=lambda spec: None)
    yield instance
    SchedulerPortAdapter.reset()


@pytest.mark.security
class TestSchedulerPortIsolation:
    """跨插件隔离与越权拒绝。"""

    def test_owner_finalizer_allows_reregister_without_removing_neighbor(self, adapter: SchedulerPortAdapter) -> None:
        """宿主清理后可重注册本插件任务，相邻插件任务保持原样。"""
        from src.apps.plugin.core.loader import PluginLoader

        own = SchedulerJobSpec(plugin_id='runtime-owner', job_id='tick', schedule=IntervalSchedule(seconds=60), task_type='runtime.tick', payload={})
        neighbor = SchedulerJobSpec(plugin_id='runtime-neighbor', job_id='tick', schedule=IntervalSchedule(seconds=60), task_type='neighbor.tick', payload={})
        adapter.register_job(own)
        adapter.register_job(neighbor)
        PluginLoader._unregister_owned_runtime_resources('runtime-owner')
        PluginLoader._unregister_owned_runtime_resources('runtime-owner')
        assert adapter.list_jobs('runtime-owner') == ()
        assert adapter.list_jobs('runtime-neighbor') == (neighbor,)
        adapter.register_job(own)
        assert adapter.list_jobs('runtime-owner') == (own,)
        assert set(adapter._runner.jobs) == {'plugin:runtime-owner:tick', 'plugin:runtime-neighbor:tick'}

    def test_plugin_cannot_unregister_other_plugin_job(self, adapter):
        """插件不得注销其他插件的任务（跨插件越权拒绝）。"""
        adapter.register_job(SchedulerJobSpec(
            plugin_id='plugin-victim',
            job_id='critical-cleanup',
            schedule=IntervalSchedule(seconds=300),
            task_type='victim.cleanup',
            payload={},
        ))

        with pytest.raises(PermissionError, match='无权'):
            adapter.unregister_job('plugin-attacker', 'critical-cleanup')

        remaining = adapter.list_jobs('plugin-victim')
        assert len(remaining) == 1
        assert remaining[0].job_id == 'critical-cleanup'

    def test_plugin_list_jobs_does_not_leak_other_plugin_jobs(self, adapter):
        """列任务视图不得泄漏其他插件的任务与载荷。"""
        adapter.register_job(SchedulerJobSpec(
            plugin_id='plugin-victim',
            job_id='secret-job',
            schedule=IntervalSchedule(seconds=60),
            task_type='victim.t',
            payload={'secret': 'sensitive'},
        ))
        adapter.register_job(SchedulerJobSpec(
            plugin_id='plugin-attacker',
            job_id='own-job',
            schedule=IntervalSchedule(seconds=60),
            task_type='attacker.t',
            payload={},
        ))

        attacker_view = adapter.list_jobs('plugin-attacker')
        assert {spec.job_id for spec in attacker_view} == {'own-job'}
        for spec in attacker_view:
            assert spec.plugin_id == 'plugin-attacker'

    def test_register_without_permission_denied(self):
        """host_register_scheduler_job 必须执行 _require_permission 检查。"""
        from src.plugin_sdk import PluginService

        class _Plugin(PluginService):
            """测试插件：空生命周期钩子。"""

            def on_load(self):
                """加载钩子（无操作）。"""
                pass

        plugin = _Plugin()
        plugin.plugin_id = 'untrusted-plugin'
        context = FakeHost(plugin_id='untrusted-plugin').grant('worker.enqueue').context()
        plugin.set_context(context)

        with pytest.raises(PermissionError, match='plugin.scheduler.register'):
            plugin.host_register_scheduler_job(
                job_id='evil-job',
                schedule=IntervalSchedule(seconds=1),
                task_type='evil.t',
                payload={},
            )

    def test_register_accepts_manifest_style_interval_schedule(self):
        """SDK 边界应把 manifest 风格 schedule 转为宿主不可变 DTO。"""
        from src.plugin_sdk import PluginService

        class _Plugin(PluginService):
            """测试插件：空生命周期钩子。"""

            def on_load(self):
                """加载钩子（无操作）。"""
                pass

        class _Port:
            """伪调度端口：记录注册的 spec。"""

            def __init__(self):
                """初始化空 spec 列表。"""
                self.specs = []

            def register_job(self, spec, *, replace: bool = False):
                """记录注册的 spec。"""
                self.specs.append(spec)

        plugin = _Plugin()
        plugin.plugin_id = 'trusted-plugin'
        context = FakeHost(plugin_id='trusted-plugin').grant('plugin.scheduler.register').context()
        plugin.set_context(context)
        port = _Port()
        plugin._get_scheduler_port = lambda: port

        plugin.host_register_scheduler_job(
            job_id='cleanup',
            schedule={'interval_seconds': 30},
            task_type='trusted.cleanup',
            payload={'kind': 'expired'},
        )

        assert len(port.specs) == 1
        spec = port.specs[0]
        assert spec.plugin_id == 'trusted-plugin'
        assert spec.job_id == 'cleanup'
        assert spec.schedule == IntervalSchedule(seconds=30)
        assert spec.payload == {'kind': 'expired'}

    def test_register_rejects_unknown_schedule_fields(self):
        """SDK 动态注册和 manifest 一样默认拒绝未知 schedule 字段。"""
        from src.plugin_sdk import PluginService

        class _Plugin(PluginService):
            """测试插件：空生命周期钩子。"""

            def on_load(self):
                """加载钩子（无操作）。"""
                pass

        plugin = _Plugin()
        plugin.plugin_id = 'trusted-plugin'
        context = FakeHost(plugin_id='trusted-plugin').grant('plugin.scheduler.register').context()
        plugin.set_context(context)

        with pytest.raises(ValueError, match='未知字段'):
            plugin.host_register_scheduler_job(
                job_id='cleanup',
                schedule={'interval_seconds': 30, 'exec_as_user': 'root'},
                task_type='trusted.cleanup',
                payload={},
            )

    def test_unregister_without_permission_denied(self):
        """无管理权限时注销与列任务均被拒绝。"""
        from src.plugin_sdk import PluginService

        class _Plugin(PluginService):
            """测试插件：空生命周期钩子。"""

            def on_load(self):
                """加载钩子（无操作）。"""
                pass

        plugin = _Plugin()
        plugin.plugin_id = 'untrusted-plugin'
        context = FakeHost(plugin_id='untrusted-plugin').grant('plugin.scheduler.register').context()
        plugin.set_context(context)

        with pytest.raises(PermissionError, match='plugin.scheduler.manage'):
            plugin.host_unregister_scheduler_job('job-a')

        with pytest.raises(PermissionError, match='plugin.scheduler.manage'):
            plugin.host_list_scheduler_jobs()

    def test_payload_validates_unknown_fields(self):
        """manifest 中 scheduler_jobs[*] 包含未知字段必须被拒绝。"""
        from src.apps.plugin.core.loader import PluginLoader
        from src.apps.plugin.tests import perm_decl

        loader = PluginLoader()
        manifest = {
            'id': 'mal-plugin',
            'name': 'Malicious',
            'version': '1.0.0',
            'api_version': 2,
            'sdk_version': '^3.0',
            'permissions': [perm_decl('plugin.scheduler.register'), perm_decl('worker.enqueue')],
            'scheduler_jobs': [{
                'id': 'job-a',
                'schedule': {'interval_seconds': 60},
                'task_type': 'mal.t',
                'payload': {},
                'priority': 'ROOT',
                'exec_as_user': 'root',
            }],
        }
        with pytest.raises(ValueError, match='未知字段'):
            loader._validate_manifest(manifest)

    def test_spec_payload_must_be_mapping(self):
        """spec 载荷必须是映射，非映射被拒绝。"""
        with pytest.raises(ValueError, match='mapping'):
            SchedulerJobSpec(
                plugin_id='p', job_id='j',
                schedule=IntervalSchedule(seconds=10),
                task_type='t',
                payload='not-a-dict',  # type: ignore[arg-type]
            )
