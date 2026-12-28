"""worker 延迟队列的入队、到期提升与插件侧转发契约测试。"""
from __future__ import annotations

from unittest.mock import MagicMock


def test_task_queue_schedules_delayed_task_in_sorted_set(monkeypatch):
    """带延迟的任务写入有序集合并按到期时间排序，不进主列表。"""
    from src.apps.workers import task_queue

    client = MagicMock()
    monkeypatch.setattr(task_queue, '_redis', lambda: client)
    monkeypatch.setattr(task_queue.time, 'time', lambda: 1000.0)

    task_queue.TaskQueue.enqueue(
        'default',
        'tests.delayed',
        {'value': 1},
        idempotency_key='delayed-1',
        delay_seconds=30,
    )

    client.zadd.assert_called_once()
    delayed_key, members = client.zadd.call_args.args
    assert delayed_key.endswith(':delayed')
    assert list(members.values()) == [1030.0]
    client.lpush.assert_not_called()


def test_task_queue_promotes_due_delayed_tasks_before_dequeue(monkeypatch):
    """出队前先用 Lua 脚本把已到期的延迟任务提升进主队列。"""
    from src.apps.workers import task_queue

    client = MagicMock()
    client.brpop.return_value = None
    monkeypatch.setattr(task_queue, '_redis', lambda: client)
    monkeypatch.setattr(task_queue.time, 'time', lambda: 2000.0)

    assert task_queue.TaskQueue.dequeue('default', timeout=1) is None

    client.eval.assert_called_once()
    args = client.eval.call_args.args
    assert args[1] == 2
    assert args[2].endswith(':delayed')
    assert args[3].endswith('default')
    assert args[4] == 2000.0


def test_plugin_service_forwards_worker_delay_to_host_context():
    """插件侧的延迟入队参数原样转发到宿主 workers.enqueue。"""
    from src.plugin_sdk.context import PluginContext
    from src.plugin_sdk.service import PluginService

    calls = []

    class Gateway:
        """测试用的宿主网关桩，记录调用并放行 worker.enqueue 权限。"""

        permissions = frozenset({"worker.enqueue"})
        plugin_dir = ""

        def has_permission(self, permission):
            """判断声明的权限集合中是否包含指定权限。"""
            return permission in self.permissions

        def call(self, operation, *args, **kwargs):
            """记录一次宿主调用并返回固定任务 ID。"""
            calls.append((operation, args, kwargs))
            return "task-id"

    service = PluginService('sample-plugin')
    service.set_context(PluginContext("sample-plugin", Gateway()))

    assert service.host_enqueue_task(
        'default',
        'sample_plugin.poll',
        {'id': '1'},
        idempotency_key='poll-1',
        delay_seconds=20,
    ) == "task-id"

    assert calls == [(
        "workers.enqueue",
        ('default', 'sample_plugin.poll', {'id': '1'}),
        {"idempotency_key": "poll-1", "delay_seconds": 20},
    )]
