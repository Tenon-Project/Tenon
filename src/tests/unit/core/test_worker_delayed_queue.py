from __future__ import annotations

from unittest.mock import MagicMock


def test_task_queue_schedules_delayed_task_in_sorted_set(monkeypatch):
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
    from src.plugin_sdk.context import PluginContext
    from src.plugin_sdk.service import PluginService

    calls = []

    class Gateway:
        permissions = frozenset({"worker.enqueue"})
        plugin_dir = ""

        def has_permission(self, permission):
            return permission in self.permissions

        def call(self, operation, *args, **kwargs):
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
