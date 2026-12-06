"""集群联邦执行接入 Guard 的测试。"""
from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import patch

from src.apps.group.commandExecution.guard_handlers import FederationExecuteGuard


def test_federation_guard_execute_enqueues_worker():
    """Guard 通过后按冻结载荷入队联邦执行。"""
    payload = {
        "federation_uuid": "federation-1",
        "execution_id": "execution-1",
        "user_id": 7,
        "shell": "echo ok",
        "base_path": "/tmp",
        "strategy": {"batch_size": 1},
        "abort_on_failure": True,
        "group_ids": (1, 2),
    }
    ctx = SimpleNamespace(
        guard_id="00000000-0000-0000-0000-000000000099",
        payload=payload,
        actor=SimpleNamespace(user_id=7),
    )

    with (
        patch("src.apps.workers.task_queue.TaskQueue.enqueue") as enqueue,
        patch(
            "src.apps.group.manager.models.ClusterFederation.objects.filter",
            return_value=SimpleNamespace(exists=lambda: True),
        ),
    ):
        result = FederationExecuteGuard().execute(ctx)

    assert result.ok is True
    assert result.accepted is True
    kwargs = enqueue.call_args.kwargs
    assert kwargs["queue"] == "command_dispatch"
    assert kwargs["task_type"] == "cluster_federation.execute"
    assert kwargs["task_id"] == "execution-1"
    assert kwargs["payload"]["shell"] == "echo ok"
