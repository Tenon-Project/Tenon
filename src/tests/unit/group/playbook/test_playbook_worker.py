"""Playbook worker 的入队契约、载荷校验与恢复扫描测试。"""
from datetime import timedelta
from unittest.mock import patch

import pytest
from django.utils import timezone

from src.tests.base import BaseTestCase


class PlaybookWorkerTests(BaseTestCase):
    """Playbook 异步执行链路的行为测试。"""

    def _run(self, *, status="pending"):
        """创建一个绑定到新建节点组的 PlaybookRun 记录。"""
        from src.apps.group.playbook.models import Playbook, PlaybookRun

        playbook = Playbook.objects.create(
            name=f"worker-playbook-{Playbook.objects.count()}",
            owner=self.admin_user,
        )
        group = self.create_group(f"worker-playbook-group-{Playbook.objects.count()}")
        return PlaybookRun.objects.create(
            playbook=playbook,
            target_group=group,
            started_by=self.admin_user,
            status=status,
        )

    def test_enqueue_uses_dedicated_queue_and_payload_bound_idempotency(self):
        """入队使用专用 playbook 队列，幂等键绑定 run 与 initial 阶段。"""
        from src.apps.group.playbook.tasks import enqueue_playbook_run

        run = self._run()
        with patch(
            "src.apps.group.playbook.tasks.TaskQueue.enqueue",
            return_value="worker-task",
        ) as enqueue:
            task_id = enqueue_playbook_run(run.uuid)

        self.assertEqual(task_id, "worker-task")
        enqueue.assert_called_once_with(
            queue="playbook",
            task_type="playbook.run",
            payload={"run_uuid": str(run.uuid)},
            idempotency_key=f"playbook:{run.uuid}:initial",
        )

    def test_worker_payload_rejects_unknown_and_invalid_fields(self):
        """worker 载荷解析拒绝未知字段与非法 UUID。"""
        from src.apps.group.playbook.tasks import PlaybookWorkerPayload

        with pytest.raises(ValueError, match="未知字段"):
            PlaybookWorkerPayload.parse({"run_uuid": "bad", "dispatch_anyway": True})
        with pytest.raises(ValueError, match="合法 UUID"):
            PlaybookWorkerPayload.parse({"run_uuid": "bad"})

    def test_terminal_run_is_idempotent_without_starting_runner(self):
        """已终态的 run 重复投递直接返回，不再启动 runner。"""
        from src.apps.group.playbook.tasks import execute_playbook_worker

        run = self._run(status="completed")
        with patch("src.apps.group.playbook.services.playbook_runner.PlaybookRunner") as runner:
            result = execute_playbook_worker({"run_uuid": str(run.uuid)})

        self.assertTrue(result["already_terminal"])
        runner.assert_not_called()

    def test_recovery_requeues_pending_and_only_very_stale_running_runs(self):
        """恢复扫描补投 pending 与超期 running，跳过新近 running 与未审批 blocked。"""
        from src.apps.core.guard.models import GuardRequest
        from src.apps.group.playbook.models import PlaybookRun
        from src.apps.group.playbook.tasks import recover_stale_playbook_runs

        pending = self._run(status="pending")
        stale_running = self._run(status="running")
        fresh_running = self._run(status="running")
        blocked = self._run(status="blocked")
        approved_blocked = self._run(status="blocked")
        now = timezone.now()
        PlaybookRun.objects.filter(uuid=pending.uuid).update(started_at=now - timedelta(minutes=2))
        PlaybookRun.objects.filter(uuid=stale_running.uuid).update(started_at=now - timedelta(hours=7))
        PlaybookRun.objects.filter(uuid=fresh_running.uuid).update(started_at=now - timedelta(hours=1))
        PlaybookRun.objects.filter(uuid=blocked.uuid).update(started_at=now - timedelta(days=1))
        PlaybookRun.objects.filter(uuid=approved_blocked.uuid).update(started_at=now - timedelta(days=1))
        guard = GuardRequest.objects.create(
            kind_id="cluster.playbook.run",
            requester_kind="user",
            requester_user_id=self.admin_user.id,
            risk=3,
            payload={"run_uuid": str(approved_blocked.uuid)},
            payload_hash="c" * 64,
            policy_snapshot={},
            status="approved",
            summary="playbook",
            idempotency_key="playbook-recovery-1",
        )

        with patch("src.apps.group.playbook.tasks.enqueue_playbook_run") as enqueue:
            count = recover_stale_playbook_runs(now=now)

        self.assertEqual(count, 3)
        calls = {str(call.args[0]): call.kwargs for call in enqueue.call_args_list}
        self.assertEqual(calls[str(pending.uuid)], {"recovery_token": ""})
        self.assertTrue(calls[str(stale_running.uuid)]["recovery_token"])
        self.assertNotIn(str(fresh_running.uuid), calls)
        self.assertNotIn(str(blocked.uuid), calls)
        self.assertEqual(
            calls[str(approved_blocked.uuid)],
            {"approval_request_uuid": guard.id},
        )

    def test_recovery_includes_dispatched_guard_request(self):
        """审批派发后状态已变 dispatched，恢复扫描仍须补投。"""
        from src.apps.core.guard.models import GuardRequest
        from src.apps.group.playbook.models import PlaybookRun
        from src.apps.group.playbook.tasks import recover_stale_playbook_runs

        run = self._run(status="blocked")
        now = timezone.now()
        PlaybookRun.objects.filter(uuid=run.uuid).update(
            started_at=now - timedelta(days=1),
        )
        guard = GuardRequest.objects.create(
            kind_id="cluster.playbook.run",
            requester_kind="user",
            requester_user_id=self.admin_user.id,
            risk=3,
            payload={"run_uuid": str(run.uuid)},
            payload_hash="d" * 64,
            policy_snapshot={},
            status="dispatched",
            summary="playbook",
            idempotency_key="playbook-recovery-dispatched",
        )

        with patch("src.apps.group.playbook.tasks.enqueue_playbook_run") as enqueue:
            count = recover_stale_playbook_runs(now=now)

        self.assertEqual(count, 1)
        enqueue.assert_called_once_with(
            run.uuid,
            approval_request_uuid=guard.id,
        )

    def test_builtin_runtime_registers_playbook_queue_handler_and_recovery(self):
        """内置运行时注册 playbook 队列、handler 与恢复扫描周期任务。"""
        from src.apps.scheduler.registration import register_builtin_scheduler_jobs
        from src.apps.workers.runtime import DEFAULT_EMBEDDED_QUEUES, DEFAULT_STANDALONE_QUEUES
        from src.apps.workers.task_queue import get_handler

        jobs = []

        class Registrar:
            """记录调度任务注册调用的桩对象。"""

            def add_interval_job(self, func, job_id, seconds, *, owner="scheduler"):
                """记录一个间隔任务及其周期与 owner。"""
                jobs.append((job_id, seconds, owner, func))

            def add_cron_job(self, func, job_id, **kwargs):
                """记录一个 cron 任务及其参数。"""
                jobs.append((job_id, kwargs, "scheduler", func))

        register_builtin_scheduler_jobs(Registrar())

        self.assertIn("playbook", DEFAULT_EMBEDDED_QUEUES)
        self.assertIn("playbook", DEFAULT_STANDALONE_QUEUES)
        self.assertIsNotNone(get_handler("playbook.run"))
        self.assertIn(
            ("playbook.recover_stale_runs", 60, "playbook"),
            [(job_id, interval, owner) for job_id, interval, owner, _ in jobs],
        )
