from datetime import timedelta
from unittest.mock import MagicMock, patch

import pytest
from django.utils import timezone

from src.tests.base import BaseTestCase


class PlaybookWorkerTests(BaseTestCase):
    def _run(self, *, status="pending"):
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
        from src.apps.group.playbook.tasks import PlaybookWorkerPayload

        with pytest.raises(ValueError, match="未知字段"):
            PlaybookWorkerPayload.parse({"run_uuid": "bad", "dispatch_anyway": True})
        with pytest.raises(ValueError, match="合法 UUID"):
            PlaybookWorkerPayload.parse({"run_uuid": "bad"})

    def test_terminal_run_is_idempotent_without_starting_runner(self):
        from src.apps.group.playbook.tasks import execute_playbook_worker

        run = self._run(status="completed")
        with patch("src.apps.group.playbook.services.playbook_runner.PlaybookRunner") as runner:
            result = execute_playbook_worker({"run_uuid": str(run.uuid)})

        self.assertTrue(result["already_terminal"])
        runner.assert_not_called()

    def test_recovery_requeues_pending_and_only_very_stale_running_runs(self):
        from src.apps.core.approval.models import ApprovalRequest, ApprovalStatus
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
        approval = ApprovalRequest.objects.create(
            subject_type="playbook_run",
            subject_id=str(approved_blocked.uuid),
            requester_id=self.admin_user.id,
            status=ApprovalStatus.APPROVED,
            execution_task_uuid="00000000-0000-0000-0000-000000000099",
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
            {"approval_request_uuid": approval.uuid},
        )

    def test_builtin_runtime_registers_playbook_queue_handler_and_recovery(self):
        from src.apps.scheduler.registration import register_builtin_scheduler_jobs
        from src.apps.workers.runtime import DEFAULT_EMBEDDED_QUEUES, DEFAULT_STANDALONE_QUEUES
        from src.apps.workers.task_queue import get_handler

        jobs = []

        class Registrar:
            def add_interval_job(self, func, job_id, seconds, *, owner="scheduler"):
                jobs.append((job_id, seconds, owner, func))

            def add_cron_job(self, func, job_id, **kwargs):
                jobs.append((job_id, kwargs, "scheduler", func))

        register_builtin_scheduler_jobs(Registrar())

        self.assertIn("playbook", DEFAULT_EMBEDDED_QUEUES)
        self.assertIn("playbook", DEFAULT_STANDALONE_QUEUES)
        self.assertIsNotNone(get_handler("playbook.run"))
        self.assertIn(
            ("playbook.recover_stale_runs", 60, "playbook"),
            [(job_id, interval, owner) for job_id, interval, owner, _ in jobs],
        )
