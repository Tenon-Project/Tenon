"""集群动作可追踪执行链集成测试。"""
from unittest.mock import patch

from src.tests.base import BaseTestCase

from src.apps.group.commandExecution.models import ClusterExecute
from src.apps.group.manager.repositories.node_membership_repository import (
    node_membership_repo,
)


class ClusterActionExecutionApiTests(BaseTestCase):
    """集群动作提交 API：落库、幂等、冲突拒绝与 worker 重投递回归。"""

    def setUp(self):
        """创建目标集群、成员节点并以管理员身份认证。"""
        super().setUp()
        self.group = self.create_group("tracked-action-group")
        self.node = self.create_node("tracked-action-node")
        node_membership_repo.add_node_to_group(
            self.node,
            self.group,
            primary=True,
        )
        self.auth_client()

    def _payload(self, *, idempotency_key: str = "tracked-action-request-1") -> dict:
        """构造指定幂等键的集群动作请求体。"""
        return {
            "group_id": self.group.id,
            "node_uuids": [str(self.node.uuid)],
            "params": {
                "shell": "echo tracked",
                "base_path": "/tmp",
                "strategy": "",
            },
            "idempotency_key": idempotency_key,
        }

    def _post_action(self, payload: dict):
        """完成 Guard 确认挑战后携带一次性回执提交集群动作。"""
        response = self.client.post(
            "/api/execute/actions/shell.run/execute",
            payload,
            format="json",
        )
        if response.status_code != 428:
            return response
        challenge = response.json()["data"]
        self.assertEqual(challenge["outcome"], "confirm")
        from src.apps.core.guard.services.entry import GuardEntry

        receipt = GuardEntry().confirm(
            challenge["challenge_id"],
            actor_user_id=self.admin_user.id,
        )
        return self.client.post(
            "/api/execute/actions/shell.run/execute",
            payload,
            format="json",
            HTTP_X_GUARD_RECEIPT=receipt.token,
        )

    @staticmethod
    def _action_enqueues(enqueue) -> list:
        """只统计集群动作入队；终态事件可能同时投递消息渠道任务。"""
        return [
            call
            for call in enqueue.call_args_list
            if call.kwargs.get("queue") == "cluster_actions"
        ]

    @patch("src.apps.workers.task_queue.TaskQueue.enqueue", return_value="worker-1")
    def test_submit_persists_execution_before_enqueuing(self, enqueue):
        """提交先持久化 ClusterExecute 再入队，响应携带 task_uuid 与 queued 状态。"""
        with self.captureOnCommitCallbacks(execute=True):
            response = self._post_action(self._payload())

        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual(body["status"], 1)
        self.assertEqual(body["data"]["status"], "queued")
        self.assertEqual(body["data"]["action_id"], "shell.run")

        task_uuid = body["data"]["task_uuid"]
        task = ClusterExecute.objects.get(uuid=task_uuid)
        self.assertEqual(task.phase, "pending")
        self.assertEqual(task.group_id, self.group.id)
        self.assertEqual(task.user_id, self.admin_user.id)
        self.assertEqual(task.target_node_uuids, [str(self.node.uuid)])

        action_calls = self._action_enqueues(enqueue)
        self.assertEqual(len(action_calls), 1)
        self.assertEqual(action_calls[0].kwargs["queue"], "cluster_actions")
        self.assertEqual(
            action_calls[0].kwargs["task_type"],
            "cluster_action.execute",
        )
        self.assertEqual(
            action_calls[0].kwargs["payload"]["task_uuid"],
            task_uuid,
        )

    @patch("src.apps.workers.task_queue.TaskQueue.enqueue", return_value="worker-1")
    def test_repeated_idempotency_key_reuses_execution(self, enqueue):
        """相同幂等键重复提交复用同一执行记录，且不重复入队。"""
        with self.captureOnCommitCallbacks(execute=True):
            first = self._post_action(self._payload(idempotency_key="same-action-request"))
            repeated = self._post_action(self._payload(idempotency_key="same-action-request"))

        first_uuid = first.json()["data"]["task_uuid"]
        repeated_uuid = repeated.json()["data"]["task_uuid"]
        self.assertEqual(repeated_uuid, first_uuid)
        self.assertEqual(ClusterExecute.objects.filter(uuid=first_uuid).count(), 1)
        self.assertEqual(len(self._action_enqueues(enqueue)), 1)

        task = ClusterExecute.objects.get(uuid=first_uuid)
        self.assertEqual(len(task.action_request_fingerprint), 64)
        self.assertNotIn('echo tracked', task.action_request_fingerprint)

    @patch("src.apps.workers.task_queue.TaskQueue.enqueue", return_value="worker-1")
    def test_same_key_rejects_changed_group_without_a_second_dispatch(self, enqueue):
        """同幂等键改目标集群：409 IDEMPOTENCY_CONFLICT，不产生第二次派发。"""
        other_group = self.create_group("tracked-action-conflict-group")
        other_node = self.create_node("tracked-action-conflict-group-node")
        node_membership_repo.add_node_to_group(other_node, other_group, primary=True)
        key = "same-key-changed-group"
        changed = self._payload(idempotency_key=key)
        changed["group_id"] = other_group.id
        changed["node_uuids"] = [str(other_node.uuid)]

        with self.captureOnCommitCallbacks(execute=True):
            first = self._post_action(self._payload(idempotency_key=key))
            conflict = self._post_action(changed)

        self.assertEqual(first.status_code, 200)
        self.assertEqual(conflict.status_code, 409)
        self.assertEqual(conflict.json()["code"], "IDEMPOTENCY_CONFLICT")
        self.assertEqual(ClusterExecute.objects.count(), 1)
        self.assertEqual(len(self._action_enqueues(enqueue)), 1)

    @patch("src.apps.workers.task_queue.TaskQueue.enqueue", return_value="worker-1")
    def test_same_key_rejects_changed_node_or_params_without_dispatch(self, enqueue):
        """同幂等键改节点或参数：子用例逐一验证 409 冲突且不派发。"""
        other_node = self.create_node("tracked-action-conflict-node")
        node_membership_repo.add_node_to_group(other_node, self.group, primary=True)

        for suffix, mutate in (
            (
                "node",
                lambda payload: payload.update(node_uuids=[str(other_node.uuid)]),
            ),
            (
                "params",
                lambda payload: payload["params"].update(shell="echo changed"),
            ),
        ):
            with self.subTest(suffix=suffix):
                key = f"same-key-changed-{suffix}"
                original = self._payload(idempotency_key=key)
                changed = self._payload(idempotency_key=key)
                mutate(changed)
                with self.captureOnCommitCallbacks(execute=True):
                    first = self._post_action(original)
                    conflict = self._post_action(changed)

                self.assertEqual(first.status_code, 200)
                self.assertEqual(conflict.status_code, 409)
                self.assertEqual(conflict.json()["code"], "IDEMPOTENCY_CONFLICT")

        self.assertEqual(ClusterExecute.objects.count(), 2)
        self.assertEqual(len(self._action_enqueues(enqueue)), 2)

    @patch("src.apps.workers.task_queue.TaskQueue.enqueue", return_value="worker-1")
    def test_canonical_strategy_key_order_reuses_the_same_action(self, enqueue):
        """strategy JSON 键序不同但语义相同时，幂等键仍复用同一动作。"""
        key = "same-key-canonical-strategy"
        first_payload = self._payload(idempotency_key=key)
        first_payload["params"]["strategy"] = '{"batch_size":2,"canary_count":1}'
        repeated_payload = self._payload(idempotency_key=key)
        repeated_payload["params"]["strategy"] = '{"canary_count":1,"batch_size":2}'

        with self.captureOnCommitCallbacks(execute=True):
            first = self._post_action(first_payload)
            repeated = self._post_action(repeated_payload)

        self.assertEqual(first.status_code, 200)
        self.assertEqual(repeated.status_code, 200)
        self.assertEqual(
            repeated.json()["data"]["task_uuid"],
            first.json()["data"]["task_uuid"],
        )
        self.assertEqual(len(self._action_enqueues(enqueue)), 1)

    @patch("src.apps.workers.task_queue.TaskQueue.enqueue", return_value="worker-1")
    def test_same_key_rejects_changed_action_before_support_dispatch(self, enqueue):
        """同幂等键换 action_id：服务层抛 ClusterActionIdempotencyConflict。"""
        from src.apps.group.commandExecution.services.action_execution_service import (
            ClusterActionExecutionService,
            ClusterActionIdempotencyConflict,
        )

        key = "same-key-changed-action"
        with self.captureOnCommitCallbacks(execute=True):
            first = self._post_action(self._payload(idempotency_key=key))

        with self.assertRaises(ClusterActionIdempotencyConflict):
            ClusterActionExecutionService.submit(
                action_id="future.action",
                group_id=self.group.id,
                node_uuids=[str(self.node.uuid)],
                params=self._payload()["params"],
                user=self.admin_user,
                idempotency_key=key,
            )

        self.assertEqual(first.status_code, 200)
        self.assertEqual(ClusterExecute.objects.count(), 1)
        self.assertEqual(len(self._action_enqueues(enqueue)), 1)

    @patch("src.apps.workers.task_queue.TaskQueue.enqueue", return_value="worker-1")
    def test_concurrent_create_loser_revalidates_winner_without_reenqueuing(self, enqueue):
        """并发创建竞争失败方重验已落库的胜者记录，不再次入队。"""
        from django.db import IntegrityError

        from src.apps.group.commandExecution.services.action_execution_service import (
            ClusterActionExecutionService,
        )
        from src.apps.group.commandExecution.services.execute_service import ExecuteService

        key = "same-key-concurrent-race"
        with self.captureOnCommitCallbacks(execute=True):
            first = self._post_action(self._payload(idempotency_key=key))
        task = ClusterExecute.objects.get(uuid=first.json()["data"]["task_uuid"])
        enqueue.reset_mock()

        with (
            patch.object(
                ClusterActionExecutionService,
                "_load_existing",
                side_effect=[None, task],
            ),
            patch.object(
                ExecuteService,
                "create_command_task_for_user",
                side_effect=IntegrityError("simulated concurrent primary-key race"),
            ),
            patch.object(ClusterActionExecutionService, "_enqueue_action") as action_enqueue,
        ):
            repeated = ClusterActionExecutionService.submit(
                action_id="shell.run",
                group_id=self.group.id,
                node_uuids=[str(self.node.uuid)],
                params=self._payload()["params"],
                user=self.admin_user,
                idempotency_key=key,
                guard_async=True,
            )

        self.assertEqual(repeated.task.uuid, task.uuid)
        action_enqueue.assert_not_called()
        enqueue.assert_not_called()

    @patch("src.apps.workers.task_queue.TaskQueue.enqueue", return_value="worker-1")
    def test_repeated_worker_delivery_reuses_persisted_execution(self, _enqueue):
        """worker 重复投递同一任务：第二次执行被标记 skipped，命令只执行一次。"""
        from src.apps.workers.handlers import handle_cluster_action_execute

        with self.captureOnCommitCallbacks(execute=True):
            response = self._post_action(
                self._payload(idempotency_key="worker-redelivery-request"),
            )
        task_uuid = response.json()["data"]["task_uuid"]

        with patch(
            "src.apps.group.commandExecution.utils.group_command_util."
            "executeGroupCommand_sync",
        ) as execute_command:
            first_result = handle_cluster_action_execute({
                "action_id": "shell.run",
                "task_uuid": task_uuid,
            })
            repeated_result = handle_cluster_action_execute({
                "action_id": "shell.run",
                "task_uuid": task_uuid,
            })

        self.assertTrue(first_result["success"])
        self.assertFalse(first_result.get("skipped", False))
        self.assertTrue(repeated_result["skipped"])
        execute_command.assert_called_once()
        executed_task = execute_command.call_args.args[0]
        self.assertEqual(str(executed_task.uuid), task_uuid)
        self.assertEqual(ClusterExecute.objects.filter(uuid=task_uuid).count(), 1)

    @patch("src.apps.workers.task_queue.TaskQueue.enqueue")
    def test_submit_rejects_unknown_request_fields(self, enqueue):
        """请求体含未知字段：400 拒绝，不落库不入队。"""
        payload = self._payload(idempotency_key="unknown-field-request")
        payload["unexpected"] = True

        response = self.client.post(
            "/api/execute/actions/shell.run/execute",
            payload,
            format="json",
        )

        self.assertEqual(response.status_code, 400)
        self.assertEqual(ClusterExecute.objects.count(), 0)
        enqueue.assert_not_called()

    @patch(
        "src.apps.workers.task_queue.TaskQueue.enqueue",
        side_effect=RuntimeError("redis secret detail"),
    )
    def test_enqueue_failure_marks_persisted_execution_failed(self, _enqueue):
        """入队抛异常：已落库执行记录被标记 failed 并记录中止原因。"""
        with self.assertRaises(RuntimeError), self.captureOnCommitCallbacks(
            execute=True,
        ):
            self._post_action(
                self._payload(idempotency_key="enqueue-failure-request"),
            )

        task = ClusterExecute.objects.get()
        self.assertEqual(task.phase, "failed")
        self.assertIsNotNone(task.completed_at)
        self.assertEqual(task.abort_reason, "集群动作排队失败")

    @patch("src.apps.workers.task_queue.TaskQueue.enqueue")
    def test_submit_rejects_node_outside_target_group(self, enqueue):
        """目标节点不在指定集群内：业务拒绝，不落库不入队。"""
        other_group = self.create_group("tracked-action-other-group")
        other_node = self.create_node("tracked-action-other-node")
        node_membership_repo.add_node_to_group(other_node, other_group, primary=True)
        payload = self._payload(idempotency_key="cross-group-node-request")
        payload["node_uuids"] = [str(other_node.uuid)]

        response = self.client.post(
            "/api/execute/actions/shell.run/execute",
            payload,
            format="json",
        )

        self.assertEqual(response.json()["status"], 0)
        self.assertEqual(ClusterExecute.objects.count(), 0)
        enqueue.assert_not_called()

    @patch("src.apps.workers.task_queue.TaskQueue.enqueue")
    def test_submit_rejects_user_without_target_group_access(self, enqueue):
        """无目标集群访问权的用户提交：403 拒绝，不落库不入队。"""
        from src.util.jwtUtils import generate_access_token

        role = self.create_role(
            "tracked-action-limited-role",
            permissions=["command.execute", "viewAllNode"],
        )
        actor = self.create_user("tracked-action-limited-user", role=role)
        actor_node = self.create_node(
            "tracked-action-limited-node",
            creator=actor,
        )
        node_membership_repo.add_node_to_group(actor_node, self.group, primary=True)
        token = generate_access_token(actor.id, actor.userName)
        self.auth_client(token)
        payload = self._payload(idempotency_key="forbidden-group-request")
        payload["node_uuids"] = [str(actor_node.uuid)]

        response = self.client.post(
            "/api/execute/actions/shell.run/execute",
            payload,
            format="json",
        )

        self.assertEqual(response.status_code, 403, response.json())
        self.assertEqual(ClusterExecute.objects.count(), 0)
        enqueue.assert_not_called()
