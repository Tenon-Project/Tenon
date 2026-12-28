"""集群命令执行特性集成测试：失败重试、SSE 进度流、调度器阶段与中止链路。"""
from __future__ import annotations

import asyncio
import time
import uuid
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from asgiref.sync import async_to_sync
from django.utils import timezone

from src.tests.base import BaseTestCase

from src.apps.group.commandExecution.models import ClusterExecute, ClusterExecuteResult
from src.apps.group.commandExecution.services.dispatcher import (
    CommandDispatcher,
    _NodeResult,
)
from src.apps.group.manager.repositories.group_access_repository import (
    GroupAccessRepository,
)


def _allow_guard_preflight():
    """把 Guard 预检固定为 PASS，聚焦重试任务本身的持久化与范围收敛。"""
    from src.apps.core.guard.contracts import Outcome, PreflightResult, Risk
    from src.apps.group.commandExecution.services import execute_service

    preflight = PreflightResult(
        outcome=Outcome.PASS,
        risk=Risk.MEDIUM,
        risk_explanations=(),
        confirm_strength=None,
        cooldown_seconds=0,
        challenge_id="",
        payload_hash="retry-hash",
        grant_hit=None,
        degraded_from=None,
        preview=None,
        receipt=SimpleNamespace(token="retry-receipt"),
    )
    return patch.multiple(
        execute_service,
        preflight_command=MagicMock(return_value=preflight),
        consume_command_guard_receipt=MagicMock(),
    )


def test_auth_models_import_uuid_for_login_device_session_id():
    """auth.models 必须导入 uuid（登录设备会话 ID 生成依赖）。"""
    import src.apps.auth.models as auth_models

    assert auth_models.uuid is uuid


class CommandRetryFailedApiTests(BaseTestCase):
    """失败节点重试 API：范围收敛、无失败节点提示与 Guard 前置回归。"""

    def _create_original_task_with_results(self):
        """构造含一台失败节点与一台成功节点的原始任务。"""
        group = self.create_group("retry-failed-group")
        failed_node = self.create_node("retry-failed-node")
        ok_node = self.create_node("retry-ok-node")
        GroupAccessRepository.add_membership(failed_node, group)
        GroupAccessRepository.add_membership(ok_node, group)
        task = ClusterExecute.objects.create(
            group=group,
            user=self.admin_user,
            shell="echo hello",
            base_path="/tmp",
            strategy={"batch_size": 2, "max_retries": 1},
        )
        ClusterExecuteResult.objects.create(task=task, node=failed_node, status_code=1)
        ClusterExecuteResult.objects.create(task=task, node=ok_node, status_code=0)
        return task, failed_node, ok_node

    def test_retry_failed_creates_new_task_for_failed_nodes_only(self):
        """重试失败节点：新任务只包含失败节点，且继承原任务参数。"""
        self.auth_client()
        task, failed_node, _ok_node = self._create_original_task_with_results()
        captured = {}

        def fake_resolve(group, *, user=None, requested_node_uuids=None, **_kwargs):
            """记录解析入参并只返回失败节点的选择结果。"""
            captured["group_id"] = group.id
            captured["user_id"] = user.id
            captured["requested_node_uuids"] = list(requested_node_uuids or [])
            return type("Selection", (), {"nodes": [failed_node]})()

        with patch(
            "src.apps.group.commandExecution.services.execute_service.group_resolver.resolve",
            side_effect=fake_resolve,
        ), _allow_guard_preflight(), patch(
            "src.apps.group.commandExecution.services.execute_service.TaskQueue.enqueue"
        ):
            resp = self.client.post(
                f"/api/execute/{task.uuid}/retry-failed",
                {},
                format="json",
            )

        self.assertEqual(resp.status_code, 200)
        data = resp.json()["data"]
        new_task = ClusterExecute.objects.get(uuid=data["task_uuid"])
        self.assertNotEqual(new_task.uuid, task.uuid)
        self.assertEqual(new_task.shell, task.shell)
        self.assertEqual(new_task.base_path, task.base_path)
        self.assertEqual(new_task.strategy, task.strategy)
        self.assertEqual(captured["requested_node_uuids"], [str(failed_node.uuid)])

    def test_retry_failed_returns_controlled_error_when_no_failed_nodes(self):
        """无失败节点时重试返回受控提示消息，不创建新任务。"""
        self.auth_client()
        group = self.create_group("retry-no-failed-group")
        node = self.create_node("retry-no-failed-node")
        GroupAccessRepository.add_membership(node, group)
        task = ClusterExecute.objects.create(
            group=group,
            user=self.admin_user,
            shell="echo ok",
            strategy={},
        )
        ClusterExecuteResult.objects.create(task=task, node=node, status_code=0)

        resp = self.client.post(
            f"/api/execute/{task.uuid}/retry-failed",
            {},
            format="json",
        )

        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["message"], "没有需要重试的失败节点")

    def test_retry_failed_guard_required_keeps_no_phantom_row(self):
        """交互式确认前置：未带回执时不落库，避免产生无人认领的 paused 行。

        回归保护：旧审批实现会先落一条 paused 任务再拦截，导致重试任务
        永久滞留。Guard 改为两阶段：预检返回 428 后由前端确认并携回执重提，
        未确认前不得创建任何任务行。
        """
        self.auth_client()
        task, _failed_node, _ = self._create_original_task_with_results()
        group = task.group
        self.assertEqual(
            ClusterExecute.objects.filter(group=group).count(), 1
        )

        from src.apps.core.guard.contracts import (
            ConfirmStrength,
            GuardRequired,
            Outcome,
            PreflightResult,
            Risk,
        )
        from src.apps.group.commandExecution.services import execute_service
        from src.apps.group.commandExecution.services.execute_service import (
            ExecuteService,
        )

        preflight = PreflightResult(
            outcome=Outcome.CONFIRM,
            risk=Risk.HIGH,
            risk_explanations=(),
            confirm_strength=ConfirmStrength.CLICK,
            cooldown_seconds=0,
            challenge_id="challenge-retry",
            payload_hash="payload-hash-retry",
            grant_hit=None,
            degraded_from=None,
            preview=None,
        )
        with patch.object(
            execute_service,
            "preflight_command",
            side_effect=GuardRequired(preflight),
        ):
            with self.assertRaises(GuardRequired):
                ExecuteService.retry_failed_command_task(
                    task_uuid=str(task.uuid), user=self.admin_user
                )

        self.assertEqual(
            ClusterExecute.objects.filter(group=group).exclude(uuid=task.uuid).count(),
            0,
        )

    def test_retry_failed_concurrency_guard_blocks_while_inflight_retry_exists(self):
        """P2：同原任务已存在 pending/paused 重试行时，第二次 retry 拒绝。

        回归保护"单原任务同时刻至多一个进行中重试"——并发双 retry 会在
        同节点上双跑/双审批。守卫基于 retry_of 溯源列 + 原任务行锁；
        本用例以串行方式覆盖其判定面（paused 重试行在）。
        """
        from src.apps.group.commandExecution.services.execute_service import (
            ExecuteService,
        )

        task, failed_node, _ok = self._create_original_task_with_results()
        # 已有一笔重试且处于 paused（审批等待中）
        inflight = ClusterExecute.objects.create(
            group=task.group,
            user=self.admin_user,
            shell=task.shell,
            phase="paused",
            target_node_uuids=[str(failed_node.uuid)],
            retry_of=task.uuid,
        )
        with self.assertRaises(PermissionError):
            ExecuteService.retry_failed_command_task(
                task_uuid=str(task.uuid), user=self.admin_user
            )
        # 无新任务行落库，既有 paused 行保持不变
        self.assertEqual(
            ClusterExecute.objects.filter(group=task.group).exclude(
                uuid__in=[task.uuid, inflight.uuid]
            ).count(), 0
        )
        inflight.refresh_from_db()
        self.assertEqual(inflight.phase, "paused")

    def test_retry_failed_allows_new_retry_after_inflight_retry_completed(self):
        """P2：进行中的重试进入终态后，允许再发起一笔新重试。"""
        from src.apps.group.commandExecution.services.execute_service import (
            ExecuteService,
        )

        task, failed_node, _ok = self._create_original_task_with_results()
        # 上一笔重试已完成（终态），守卫应放行
        done_retry = ClusterExecute.objects.create(
            group=task.group,
            user=self.admin_user,
            shell=task.shell,
            phase="completed",
            retry_of=task.uuid,
        )
        with _allow_guard_preflight():
            new_task = ExecuteService.retry_failed_command_task(
                task_uuid=str(task.uuid), user=self.admin_user
            )
        self.assertIsNotNone(new_task)
        self.assertNotEqual(new_task.uuid, done_retry.uuid)
        self.assertEqual(str(new_task.retry_of), str(task.uuid))
        self.assertEqual(new_task.phase, "pending")


class CommandProgressSSEApiTests(BaseTestCase):
    """命令进度 SSE 流：快照事件、增量推进与终态 done 事件。"""

    def test_progress_stream_emits_progress_event_with_current_snapshot(self):
        """SSE 流首事件携带 execution.progress 与当前进度快照。"""
        self.auth_client()
        group = self.create_group("command-sse-group")
        task = ClusterExecute.objects.create(
            group=group,
            user=self.admin_user,
            shell="echo stream",
            phase="running",
            total_nodes=3,
            succeeded=1,
            failed=1,
            skipped=0,
            strategy={"batch_size": 2},
        )

        resp = self.client.get(f"/api/execute/{task.uuid}/stream")

        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp["Content-Type"], "text/event-stream")
        first_event = next(resp.streaming_content).decode("utf-8")
        self.assertIn("event: execution.progress", first_event)
        self.assertIn('"type": "progress"', first_event)
        self.assertIn(f'"task_id": "{task.uuid}"', first_event)
        self.assertIn('"phase": "running"', first_event)
        self.assertIn('"total_nodes": 3', first_event)
        self.assertIn('"running": 1', first_event)

    def test_progress_stream_continues_until_progress_changes(self):
        """进度变化后流继续推送新快照（succeeded/running 计数更新）。"""
        self.auth_client()
        group = self.create_group("command-sse-live-group")
        task = ClusterExecute.objects.create(
            group=group,
            user=self.admin_user,
            shell="echo stream",
            phase="running",
            total_nodes=3,
            succeeded=0,
            failed=0,
            skipped=0,
        )

        # 轮询间隔睡眠已收敛到共享 SSE 工具，patch 那里即可让流立即推进。
        with patch("src.util.sse_stream.time.sleep", return_value=None):
            resp = self.client.get(f"/api/execute/{task.uuid}/stream")
            self.assertEqual(resp.status_code, 200)
            stream = iter(resp.streaming_content)
            first_event = next(stream).decode("utf-8")
            ClusterExecute.objects.filter(uuid=task.uuid).update(succeeded=1)
            second_event = next(stream).decode("utf-8")

        self.assertIn('"succeeded": 0', first_event)
        self.assertIn('"succeeded": 1', second_event)
        self.assertIn('"running": 2', second_event)

    def test_progress_stream_sends_done_for_terminal_phase(self):
        """终态任务的流在快照后发送 done 事件结束。"""
        self.auth_client()
        group = self.create_group("command-sse-done-group")
        task = ClusterExecute.objects.create(
            group=group,
            user=self.admin_user,
            shell="echo stream",
            phase="completed",
            total_nodes=1,
            succeeded=1,
            failed=0,
            skipped=0,
        )

        resp = self.client.get(f"/api/execute/{task.uuid}/stream")
        self.assertEqual(resp.status_code, 200)
        stream = iter(resp.streaming_content)
        first_event = next(stream).decode("utf-8")
        done_event = next(stream).decode("utf-8")

        self.assertIn("event: execution.progress", first_event)
        self.assertIn("event: done", done_event)
        self.assertIn('"phase": "completed"', done_event)


class CommandDispatcherPhaseTests(BaseTestCase):
    """调度器阶段结算：全失败/部分失败终态、中止单次迁移与迟到完成保护。"""

    def _create_task_with_nodes(self, *, node_count: int = 2):
        """构造指定节点数的集群任务与成员节点。"""
        group = self.create_group("dispatcher-phase-group")
        nodes = []
        for index in range(node_count):
            node = self.create_node(f"dispatcher-phase-node-{index}")
            GroupAccessRepository.add_membership(node, group)
            nodes.append(node)
        task = ClusterExecute.objects.create(
            group=group,
            user=self.admin_user,
            shell="echo phase",
            strategy={},
        )
        return task, nodes

    def _finalize_dispatcher(self, task, nodes, result_by_node_name: dict[str, bool]):
        """以指定节点成败结果驱动调度器 _finalize 并回写任务计数。"""
        selection = type("Selection", (), {"nodes": tuple(nodes)})()
        dispatcher = CommandDispatcher(task, selection)
        dispatcher._results = [
            _NodeResult(
                node_uuid=str(node.uuid),
                success=result_by_node_name[node.name],
                status_code=0 if result_by_node_name[node.name] else 1,
            )
            for node in nodes
        ]
        saved: list[dict] = []

        async def fake_save_task(**kwargs):
            """记录保存参数并返回成功标记。"""
            saved.append(kwargs)
            return 1

        dispatcher._save_task = fake_save_task
        result = asyncio.run(dispatcher._finalize(time.monotonic(), len(nodes)))
        ClusterExecute.objects.filter(uuid=task.uuid).update(
            total_nodes=len(nodes),
            **saved[-1],
        )
        return result

    def test_all_failed_nodes_mark_task_failed(self):
        """全部节点失败：任务终态 failed，进度接口一致返回。"""
        task, nodes = self._create_task_with_nodes(node_count=2)

        result = self._finalize_dispatcher(
            task,
            nodes,
            {node.name: False for node in nodes},
        )

        task.refresh_from_db()
        self.assertEqual(result.phase, "failed")
        self.assertEqual(task.phase, "failed")
        self.assertEqual(task.total_nodes, 2)
        self.assertEqual(task.succeeded, 0)
        self.assertEqual(task.failed, 2)
        self.assertIsNotNone(task.completed_at)

        self.auth_client()
        resp = self.client.get(f"/api/execute/{task.uuid}/progress")
        self.assertEqual(resp.status_code, 200)
        data = resp.json()["data"]
        self.assertEqual(data["phase"], "failed")
        self.assertEqual(data["failed"], 2)

    def test_partial_failure_keeps_completed_phase_with_failed_count(self):
        """部分失败：终态保持 completed，但 failed 计数如实记录。"""
        task, nodes = self._create_task_with_nodes(node_count=2)

        result = self._finalize_dispatcher(
            task,
            nodes,
            {
                nodes[0].name: True,
                nodes[1].name: False,
            },
        )

        task.refresh_from_db()
        self.assertEqual(result.phase, "completed")
        self.assertEqual(task.phase, "completed")
        self.assertEqual(task.succeeded, 1)
        self.assertEqual(task.failed, 1)

    def test_failed_terminal_task_cannot_be_aborted(self):
        """已 failed 终态任务不可再中止（ValueError）。"""
        task, _nodes = self._create_task_with_nodes(node_count=1)
        task.phase = "failed"
        task.failed = 1
        task.save(update_fields=["phase", "failed"])

        from src.apps.group.commandExecution.services.execute_service import ExecuteService

        with self.assertRaises(ValueError):
            ExecuteService.abort_command_task(
                str(task.uuid),
                "late abort",
                self.admin_user.id,
            )

    def test_abort_is_single_transition_and_side_effects_run_only_after_commit(self):
        """中止仅一次状态迁移，缓存与审计副作用只在事务提交后执行。"""
        task, _nodes = self._create_task_with_nodes(node_count=1)
        from src.apps.group.commandExecution.services.execute_service import ExecuteService
        from src.util.cache_keys import CACHE_PREFIX_DISPATCH_ABORT

        with patch(
            "src.apps.group.commandExecution.services.execute_service.cache.set",
        ) as cache_set, patch(
            "src.apps.group.commandExecution.services.execute_service.write_registered_audit",
        ) as write_audit:
            with self.captureOnCommitCallbacks(execute=True):
                aborted = ExecuteService.abort_command_task(
                    str(task.uuid),
                    "operator abort",
                    self.admin_user.id,
                )
            with self.assertRaises(ValueError):
                ExecuteService.abort_command_task(
                    str(task.uuid),
                    "duplicate abort",
                    self.admin_user.id,
                )

        task.refresh_from_db()
        self.assertEqual(aborted.phase, "aborted")
        self.assertEqual(task.phase, "aborted")
        self.assertEqual(task.abort_reason, "operator abort")
        self.assertIsNotNone(task.completed_at)
        cache_set.assert_called_once_with(
            f"{CACHE_PREFIX_DISPATCH_ABORT}{task.uuid}",
            "operator abort",
            timeout=600,
        )
        write_audit.assert_called_once()
        self.assertEqual(
            write_audit.call_args.kwargs["payload"]["task_uuid"],
            str(task.uuid),
        )

    def test_late_dispatcher_completion_cannot_overwrite_aborted_phase(self):
        """调度器迟到完成不得覆盖已写入的 aborted 终态。"""
        task, nodes = self._create_task_with_nodes(node_count=1)
        task.phase = "aborted"
        task.abort_reason = "operator abort"
        task.completed_at = timezone.now()
        task.save(update_fields=["phase", "abort_reason", "completed_at"])
        selection = type("Selection", (), {"nodes": tuple(nodes)})()
        dispatcher = CommandDispatcher(task, selection)
        dispatcher._results = [
            _NodeResult(node_uuid=str(nodes[0].uuid), success=True, status_code=0),
        ]

        # async_to_sync 保留 TestCase 的事务连接；这样可以验证实际
        # 条件更新命中 0 行后，调度器读取到的中止终态不会被覆盖。
        result = async_to_sync(dispatcher._finalize)(
            time.monotonic(),
            len(nodes),
        )

        task.refresh_from_db()
        self.assertEqual(result.phase, "aborted")
        self.assertEqual(task.phase, "aborted")
        self.assertEqual(task.abort_reason, "operator abort")


class CommandRetryRequestedNodesScopeTests(BaseTestCase):
    """P0-2：真实 GroupResolver.resolve(requested_node_uuids) 收敛语义。

    回归保护"重试失败节点"链路：服务层把失败节点 UUID 传入 resolve，
    resolve 必须在组级 IDOR 校验通过的前提下把选择收敛为失败子集，
    而非整组（旧实现因签名缺参数直接 TypeError 500）。
    """

    def _create_group_with_nodes(self, *names):
        """构造集群与按名创建的成员节点。"""
        group = self.create_group("retry-scope-group")
        nodes = []
        for name in names:
            node = self.create_node(name)
            GroupAccessRepository.add_membership(node, group)
            nodes.append(node)
        return group, nodes

    def test_resolve_requested_nodes_narrows_to_failed_subset(self):
        """requested_node_uuids 把整组选择收敛为失败节点子集。"""
        from src.apps.group.manager.services.group_resolver import group_resolver

        group, nodes = self._create_group_with_nodes("scope-a", "scope-b", "scope-c")
        failed = nodes[1]

        selection = group_resolver.resolve(
            group, user=self.admin_user,
            requested_node_uuids=[str(failed.uuid)],
        )

        self.assertEqual([str(n.uuid) for n in selection.nodes], [str(failed.uuid)])
        # 收敛不改变来源类型与来源标识
        self.assertEqual(selection.source_ref, str(group.id))

    def test_resolve_requested_nodes_ignores_out_of_group_uuids(self):
        """请求集合中不属于本组的 UUID 被静默忽略（防 IDOR 伪造节点）。"""
        from src.apps.group.manager.services.group_resolver import group_resolver

        group, nodes = self._create_group_with_nodes("scope-d")
        outsider_group = self.create_group("retry-scope-outsider-group")
        outsider = self.create_node("scope-outsider")
        GroupAccessRepository.add_membership(outsider, outsider_group)

        selection = group_resolver.resolve(
            group, user=self.admin_user,
            requested_node_uuids=[str(nodes[0].uuid), str(outsider.uuid)],
        )

        self.assertEqual([str(n.uuid) for n in selection.nodes], [str(nodes[0].uuid)])

    def test_resolve_without_requested_nodes_keeps_full_group(self):
        """未传 requested_node_uuids 保持整组选择（历史行为兼容）。"""
        from src.apps.group.manager.services.group_resolver import group_resolver

        group, nodes = self._create_group_with_nodes("scope-e", "scope-f")

        selection = group_resolver.resolve(group, user=self.admin_user)

        self.assertEqual(
            {str(n.uuid) for n in selection.nodes},
            {str(n.uuid) for n in nodes},
        )

    def test_retry_failed_api_uses_narrowed_scope_end_to_end(self):
        """API 端到端：重试走真实 resolve（不 patch），新任务只含失败节点。"""
        from src.apps.group.commandExecution.services.execute_service import ExecuteService

        group, nodes = self._create_group_with_nodes("retry-e2e-a", "retry-e2e-b")
        original = ClusterExecute.objects.create(
            group=group,
            user=self.admin_user,
            shell="echo retry",
            strategy={},
        )
        ClusterExecuteResult.objects.create(task=original, node=nodes[0], status_code=1)
        ClusterExecuteResult.objects.create(task=original, node=nodes[1], status_code=0)

        with patch("src.apps.group.commandExecution.services.execute_service.TaskQueue.enqueue"), _allow_guard_preflight():
            new_task = ExecuteService.retry_failed_command_task(
                task_uuid=str(original.uuid),
                user=self.admin_user,
            )

        self.assertIsNotNone(new_task)
        self.assertEqual(list(new_task.target_node_uuids), [str(nodes[0].uuid)])


class CommandDispatcherAbortInflightTests(BaseTestCase):
    """P1-5：中止终态向 in-flight 节点投递协议化 run_shell_abort。"""

    def _create_task_with_nodes(self, node_count: int = 2):
        """构造中止测试用集群任务与成员节点。"""
        group = self.create_group("abort-inflight-group")
        nodes = []
        for index in range(node_count):
            node = self.create_node(f"abort-inflight-node-{index}")
            GroupAccessRepository.add_membership(node, group)
            nodes.append(node)
        task = ClusterExecute.objects.create(
            group=group,
            user=self.admin_user,
            shell="echo abort",
            strategy={},
        )
        return task, nodes

    def test_finalize_aborted_sends_abort_to_inflight_nodes(self):
        """中止终态必须向全部 in-flight 节点发送 gRPC AbortShell。"""
        from unittest.mock import AsyncMock

        task, nodes = self._create_task_with_nodes()
        selection = type("Selection", (), {"nodes": tuple(nodes)})()
        dispatcher = CommandDispatcher(task, selection)
        dispatcher._results = [
            _NodeResult(node_uuid=str(n.uuid), success=False, status_code=-1, error="已中止")
            for n in nodes
        ]
        for n in nodes:
            dispatcher._inflight_nodes[str(n.uuid)] = n
        dispatcher._aborted = True
        dispatcher._abort_reason = "operator abort"

        sent: list[tuple] = []

        async def _fake_abort(node_uuid, *, task_uuid):
            """记录中止投递参数并返回成功结果。"""
            sent.append((node_uuid, task_uuid))
            return type("R", (), {"ok": True, "message": ""})()

        with patch(
            "src.apps.group.commandExecution.services.dispatcher.default_command_rpc.abort_shell",
            new=AsyncMock(side_effect=_fake_abort),
        ):
            async def save_task(**kwargs):
                """占位保存：不产生真实落库副作用。"""
                return 1

            dispatcher._save_task = save_task
            async_to_sync(dispatcher._finalize)(time.monotonic(), len(nodes))

        self.assertEqual(len(sent), len(nodes))
        for node_uuid, task_uuid in sent:
            self.assertEqual(task_uuid, str(task.uuid))
            self.assertIn(node_uuid, {str(n.uuid) for n in nodes})

    def test_finalize_completed_does_not_send_abort(self):
        """正常完成/失败不得向节点投中止信号（防误杀合法运行进程）。"""
        from unittest.mock import AsyncMock

        task, nodes = self._create_task_with_nodes()
        selection = type("Selection", (), {"nodes": tuple(nodes)})()
        dispatcher = CommandDispatcher(task, selection)
        dispatcher._results = [
            _NodeResult(node_uuid=str(n.uuid), success=True, status_code=0)
            for n in nodes
        ]
        for n in nodes:
            dispatcher._inflight_nodes[str(n.uuid)] = n

        with patch(
            "src.apps.group.commandExecution.services.dispatcher.default_command_rpc.abort_shell",
            new=AsyncMock(),
        ) as mock_abort:
            async def save_task(**kwargs):
                """占位保存：不产生真实落库副作用。"""
                return 1

            dispatcher._save_task = save_task
            async_to_sync(dispatcher._finalize)(time.monotonic(), len(nodes))

        mock_abort.assert_not_awaited()
