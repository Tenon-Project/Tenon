"""Playbook 执行链路的权限、危险命令审批绑定与 worker 边界安全测试。"""

import asyncio
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from src.apps.core.guard.contracts import Outcome
from src.tests.base import BaseTestCase
from src.tests.security.fixtures import (
    expand_legacy_nodes,
    grant_user_codes,
    sync_group_access_grants,
)


class PlaybookExecutionSecurityTests(BaseTestCase):
    """Playbook 只落库入队、历史按组隔离、危险命令等待审批绑定。"""

    def _create_playbook(self, *, body="echo safe"):
        """创建一个含单步骤的 Playbook 及其命令模板。"""
        from src.apps.group.playbook.models import CommandTemplate, Playbook, PlaybookStep

        template = CommandTemplate.objects.create(
            name=f"template-{CommandTemplate.objects.count()}",
            body=body,
            params_schema=[],
            owner=self.admin_user,
        )
        playbook = Playbook.objects.create(
            name=f"playbook-{Playbook.objects.count()}",
            owner=self.admin_user,
        )
        PlaybookStep.objects.create(
            playbook=playbook,
            order=0,
            name="step",
            template=template,
        )
        return playbook

    def test_execute_api_only_persists_and_enqueues(self):
        """执行接口只落一条待执行记录并入队，不在请求内派发。"""
        from src.apps.group.commandExecution.models import ClusterExecute
        from src.apps.group.playbook.models import PlaybookRun

        playbook = self._create_playbook()
        group = self.create_group("worker-only-playbook")
        self.auth_client()

        with patch(
            "src.apps.group.playbook.views.enqueue_playbook_run",
            return_value="worker-task",
        ) as enqueue:
            response = self.client.post(
                f"/api/playbook/{playbook.uuid}/run",
                {"target_group": group.id, "variables": {}},
                format="json",
            )

        self.assertEqual(response.status_code, 200)
        run = PlaybookRun.objects.get(uuid=response.json()["data"]["run_uuid"])
        self.assertEqual(run.status, "pending")
        self.assertFalse(ClusterExecute.objects.exists())
        enqueue.assert_called_once_with(run.uuid)

    def test_run_history_and_detail_hide_foreign_group_variables(self):
        """运行历史与详情隐藏无权分组，且不外泄其变量。"""
        from src.apps.group.manager.models import GroupAccessPolicy
        from src.apps.group.playbook.models import PlaybookRun
        from src.util.jwtUtils import generate_access_token

        playbook = self._create_playbook()
        visible_group = self.create_group("visible-playbook-history")
        hidden_group = self.create_group("hidden-playbook-history")
        role = self.create_role(
            "playbook-history-reader",
            permissions=list(expand_legacy_nodes(("playbook.read", "cluster.group.read"))),
        )
        reader = self.create_user("playbook-history-user", role=role)
        GroupAccessPolicy.objects.create(group=visible_group, user=reader)
        sync_group_access_grants()
        visible_run = PlaybookRun.objects.create(
            playbook=playbook,
            target_group=visible_group,
            started_by=self.admin_user,
            variables={"visible": "ok"},
        )
        hidden_run = PlaybookRun.objects.create(
            playbook=playbook,
            target_group=hidden_group,
            started_by=self.admin_user,
            variables={"secret": "must-not-leak"},
        )
        self.auth_client(generate_access_token(reader.id, reader.userName))

        listing = self.client.get("/api/playbook/runs/")
        hidden_detail = self.client.get(f"/api/playbook/runs/{hidden_run.uuid}")
        visible_detail = self.client.get(f"/api/playbook/runs/{visible_run.uuid}")

        self.assertEqual(listing.status_code, 200)
        self.assertEqual(
            [item["uuid"] for item in listing.json()["data"]["list"]],
            [str(visible_run.uuid)],
        )
        self.assertNotIn("must-not-leak", json.dumps(listing.json(), ensure_ascii=False))
        self.assertEqual(hidden_detail.status_code, 404)
        self.assertNotIn("must-not-leak", json.dumps(hidden_detail.json(), ensure_ascii=False))
        self.assertEqual(visible_detail.status_code, 200)

    def test_rendered_danger_waits_for_bound_approval_before_dispatch(self):
        """渲染后命中危险规则时进入待审批阻塞，不创建执行记录也不派发。"""
        from src.apps.group.playbook.services.playbook_runner import PlaybookRunner

        run = MagicMock()
        run.uuid = "00000000-0000-0000-0000-000000000001"
        run.playbook_id = "00000000-0000-0000-0000-000000000002"
        run.target_group_id = 1
        run.target_group = MagicMock()
        run.started_by_id = self.admin_user.id
        run.started_by = self.admin_user
        run.variables = {}
        run.current_step = 0
        run.status = "pending"
        run.completed_at = None
        playbook = MagicMock(audit_level="low")
        run.playbook = playbook
        step = MagicMock()
        step.uuid = "00000000-0000-0000-0000-000000000003"
        step.order = 0
        step.name = "rendered-risk"
        step.on_failure = "stop"
        step.register_as = ""
        step.params_override = {}
        step.template = MagicMock(body="echo ${value}", params_schema=[])
        step_run = MagicMock(status="pending", started_at=None)
        selection = MagicMock(nodes=())

        class Queryset:
            """最小查询集桩，仅支持链式调用并迭代出固定步骤。"""

            def select_related(self, *_):
                """忽略关联预取参数并返回自身。"""
                return self

            def order_by(self, *_):
                """忽略排序参数并返回自身。"""
                return self

            def __iter__(self):
                """同步迭代出固定步骤。"""
                return iter([step])

        def immediate(fn, **_):
            """把同步函数包装成立即执行的协程，绕过 sync_to_async。"""
            async def wrapper(*args, **kwargs):
                """立即调用同步函数并返回结果。"""
                return fn(*args, **kwargs)

            return wrapper

        with (
            patch(
                "src.apps.group.playbook.services.playbook_runner.PlaybookStep.objects.filter",
                return_value=Queryset(),
            ),
            patch(
                "src.apps.group.playbook.services.playbook_runner.PlaybookRunStep.objects.create",
                return_value=step_run,
            ),
            patch(
                "src.apps.group.playbook.services.playbook_runner.render_template",
                return_value="rm -rf /",
            ),
            patch(
                "src.apps.group.playbook.services.playbook_runner.group_resolver.resolve",
                return_value=selection,
            ),
            patch(
                "src.apps.group.playbook.services.playbook_runner.ClusterExecute.objects.create",
            ) as create_execute,
            patch(
                "src.apps.group.playbook.services.playbook_runner.CommandDispatcher",
            ) as dispatcher,
            patch(
                "src.apps.core.guard.services.entry.GuardEntry.submit",
                return_value=SimpleNamespace(
                    outcome=Outcome.CONFIRM,
                    guard_id="00000000-0000-0000-0000-000000000099",
                ),
            ),
            patch(
                "src.apps.group.playbook.services.playbook_runner.sync_to_async",
                side_effect=immediate,
            ),
        ):
            result = asyncio.run(PlaybookRunner(run).execute())

        self.assertEqual(result.status, "blocked")
        create_execute.assert_not_called()
        dispatcher.assert_not_called()

    def test_approved_command_must_match_hash_and_target_binding(self):
        """已批准的命令必须与摘要及目标绑定完全一致才放行。"""
        from src.apps.group.playbook.services.playbook_runner import PlaybookRunner

        shell = "echo approved"
        binding = {
            "run_uuid": "00000000-0000-0000-0000-000000000010",
            "step_uuid": "00000000-0000-0000-0000-000000000011",
            "step_order": 0,
            "operation": "execute",
            "target_group_id": 9,
            "node_uuids": ["node-a"],
        }
        request = MagicMock(status="approved", payload={**binding, "shell": shell})
        run = MagicMock(uuid=binding["run_uuid"])
        runner = PlaybookRunner(
            run,
            approval_request_uuid="00000000-0000-0000-0000-000000000012",
        )

        with (
            patch(
                "src.apps.core.guard.models.GuardRequest.objects.filter"
            ) as queryset,
            patch(
                "src.apps.core.guard.models.GuardConfirmation.objects.filter"
            ) as confirmation_queryset,
        ):
            queryset.return_value.first.return_value = request
            confirmation_queryset.return_value.first.return_value = None
            self.assertTrue(runner._approval_matches(shell_command=shell, binding=binding))
            changed_target = {**binding, "node_uuids": ["node-b"]}
            self.assertFalse(
                runner._approval_matches(shell_command=shell, binding=changed_target)
            )
            queryset.assert_called_with(
                id="00000000-0000-0000-0000-000000000012",
            )



    def test_dispatched_guard_request_still_matches_approval(self):
        """Guard 派发阶段状态已是 dispatched/succeeded，仍视为已批准。"""
        from src.apps.group.playbook.services.playbook_runner import PlaybookRunner

        shell = "echo approved"
        binding = {
            "run_uuid": "00000000-0000-0000-0000-000000000010",
            "step_uuid": "00000000-0000-0000-0000-000000000011",
            "step_order": 0,
            "operation": "execute",
            "target_group_id": 9,
            "node_uuids": ["node-a"],
        }
        for status in ("dispatched", "succeeded"):
            runner = PlaybookRunner(
                MagicMock(uuid=binding["run_uuid"]),
                approval_request_uuid="00000000-0000-0000-0000-000000000012",
            )
            request = MagicMock(status=status, payload={**binding, "shell": shell})
            with (
                patch(
                    "src.apps.core.guard.models.GuardRequest.objects.filter"
                ) as queryset,
                patch(
                    "src.apps.core.guard.models.GuardConfirmation.objects.filter"
                ) as confirmation_queryset,
            ):
                queryset.return_value.first.return_value = request
                confirmation_queryset.return_value.first.return_value = None
                self.assertTrue(
                    runner._approval_matches(shell_command=shell, binding=binding)
                )


@pytest.mark.django_db(transaction=True)
def test_worker_resolves_real_group_outside_async_orm_context():
    """真实 ORM 目标解析必须越过 sync_to_async 边界后再进入异步分发。"""
    import uuid

    from src.apps.group.manager.models import Node_Group
    from src.apps.group.manager.repositories.group_access_repository import (
        GroupAccessRepository,
    )
    from src.apps.group.playbook.models import (
        CommandTemplate,
        Playbook,
        PlaybookRun,
        PlaybookRunStep,
        PlaybookStep,
    )
    from src.apps.group.playbook.tasks import execute_playbook_worker
    from src.apps.node_manager.models import Node
    from src.apps.user_manager.models import User

    user = User.objects.create(
        userName="playbook-async-boundary-user",
        realName="Playbook Async Boundary",
        email="playbook-async-boundary@example.invalid",
        password="test",
        passwordSalt="test",
        disable=False,
        isNewUser=False,
    )
    group = Node_Group.objects.create(
        name="playbook-async-boundary",
        leader=user,
    )
    node = Node.objects.create(
        uuid=uuid.uuid4(),
        name="playbook-async-boundary-node",
        token_hash="test-hash",
        token_salt="test-salt",
        creator=user,
    )
    GroupAccessRepository.add_membership(node, group)
    grant_user_codes(user, "cluster.group.read")
    template = CommandTemplate.objects.create(
        name="playbook-async-boundary-template",
        body="echo async-boundary",
        params_schema=[],
        owner=user,
    )
    playbook = Playbook.objects.create(
        name="playbook-async-boundary-playbook",
        owner=user,
    )
    PlaybookStep.objects.create(
        playbook=playbook,
        order=0,
        name="step",
        template=template,
    )
    run = PlaybookRun.objects.create(
        playbook=playbook,
        target_group=group,
        started_by=user,
    )

    class FakeDispatcher:
        """命令派发器桩，直接返回成功的空结果。"""

        def __init__(self, _execute, selection):
            """记录目标节点选择集。"""
            self.selection = selection

        async def execute(self):
            """直接返回成功的空执行结果。"""
            return SimpleNamespace(
                failed=0,
                phase="completed",
                total_nodes=len(self.selection.nodes),
            )

    with (
        patch(
            "src.apps.group.playbook.services.playbook_runner.PlaybookRunner._authorize_rendered_command",
            new=AsyncMock(return_value=(True, "")),
        ),
        patch(
            "src.apps.group.playbook.services.playbook_runner.CommandDispatcher",
            FakeDispatcher,
        ),
    ):
        result = execute_playbook_worker({"run_uuid": str(run.uuid)})

    run.refresh_from_db()
    step_run = PlaybookRunStep.objects.get(run=run)
    assert result["success"]
    assert run.status == "completed"
    assert step_run.status == "completed"
    assert step_run.execute_id is not None
