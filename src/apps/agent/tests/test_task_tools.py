"""后台任务工具测试。

安全边界与语义：
- 归属校验：别人的任务按"不存在"处理
- 输出增量：游标推进，重复调用不重发全文
- 中止走宿主状态机事务（并发中止只有一个生效）
- 已结束的任务不重复中止
"""
from __future__ import annotations

import pytest
from asgiref.sync import sync_to_async

from src.apps.agent import repositories as repo
from src.apps.agent.models import AgentBackgroundTask, BackgroundTaskStatus
from src.apps.agent.tools import task_store
from src.apps.agent.tools.base import ToolContext, ToolOutcome
from src.apps.agent.tools.gate import execute_tool
from src.apps.agent.tools.task import TASK_TOOLS
from src.apps.group.commandExecution.models import ClusterExecute
from src.apps.group.manager.models import Node_Group
from src.apps.node_manager.models import Node, Node_BaseInfo
from src.apps.user_manager.models import User


@pytest.fixture
def user(db):
    """任务归属用户（带 super_admin 角色：宿主命令执行会做组权限校验）。"""
    from src.tests.security.fixtures import make_user_super_admin

    created = User.objects.create(
        userName="task_user", password="x", passwordSalt="salt-task",
    )
    make_user_super_admin(created)
    return created


@pytest.fixture
def session(user):
    """归属会话。"""
    return repo.create_session(user, title="任务会话")


@pytest.fixture
def node_and_group(db):
    """一个节点及其组。"""
    group = Node_Group.objects.create(name="task-group", description="")
    node = Node.objects.create(
        name="task-node", description="", token_hash="th", token_salt="ts",
        group=group,
    )
    Node_BaseInfo.objects.create(node=node, online=True, system="linux", hostname="thost")
    return node, group


def _ctx(user, session_id=None) -> ToolContext:
    """构造上下文。"""
    return ToolContext(user=user, user_id=int(user.pk), session_id=session_id)


def _make_projection(user, session, node, *, external="11111111-1111-1111-1111-111111111111", phase="running") -> AgentBackgroundTask:
    """直接建一条投影与对应的命令任务。"""
    ClusterExecute.objects.filter(uuid=external).delete()
    task = ClusterExecute.objects.create(
        uuid=external,
        group_id=int(node.group_id),
        user=user,
        shell="tail -f /var/log/app.log",
        base_path="",
        phase=phase,
    )
    return AgentBackgroundTask.objects.create(
        session=session,
        node=node,
        external_session_id=str(task.uuid),
        command="tail -f /var/log/app.log",
        status=BackgroundTaskStatus.RUNNING,
    )


@pytest.mark.django_db
def test_start_creates_projection(user, session, node_and_group, monkeypatch):
    """启动会建投影并复用宿主命令执行（审批/审计都在那条路径上）。"""
    node, group = node_and_group
    created: dict = {}

    def fake_create(**kwargs):
        """记录宿主调用参数并返回最小任务对象。"""
        created.update(kwargs)

        class _Task:
            """只带 uuid 的最小任务替身。"""

            uuid = "22222222-2222-2222-2222-222222222222"

        return _Task()

    from src.apps.group.commandExecution.services import execute_service

    monkeypatch.setattr(
        execute_service.ExecuteService, "create_command_task_for_user",
        staticmethod(fake_create),
    )

    handle = task_store.start_task(
        user,
        session_id=int(session.pk),
        run_id=None,
        node_uuid=str(node.uuid),
        command="python worker.py",
    )

    assert handle.task_uuid == "22222222-2222-2222-2222-222222222222"
    assert created["requested_node_uuids"] == [str(node.uuid)]
    assert created["source"] == "agent"
    record = AgentBackgroundTask.objects.get(pk=handle.task_id)
    assert record.session_id == int(session.pk)
    assert record.status == BackgroundTaskStatus.RUNNING


@pytest.mark.django_db
def test_start_rejects_unknown_node(user, session):
    """不可见节点拒绝。"""
    with pytest.raises(PermissionError):
        task_store.start_task(
            user, session_id=int(session.pk), run_id=None,
            node_uuid="00000000-0000-0000-0000-000000000000",
            command="ls",
        )


@pytest.mark.django_db
def test_read_output_increments_cursor(user, session, node_and_group, monkeypatch):
    """增量读取：第二次调用只返回新增部分。"""
    node, _group = node_and_group
    projection = _make_projection(user, session, node)

    from src.apps.group.commandExecution.services import execute_service

    outputs = [
        [{"node_name": "task-node", "result": "line1\nline2\nline3"}],
        [{"node_name": "task-node", "result": "line1\nline2\nline3\nline4"}],
    ]
    calls = {"n": 0}

    def fake_list(task_uuid, user_obj):
        """第一次返回 3 行，第二次返回 4 行（模拟新输出到达）。"""
        data = outputs[min(calls["n"], len(outputs) - 1)]
        calls["n"] += 1
        return data

    monkeypatch.setattr(
        execute_service.ExecuteService, "get_node_result_list",
        staticmethod(fake_list),
    )

    first = task_store.read_output(user, projection.pk)
    assert first["new_output"] == "[task-node] line1\nline2\nline3"
    assert first["status"] == BackgroundTaskStatus.RUNNING

    second = task_store.read_output(user, projection.pk)
    assert second["new_output"] == "\nline4"
    assert second["has_more"] is False

    refreshed = AgentBackgroundTask.objects.get(pk=projection.pk)
    assert refreshed.output_cursor == len(first["new_output"]) + len(second["new_output"])


@pytest.mark.django_db
def test_read_output_when_no_new_data(user, session, node_and_group, monkeypatch):
    """没有新输出时返回空串，状态如实。"""
    node, _group = node_and_group
    projection = _make_projection(user, session, node, phase="completed")

    from src.apps.group.commandExecution.services import execute_service

    monkeypatch.setattr(
        execute_service.ExecuteService, "get_node_result_list",
        staticmethod(lambda task_uuid, user_obj: []),
    )

    result = task_store.read_output(user, projection.pk)

    assert result["new_output"] == ""
    assert result["status"] == BackgroundTaskStatus.EXITED


@pytest.mark.django_db
def test_other_users_task_is_not_found(user, session, node_and_group):
    """别人的任务按"不存在"处理。"""
    node, _group = node_and_group
    projection = _make_projection(user, session, node)
    other = User.objects.create(
        userName="task_other", password="x", passwordSalt="salt-task-other",
    )

    with pytest.raises(ValueError, match="不存在"):
        task_store.read_output(other, projection.pk)


@pytest.mark.django_db
def test_stop_uses_host_state_machine(user, session, node_and_group, monkeypatch):
    """中止走宿主 abort_command_task（状态机事务 + 审计）。"""
    node, _group = node_and_group
    projection = _make_projection(user, session, node)
    aborted_with: dict = {}

    def fake_abort(task_uuid, reason, actor_id):
        """记录中止参数。"""
        aborted_with.update({"task_uuid": task_uuid, "reason": reason, "actor_id": actor_id})

        class _Task:
            """只带 uuid 的最小任务替身。"""

            uuid = task_uuid

        return _Task()

    from src.apps.group.commandExecution.services import execute_service

    monkeypatch.setattr(
        execute_service.ExecuteService, "abort_command_task",
        staticmethod(fake_abort),
    )
    monkeypatch.setattr(
        execute_service.ExecuteService, "get_command_info",
        staticmethod(lambda task_uuid: type("T", (), {"phase": "executing"})()),
    )

    result = task_store.stop_task(user, projection.pk, reason="不需要了")

    assert result["status"] == BackgroundTaskStatus.TERMINATED
    assert aborted_with["task_uuid"] == projection.external_session_id
    assert aborted_with["actor_id"] == int(user.pk)
    assert aborted_with["reason"] == "不需要了"
    refreshed = AgentBackgroundTask.objects.get(pk=projection.pk)
    assert refreshed.status == BackgroundTaskStatus.TERMINATED


@pytest.mark.django_db
def test_stop_on_finished_task_is_noop(user, session, node_and_group):
    """已结束的任务不重复中止。"""
    node, _group = node_and_group
    projection = _make_projection(user, session, node, phase="completed")

    result = task_store.stop_task(user, projection.pk)

    assert result["message"] == "任务已结束，无需中止"
    assert result["status"] == BackgroundTaskStatus.EXITED


@pytest.mark.django_db
def test_list_scopes_to_user(user, session, node_and_group):
    """任务清单只含自己的。"""
    node, _group = node_and_group
    mine = _make_projection(user, session, node)
    other = User.objects.create(
        userName="task_other2", password="x", passwordSalt="salt-task-other2",
    )
    other_session = repo.create_session(other, title="别人的")
    _make_projection(other, other_session, node)

    rows = task_store.list_tasks(user)

    ids = {row["task_id"] for row in rows}
    assert int(mine.pk) in ids
    assert len(ids) == 1


@pytest.mark.django_db(transaction=True)
@pytest.mark.asyncio
async def test_task_start_tool_requires_node(user, session):
    """缺 node_uuid 明确报错。"""
    spec = next(item for item in TASK_TOOLS if item.name == "task_start")

    result = await execute_tool(
        spec, {"command": "ls"}, _ctx(user, int(session.pk)),
    )

    assert result.outcome is ToolOutcome.FAILED
    assert "node_uuid" in str(result.payload["error"])


@pytest.mark.django_db(transaction=True)
@pytest.mark.asyncio
async def test_task_output_tool_requires_id(user):
    """缺 task_id 明确报错。"""
    spec = next(item for item in TASK_TOOLS if item.name == "task_output")

    result = await execute_tool(spec, {}, _ctx(user))

    assert result.outcome is ToolOutcome.FAILED
    assert "task_id" in str(result.payload["error"])


@pytest.mark.django_db(transaction=True)
@pytest.mark.asyncio
async def test_task_write_tools_not_plan_allowed(user):
    """启动与中止是写操作，不允许计划模式；读输出与列表允许。"""
    by_name = {item.name: item for item in TASK_TOOLS}

    assert by_name["task_start"].plan_mode_allowed is False
    assert by_name["task_stop"].plan_mode_allowed is False
    assert by_name["task_output"].plan_mode_allowed is True
    assert by_name["task_list"].plan_mode_allowed is True