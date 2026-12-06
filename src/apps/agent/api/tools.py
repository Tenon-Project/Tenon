"""工具卡动作与队列状态 API。

工具卡上的按钮（重试 / 停止任务 / 查看结果）**只有一部分**有后端支持。
没有支持的必须明确拒绝而不是伪造成功：伪造成功会让前端显示"已停止"，
而任务其实还在跑。

停止任务为什么走 channel layer 而不是直接改数据库状态：真正的流式任务
在 consumer 的 asyncio 任务里，只把数据库行改成 cancelled 不会中断它，
回答会继续生成并再次覆盖状态。这里发一条控制消息给会话广播组，由持有
任务的 consumer 取消本地任务——之后的状态收敛由 `_stream_run` 的
`CancelledError` 分支负责。
"""
from __future__ import annotations

from rest_framework.request import Request

from src.apps.agent import repositories as repo
from src.apps.agent.api.common import current_user, forbidden, not_found
from src.apps.agent.models import AgentRun, RunStatus
from src.apps.auth.service import check_permission
from src.util.logger import Log
from src.util.response_serializers import api_success


#: 进行中的运行状态；只有这些能被"停止任务"命中。
_ACTIVE_RUN_STATUSES = frozenset({
    RunStatus.QUEUED,
    RunStatus.RUNNING,
    RunStatus.WAITING_APPROVAL,
})

#: channel layer 控制消息类型（consumer 侧的方法名去掉下划线前缀后
#: 就是 `agent_session_control`）。
CONTROL_MESSAGE_TYPE = "agent_session_control"


def _allowed(request: Request, code: str) -> bool:
    """当前请求是否具备指定权限码。"""
    principal = getattr(request, "principal", None)
    if principal is None:
        return False
    return bool(check_permission(principal, code))


def _active_run_for_session(session_id) -> AgentRun | None:
    """取会话里进行中的运行；没有则 None。"""
    return (
        AgentRun.objects.filter(session_id=session_id, status__in=_ACTIVE_RUN_STATUSES)
        .order_by("-id")
        .first()
    )


def _broadcast_abort(session_id, run_id: int) -> None:
    """向会话广播组发送"中止运行"控制消息。

    走 `apps.core.realtime.channels_adapter` 而不是直接拿 channel layer：
    项目规定 channel layer 的使用必须集中在核心适配层（有边界测试守着）。

    没有活跃连接时消息无人接收，调用方需要回退到直接改状态（否则运行会
    一直挂在 running，直到回收任务处理）。

    Parameters
    ----------
    session_id:
        会话主键。
    run_id:
        运行主键。
    """
    from src.apps.core.realtime.channels_adapter import default_channels_node_adapter

    try:
        default_channels_node_adapter.send_to_group_sync(
            f"agent_session_{session_id}",
            {
                "type": CONTROL_MESSAGE_TYPE,
                "payload": {"command": "abort", "run_id": str(run_id), "source": "tool_card"},
            },
        )
    except Exception as error:  # noqa: BLE001 - 广播失败要回退到直接改状态
        Log.warning(f"[Agent] 中止广播失败 session={session_id}: {error}")


def tool_actions(request: Request):
    """处理工具卡动作。

    当前支持 `stop-task`（停止会话里进行中的运行）；其余动作（独立重试、
    查询节点结果、查看/删除进程内任务）缺少对应的声明式 worker 操作，
    明确返回 `UNSUPPORTED_ACTION`。

    Parameters
    ----------
    request:
        POST 请求，载荷见 `AgentToolActionSerializer`。

    Returns
    -------
    Response
        动作结果或错误。
    """
    user = current_user(request)
    data = request.validated_data
    action = str(data.get("action") or "")

    session_id = str(data.get("session_id") or "").strip()
    try:
        session = repo.get_session(user, session_id)
    except repo.NotFound as error:
        return not_found(str(error))
    if session.state != "open":
        return not_found("会话不存在或不可用")

    if action == "stop-task":
        if not _allowed(request, "agent.operation.execute"):
            return forbidden("缺少执行 Agent 操作的权限")
        active_run = _active_run_for_session(session.pk)
        if active_run is None:
            # 幂等：没有进行中的运行时报"空闲"而不是报错。
            return api_success({"status": "idle"})
        # 先广播让持有任务的 consumer 取消本地任务，再自己收敛状态。
        # 收敛是幂等的（`cancel_run` 只更新活跃状态），因此两边都调用不会
        # 导致 version 加两次或写出两条取消消息；这里只负责收敛状态，
        # 取消的可见事实由持有流式任务的 consumer 落成助手消息。
        _broadcast_abort(session.pk, active_run.pk)
        advanced = repo.cancel_run(active_run.pk, reason="用户通过工具卡停止")
        return api_success({
            "status": "cancelled" if advanced else "idle",
            "run_id": str(active_run.pk),
        })

    return api_success({
        "status": "unsupported",
        "code": "UNSUPPORTED_ACTION",
        "message": "该操作暂不支持，请换一种方式",
    })


def queue_status(request: Request):
    """当前用户的任务队列状态投影。"""
    user = current_user(request)
    if not _allowed(request, "agent.manage"):
        return forbidden("缺少管理 Agent 的权限")
    return api_success(repo.count_jobs_by_status(user))


__all__ = ["CONTROL_MESSAGE_TYPE", "queue_status", "tool_actions"]