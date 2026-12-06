"""当前会话工作流的授权读取。"""
from __future__ import annotations

from src.apps.agent import repositories as repo
from src.apps.agent.models import AgentBackgroundTask
from src.apps.agent.services.context_usage import latest_context
from src.apps.agent.services.planning import plan_payload, get_workflow_session
from src.apps.agent.tools import goal_store
from src.apps.user_manager.models import User


def read_workflow(user: User, session_id: int) -> dict[str, object]:
    """汇总本会话已有计划、目标、后台任务和上下文。"""
    session=get_workflow_session(user,session_id)
    goals=goal_store.list_goals(user,session_id=int(session.pk),limit=30)
    tasks=AgentBackgroundTask.objects.filter(session=session).order_by("-id")[:30]
    return {
        "session_id":str(session.pk),
        "plan":plan_payload(session),
        "goals":[goal_store.view_of(item).as_payload() for item in goals],
        "tasks":[{"task_id":str(item.pk),"status":item.status,"command":item.command,"output_cursor":item.output_cursor} for item in tasks],
        "context":latest_context(user.pk,str(session.pk)),
    }
