"""会话访问策略的并发更新与事件发布。"""
from __future__ import annotations

from asgiref.sync import async_to_sync
from django.db import transaction

from src.apps.agent import repositories as repo
from src.apps.agent.contracts import EventType
from src.apps.agent.models import AgentRun, AgentSession, RunStatus
from src.apps.agent.tools.modes import PermissionMode, session_permission_mode
from src.apps.user_manager.models import User
from src.util.logger import Log


def _publish(session_id: str, payload: dict[str, object]) -> None:
    """提交后发布已持久化的策略事件，实时投递失败仍可由前端重新拉取恢复。"""
    from src.apps.agent.services.chat import _broadcast_session_event
    try:
        async_to_sync(_broadcast_session_event)(session_id, EventType.SESSION_MODE_CHANGED, payload)
    except Exception as error:
        Log.warning(f"Agent 策略事件实时投递失败 session={session_id}: {error}")


def change_permission_mode(user: User, session_id: str, *, permission_mode: str, expected_version: int) -> AgentSession:
    """锁定本人会话并更新策略；运行中拒绝切换，不修改用户权限。"""
    if permission_mode not in PermissionMode.ALL:
        raise ValueError("访问策略无效")
    with transaction.atomic():
        session = AgentSession.objects.select_for_update().filter(pk=session_id, user=user, state="open").first()
        if session is None:
            raise repo.NotFound("会话不存在或不可用")
        if session.version != expected_version:
            raise repo.VersionConflict("会话已被修改，请刷新后重试")
        if AgentRun.objects.filter(session=session, status__in=(RunStatus.QUEUED, RunStatus.RUNNING, RunStatus.WAITING_APPROVAL)).exists():
            raise repo.VersionConflict("任务运行中不能切换访问策略")
        previous = session_permission_mode(session.mode, session.metadata)
        if previous == permission_mode:
            return session
        updated = repo.update_session(user, session_id, expected_version=expected_version, permission_mode=permission_mode)
        payload: dict[str, object] = {"mode": updated.mode, "permission_mode": permission_mode, "previous_permission_mode": previous, "actor_id": int(user.pk), "version": int(updated.version)}
        # 模式切换不落消息（它不是对话内容），序号用当前消息水位：
        # 前端按 `seq` 去重，缺它可以被当成旧事件丢弃。
        payload = {**payload, "seq": int(repo.latest_message_seq(session_id))}
        transaction.on_commit(lambda: _publish(session_id, payload))
        return updated
