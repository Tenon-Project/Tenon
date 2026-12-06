"""当前会话计划的持久化和版本控制。"""
from __future__ import annotations

from collections.abc import Mapping

from django.db import transaction
from rest_framework import serializers

from src.apps.agent import repositories as repo
from src.apps.agent.models import AgentSession, SessionState
from src.apps.auth.service import get_permissions, is_super_admin_user
from src.apps.user_manager.models import User
from src.util.drf_serializers import RejectUnknownFieldsMixin

PLAN_KEY = "workflow_plan"
PLAN_STATUSES = ("pending", "in_progress", "completed", "blocked", "cancelled")


class PlanStepSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """计划中的一个步骤。"""

    step = serializers.CharField(max_length=500)
    status = serializers.ChoiceField(choices=PLAN_STATUSES)


class PlanUpdateSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """完整替换计划的请求。"""

    plan = PlanStepSerializer(many=True, max_length=50)
    explanation = serializers.CharField(max_length=2000, allow_blank=True, default="")
    expected_version = serializers.IntegerField(min_value=0)

    def validate_plan(self, value: list[dict[str, str]]) -> list[dict[str, str]]:
        """拒绝多个同时进行的步骤。"""
        if sum(item["status"] == "in_progress" for item in value) > 1:
            raise serializers.ValidationError("同一时刻只能有一个进行中的任务项")
        return value


def require_agent_user(user: User) -> None:
    """校验工作流能力的用户权限。"""
    if "agent.use" not in get_permissions(user.pk) and not is_super_admin_user(user.pk):
        raise PermissionError("无权使用 Agent")


def plan_payload(session: AgentSession) -> dict[str, object]:
    """读取会话内已经保存的计划。"""
    value = session.metadata.get(PLAN_KEY)
    if not isinstance(value, dict):
        return {"plan": [], "explanation": "", "version": 0}
    return {"plan": value.get("plan", []), "explanation": str(value.get("explanation") or ""), "version": int(value.get("version") or 0)}


def get_workflow_session(user:User,session_id:int)->AgentSession:
    """仅返回当前用户仍然开放的会话。"""
    require_agent_user(user)
    session=repo.get_session(user,session_id)
    if session.state!=SessionState.OPEN:
        raise repo.NotFound("会话不存在或无权访问")
    return session


def read_plan(user: User, session_id: int) -> dict[str, object]:
    """读取当前用户拥有的会话计划。"""
    session = get_workflow_session(user, session_id)
    return plan_payload(session)


def update_plan(user: User, session_id: int, payload: Mapping[str, object]) -> dict[str, object]:
    """在会话锁内替换计划，同值重试不重复推进版本。"""
    require_agent_user(user)
    serializer = PlanUpdateSerializer(data=dict(payload))
    serializer.is_valid(raise_exception=True)
    data = serializer.validated_data
    with transaction.atomic():
        session = AgentSession.objects.select_for_update().filter(pk=session_id, user=user, state=SessionState.OPEN).first()
        if session is None:
            raise repo.NotFound("会话不存在或无权访问")
        current = plan_payload(session)
        if current["plan"] == data["plan"] and current["explanation"] == data["explanation"]:
            return current
        if current["version"] != data["expected_version"]:
            raise repo.VersionConflict("计划已更新，请重新读取后修改")
        result = {"plan": data["plan"], "explanation": data["explanation"], "version": int(current["version"]) + 1}
        session.metadata = {**session.metadata, PLAN_KEY: result}
        session.save(update_fields=["metadata", "updated_at"])
        return result
