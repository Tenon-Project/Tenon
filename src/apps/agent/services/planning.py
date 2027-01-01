"""当前会话计划的持久化和版本控制。"""
from __future__ import annotations

from collections.abc import Mapping
from graphlib import CycleError, TopologicalSorter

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

    id = serializers.RegexField(r"^[A-Za-z0-9_-]+$", max_length=64, required=False)
    depends_on = serializers.ListField(child=serializers.CharField(max_length=64), required=False, max_length=50)
    artifacts = serializers.ListField(child=serializers.CharField(max_length=512), required=False)
    step = serializers.CharField(max_length=500)
    status = serializers.ChoiceField(choices=PLAN_STATUSES)


class PlanUpdateSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """完整替换计划的请求。"""

    plan = PlanStepSerializer(many=True, max_length=50)
    explanation = serializers.CharField(max_length=2000, allow_blank=True, default="")
    expected_version = serializers.IntegerField(min_value=0)

    def validate_plan(self, value: list[dict[str, object]]) -> list[dict[str, object]]:
        for item in value:
            for path in item.get("artifacts", ()):
                if path.startswith("/") or "\\" in path or ":" in path or any(
                    part in ("", ".", "..") for part in path.split("/")
                ):
                    raise serializers.ValidationError("产物必须使用工作区内的相对路径", code="artifact_path")
        if not any("id" in step or "depends_on" in step for step in value):
            if sum(item["status"] == "in_progress" for item in value) > 1:
                raise serializers.ValidationError("并行步骤需要提供步骤 ID 和依赖关系", code="parallel_steps")
            return value
        steps = {step.get("id"): step for step in value}
        if None in steps or len(steps) != len(value):
            raise serializers.ValidationError("每个步骤都需要唯一的 ID", code="step_ids")
        graph = TopologicalSorter()
        for key, step in steps.items():
            dependencies = step.get("depends_on", [])
            if len(set(dependencies)) != len(dependencies) or set(dependencies) - steps.keys():
                raise serializers.ValidationError("前置步骤不存在或重复", code="invalid_dependency")
            graph.add(key, *dependencies)
            if step["status"] in ("in_progress", "completed") and any(
                steps[dep]["status"] != "completed" for dep in dependencies
            ):
                raise serializers.ValidationError("前置步骤尚未完成", code="unfinished_dependency")
        try:
            graph.prepare()
        except CycleError as exc:
            raise serializers.ValidationError("步骤之间存在循环依赖", code="cycle") from exc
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
