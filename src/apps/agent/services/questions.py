"""会话提问的归属、并发提交与历史恢复。"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping, Sequence

from django.db import transaction
from django.utils import timezone
from rest_framework import serializers

from src.apps.agent import repositories as repo
from src.apps.agent.models import AgentQuestion, QuestionStatus
from src.apps.auth.service import get_permissions, is_super_admin_user
from src.util.drf_serializers import RejectUnknownFieldsMixin


class QuestionAnswerSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """结构化回答只接受有限的问题标识与文本。"""

    request_id = serializers.CharField(max_length=64, allow_blank=False)
    type = serializers.ChoiceField(choices=("chat.answer",), required=False)
    client_request_id = serializers.UUIDField(required=False)
    answers = serializers.DictField(child=serializers.CharField(max_length=4096, allow_blank=False), allow_empty=False)

    def validate_answers(self, value: dict[str, str]) -> dict[str, str]:
        """限制单次回答的数量。"""
        if len(value) > 4:
            raise serializers.ValidationError("一次最多回答四个问题")
        return value


@dataclass(frozen=True)
class AnswerReceipt:
    """已提交或重复提交的回答回执。"""

    request_id: str
    deferred: bool
    answers: dict[str, str]
    run_id: int | None


def list_questions(user_id: int, session_id: str, *, run_ids: Sequence[int] | None = None) -> list[dict[str, object]]:
    """仅投影当前用户当前会话的最近提问，不暴露其它运行的数据。"""
    records = AgentQuestion.objects.filter(session_id=session_id, session__user_id=user_id).order_by("-created_at")
    records = records.filter(run_id__in=run_ids) if run_ids is not None else records[:100]
    return [
        {
            "request_id": item.request_id,
            "questions": item.questions,
            "answers": item.answers,
            "answered": item.status == QuestionStatus.ANSWERED,
            "status": item.status,
            "deferred": item.deferred,
            "created_at": item.created_at.isoformat(),
            "run_id": str(item.run_id or ""),
            "expires_at": item.expires_at.isoformat() if item.expires_at else "",
        }
        for item in reversed(list(records))
    ]


def submit_answer(user_id: int, session_id: str, payload: Mapping[str, object]) -> AnswerReceipt:
    """锁定提问并提交一次，提交后才唤醒等待的工具。"""
    if "agent.use" not in get_permissions(user_id) and not is_super_admin_user(user_id):
        raise PermissionError("无权使用 Agent")
    serializer = QuestionAnswerSerializer(data=dict(payload))
    serializer.is_valid(raise_exception=True)
    data = serializer.validated_data
    request_id = data["request_id"]
    answers = data["answers"]
    with transaction.atomic():
        record = AgentQuestion.objects.select_for_update().filter(
            request_id=request_id, session_id=session_id, session__user_id=user_id, session__state="open",
        ).first()
        if record is None:
            raise ValueError("该提问不存在或无权访问")
        if record.status == QuestionStatus.ANSWERED:
            if record.answers != answers:
                raise ValueError("该提问已回答")
            return AnswerReceipt(request_id, record.deferred, dict(record.answers), record.run_id)
        if record.status not in {QuestionStatus.PENDING, QuestionStatus.DEFERRED} or (record.expires_at and record.expires_at <= timezone.now()):
            raise ValueError("该提问已失效")
        question_ids = {str(item["id"]) for item in record.questions if isinstance(item, dict) and "id" in item}
        if set(answers) != question_ids:
            raise ValueError("回答必须覆盖全部问题且不能包含未知问题")
        record.answers = answers
        record.status = QuestionStatus.ANSWERED
        record.answered_at = timezone.now()
        record.save(update_fields=["answers", "status", "answered_at"])
        from src.apps.agent.tools.ask import deliver_recorded_answer
        transaction.on_commit(lambda: deliver_recorded_answer(request_id, answers))
        return AnswerReceipt(request_id, record.deferred, dict(answers), record.run_id)
