"""消息中心「已处理」关联同步测试。"""
from __future__ import annotations

import pytest

from src.apps.core.contracts.notifications import NotificationRequest
from src.apps.message.models import UserMessage
from src.apps.message.services.notification_service import NotificationService
from src.apps.user_manager.models import User

pytestmark = pytest.mark.django_db


def _user(name: str) -> User:
    """创建用户。"""
    return User.objects.create(userName=name, password="x", passwordSalt=name, disable=False)


def test_resolve_by_correlation_marks_other_recipients_only():
    """处理人自己的消息保持待处理，其他收件人标记已处理。"""
    first = _user("msg_corr_a")
    second = _user("msg_corr_b")
    NotificationService.send_notification_request(
        NotificationRequest(
            recipient_user_ids=(first.id, second.id),
            title="待审批",
            content="有一条审批",
            category="guard",
            source="guard",
            correlation_key="guard:req-1:stage:0",
        )
    )
    updated = NotificationService.resolve_by_correlation(
        "guard:req-1:stage:0",
        except_user_ids=(first.id,),
        resolved_by_id=first.id,
    )
    assert updated == 1
    first_state = UserMessage.objects.get(user=first)
    second_state = UserMessage.objects.get(user=second)
    assert first_state.resolution_state == "open"
    assert second_state.resolution_state == "resolved"
    assert second_state.resolved_by_id == first.id
    assert second_state.message.correlation_key == "guard:req-1:stage:0"


def test_resolve_by_correlation_is_idempotent():
    """重复同步不重复计数。"""
    user = _user("msg_corr_idem")
    NotificationService.send_notification_request(
        NotificationRequest(
            recipient_user_ids=(user.id,),
            title="待审批",
            content="有一条审批",
            category="guard",
            correlation_key="guard:req-2:stage:0",
        )
    )
    assert NotificationService.resolve_by_correlation("guard:req-2:stage:0") == 1
    assert NotificationService.resolve_by_correlation("guard:req-2:stage:0") == 0
