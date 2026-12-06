"""跨会话消息与上下文读取。

转交任务、催进度、把另一个会话的结论拿来参考——这些都需要会话之间
能通信。但不允许直接改对方会话的消息表：那会让对方的重放游标、seq
全部错乱。因此写入走 `AgentInbox` 队列，对方在自己的下一轮运行里领取。

归属边界：
- 只能给**自己的**会话发消息（管理员也不能替别人发——那是伪造他人记录）
- 只能读**自己的**会话上下文；跨用户读按不存在处理，不泄露存在性
"""
from __future__ import annotations

from dataclasses import dataclass

from django.utils import timezone

from src.apps.agent.models import AgentInbox, AgentSession
from src.apps.agent.tools.base import ToolContext


#: 单次读取的消息条数上限。
MAX_INBOX_BATCH = 20

#: 读取他人会话上下文时的消息上限。
MAX_CONTEXT_MESSAGES = 50

#: 读取上下文时单条消息的截断长度。长消息整段返回会撑爆当前会话的上下文。
MAX_MESSAGE_CHARS = 4000


@dataclass(frozen=True)
class InboxDelivery:
    """一批领取到的消息。

    Attributes
    ----------
    messages:
        每项含 `inbox_id` / `content` / `source_session_id` / `created_at`。
    """

    messages: tuple[dict[str, object], ...]


def send_session_message(
    sender: object,
    *,
    target_session_id: int,
    content: str,
    source_session_id: int | None = None,
    source_run_id: int | None = None,
) -> dict[str, object]:
    """向另一个会话投递一条消息。

    Parameters
    ----------
    sender:
        当前用户；只能给自己的会话发。
    target_session_id:
        目标会话。
    content:
        消息内容。
    source_session_id:
        来源会话；系统或用户直发时为空。
    source_run_id:
        来源运行。

    Returns
    -------
    dict[str, object]
        投递结果。

    Raises
    ------
    ValueError
        内容为空时抛出。
    PermissionError
        目标会话不属于当前用户时抛出。
    """
    normalized = str(content or "").strip()
    if not normalized:
        raise ValueError("消息内容不能为空")
    if len(normalized) > 20000:
        raise ValueError("消息过长（上限 20000 字符）")

    target = AgentSession.objects.filter(pk=target_session_id).first()
    # 不存在与不属于自己的会话返回同一错误：泄露存在性会让用户探测他人会话。
    if target is None or target.user_id != sender.pk:
        raise PermissionError("目标会话不存在或不属于当前用户")

    record = AgentInbox.objects.create(
        target_session_id=int(target_session_id),
        source_session_id=source_session_id,
        source_run_id=source_run_id,
        content=normalized,
    )
    return {
        "inbox_id": int(record.pk),
        "target_session_id": int(target_session_id),
        "delivered": False,  # 对方下一轮运行领取时才算送达
        "message": "已投递到对方会话的收件箱，将在其下一轮对话中被读取",
    }


def claim_inbox(session_id: int) -> InboxDelivery:
    """领取本会话收件箱里的全部未读消息（原子置为已投递）。

    Parameters
    ----------
    session_id:
        会话主键。

    Returns
    -------
    InboxDelivery
        领取到的消息。
    """
    from django.db import transaction

    claimed: list[dict[str, object]] = []
    ids = list(
        AgentInbox.objects.filter(
            target_session_id=session_id, delivered=False,
        ).order_by("id").values_list("id", flat=True)[:MAX_INBOX_BATCH]
    )
    for record_id in ids:
        with transaction.atomic():
            record = (
                AgentInbox.objects.select_for_update()
                .filter(pk=record_id, delivered=False)
                .first()
            )
            if record is None:
                continue
            record.delivered = True
            record.delivered_at = timezone.now()
            record.save(update_fields=["delivered", "delivered_at"])
        claimed.append({
            "inbox_id": int(record.pk),
            "content": record.content,
            "source_session_id": (
                int(record.source_session_id) if record.source_session_id else None
            ),
            "created_at": record.created_at.isoformat() if record.created_at else "",
        })
    return InboxDelivery(messages=tuple(claimed))


def read_session_context(
    reader: object,
    *,
    session_id: int,
    limit: int = 20,
) -> dict[str, object]:
    """读取一个会话的最近消息（只读）。

    为什么允许读自己的其他会话：用户常说"参考一下上次那个会话的结论"。
    这属于用户自己的数据，跨会话读自己不越权。

    Parameters
    ----------
    reader:
        当前用户。
    session_id:
        目标会话。
    limit:
        消息条数上限。

    Returns
    -------
    dict[str, object]
        消息列表与会话标题。

    Raises
    ------
    PermissionError
        会话不属于当前用户时抛出。
    """
    from src.apps.agent import repositories as repo
    from src.apps.agent.repositories import NotFound

    capped = max(1, min(int(limit), MAX_CONTEXT_MESSAGES))
    try:
        session = repo.get_session(reader, session_id)
    except NotFound as error:
        raise PermissionError("会话不存在或不属于当前用户") from error

    messages = repo.list_messages(reader, session.pk, limit=capped)
    return {
        "session_id": int(session.pk),
        "title": session.title,
        "mode": session.mode,
        "messages": [
            {
                "role": item.role,
                "content": (item.content_redacted or "")[:MAX_MESSAGE_CHARS],
                "seq": int(item.seq or 0),
                "created_at": item.created_at.isoformat() if item.created_at else "",
            }
            for item in messages
        ],
        "total_returned": len(messages),
    }


def session_brief(user) -> list[dict[str, object]]:
    """当前用户全部会话的简要清单（供选择"参考哪个会话"）。"""
    records = AgentSession.objects.filter(user=user).exclude(
        state="deleted",
    ).order_by("-created_at")[:30]
    return [
        {
            "session_id": int(item.pk),
            "title": item.title,
            "mode": item.mode,
            "updated_at": item.updated_at.isoformat() if item.updated_at else "",
        }
        for item in records
    ]


__all__ = [
    "MAX_CONTEXT_MESSAGES",
    "MAX_INBOX_BATCH",
    "MAX_MESSAGE_CHARS",
    "InboxDelivery",
    "claim_inbox",
    "read_session_context",
    "send_session_message",
    "session_brief",
]