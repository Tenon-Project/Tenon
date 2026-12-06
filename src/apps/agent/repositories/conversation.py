"""会话、消息、运行、工具调用与审批的数据访问。

拆分说明：`apps.agent.repositories` 是一个包，本模块只负责对话主链路
（会话 → 消息 → 运行 → 工具调用 → 审批）。目录类资源（技能 / MCP /
操作模块）、产物、审计用量、任务投影在各自模块里。

存储形态（2026-11 合并）：**消息表是时间线的唯一权威**，会话生命周期
事实（运行开始/完成/失败、标题、模式切换、上下文用量）不再单独建事件
表——它们要么与消息行同刻发生，要么能从运行状态推导。工具调用在消息行
里内联一份（渲染用）+ `agent_tool_call` 投影一份（聚合与审计用）。

改写中最重要的一件事：**SDK 曾用 `scope.kind=user` 自动给查询加
`WHERE user_id=...`**，ORM 没有这层保护，因此这里每个面向最终用户的
读方法都显式过滤 `user`。

约定：
- 面向用户的读方法一律带 `user` 参数并在查询里过滤；不传 `user` 的方法
  只用于系统内部路径（流式任务、调度器），调用方必须已自行完成归属校验。
- 写方法用 `select_for_update()` + 版本校验，重现 SDK 的乐观锁语义。
- 不自行开启跨聚合事务：调用方用 `transaction.atomic()` 包住多表写入。
"""
from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import json
from typing import Iterable, Sequence

from django.db.models import F, Max, QuerySet, Subquery,Q

from src.apps.agent.contracts import MAX_PAGE_SIZE
from src.apps.agent.models import (
    AgentApproval,
    AgentMessage,
    AgentRun,
    AgentSession,
    AgentToolCall,
    ApprovalStatus,
    RunStatus,
    SessionState,
    ToolCallStatus,
)


class VersionConflict(Exception):
    """乐观锁版本不匹配。

    对应原 SDK 的 `PluginConflictError`：调用方据此返回 409 给客户端。
    """


class NotFound(Exception):
    """记录不存在或不在调用者范围内。"""


def _visible_sessions(user) -> QuerySet[AgentSession]:
    """当前用户可见的会话（不含已软删）。"""
    return AgentSession.objects.filter(user=user).exclude(state=SessionState.DELETED)


def _require_owned_session(user, session_id) -> AgentSession:
    """取会话并校验归属。

    Parameters
    ----------
    user:
        当前最终用户；归属不符时抛 NotFound 而不是 403，避免泄露会话存在性。
    session_id:
        会话主键。

    Returns
    -------
    AgentSession
        会话实例。

    Raises
    ------
    NotFound
        会话不存在或不属于该用户时抛出。
    """
    session = AgentSession.objects.filter(pk=session_id, user=user).first()
    if session is None:
        raise NotFound(f"会话不存在: {session_id}")
    return session


@dataclass(frozen=True)
class SessionView:
    """会话的只读投影。"""

    id: int
    title: str
    state: str
    mode: str
    provider_key: str
    model_name: str
    version: int

    @classmethod
    def of(cls, session: AgentSession) -> "SessionView":
        """由 ORM 实例构造投影。"""
        return cls(
            id=int(session.pk),
            title=session.title,
            state=session.state,
            mode=session.mode,
            provider_key=session.provider_key,
            model_name=session.model_name,
            version=int(session.version or 1),
        )


def list_sessions(user, *, limit: int = 50, before_id: int | None = None) -> list[AgentSession]:
    """列出当前用户的会话，按创建时间倒序。

    Parameters
    ----------
    user:
        当前用户。
    limit:
        返回条数上限。
    before_id:
        仅返回主键小于该值的会话，用于向前翻页。

    Returns
    -------
    list[AgentSession]
        会话列表。
    """
    query = _visible_sessions(user)
    if before_id is not None:
        query = query.filter(pk__lt=before_id)
    return list(query.order_by("-created_at", "-id")[:max(1, min(limit, 200))])


def create_session(user, *, title: str = "", mode: str = "build", idempotency_key: str | None = None) -> AgentSession:
    """创建会话。

    Parameters
    ----------
    user:
        归属用户；调用方不得从请求体读取 user_id。
    title:
        初始标题；可为空，首条消息后由业务层补写。
    mode:
        build / plan。
    idempotency_key:
        幂等键；重复提交返回已有会话。

    Returns
    -------
    AgentSession
        新建或已存在的会话。
    """
    from django.db import transaction
    from src.apps.user_manager.models import User

    title=str(title or "")[:200]
    mode=str(mode or "build")
    key=str(idempotency_key) if idempotency_key else None
    fingerprint=sha256(json.dumps({"title":title,"mode":mode},sort_keys=True,ensure_ascii=False).encode()).hexdigest()
    with transaction.atomic():
        if key:
            User.objects.select_for_update().get(pk=user.pk)
            existing=AgentSession.objects.filter(user=user,idempotency_key=key).first()
            if existing is not None:
                if existing.metadata.get("creation_fingerprint")!=fingerprint: raise VersionConflict("相同请求标识对应不同会话参数")
                return existing
        return AgentSession.objects.create(user=user,title=title,mode=mode,idempotency_key=key,metadata={"creation_fingerprint":fingerprint} if key else {})


def get_session(user, session_id) -> AgentSession:
    """按主键取会话并校验归属。"""
    return _require_owned_session(user, session_id)


def update_session(
    user,
    session_id,
    *,
    expected_version: int,
    title: str | None = None,
    provider_key: str | None = None,
    model_name: str | None = None,
    mode: str | None = None,
    permission_mode: str | None = None,
) -> AgentSession:
    """按版本更新会话。

    Parameters
    ----------
    user:
        当前用户；归属校验在事务内完成。
    session_id:
        会话主键。
    expected_version:
        客户端持有的版本；不匹配抛 VersionConflict。
    title / provider_key / model_name / mode:
        ``None`` 表示不改。
    permission_mode:
        访问策略；写入 `metadata.permission_mode` 并同步 `mode`。

    Returns
    -------
    AgentSession
        更新后的会话。

    Raises
    ------
    VersionConflict
        版本不匹配。
    NotFound
        会话不存在或不属于该用户。
    """
    from django.db import transaction

    with transaction.atomic():
        session = (
            AgentSession.objects.select_for_update()
            .filter(pk=session_id, user=user)
            .first()
        )
        if session is None:
            raise NotFound(f"会话不存在: {session_id}")
        if int(session.version or 1) != int(expected_version):
            raise VersionConflict("会话已被修改，请刷新后重试")

        if title is not None:
            trimmed = str(title).strip()
            if not trimmed:
                raise ValueError("会话标题不能为空")
            session.title = trimmed[:200]
            session.metadata={**session.metadata,"title_source":"manual"}
        if provider_key is not None:
            session.provider_key = str(provider_key)
            # 换供应商时模型必须一起清空，否则旧模型名指向不存在的目录项。
            session.model_name = str(model_name or "") if model_name is not None else ""
        elif model_name is not None:
            session.model_name = str(model_name)
        if mode is not None:
            session.mode = str(mode)
        if permission_mode is not None:
            from src.apps.agent.tools.modes import PermissionMode
            if permission_mode not in PermissionMode.ALL:
                raise ValueError("访问策略无效")
            session.metadata = {**session.metadata, "permission_mode": permission_mode}
            session.mode = "plan" if permission_mode == PermissionMode.PLAN else "build"
        session.version = F("version") + 1
        session.save()
        session.refresh_from_db()
    return session


def rename_session_if_untitled(session_id: str, title: str) -> bool:
    """仅在会话仍处于"未命名"状态时写入自动生成的标题。

    未命名指标题为空或等于前端创建时的默认值（'新会话'）。用户已手动
    改过名的会话不覆盖——自动生成的标题永远让位于用户输入。

    Parameters
    ----------
    session_id:
        会话主键。
    title:
        自动生成的标题；写入前截断到 200 字。

    Returns
    -------
    bool
        是否真的写入了（False 表示会话已有自己的标题）。
    """
    from django.db import transaction

    trimmed = str(title or "").strip()
    if not trimmed:
        return False
    with transaction.atomic():
        session = (
            AgentSession.objects.select_for_update()
            .filter(pk=session_id)
            .first()
        )
        if session is None or session.metadata.get("title_source")=="manual":
            return False
        current = str(session.title or "").strip()
        if current and current != "新会话":
            return False
        session.title = trimmed[:200]
        session.save(update_fields=["title", "updated_at"])
    return True


def delete_session(user, session_id, *, expected_version: int) -> AgentSession:
    """软删除会话（置 state=deleted 而不是删行）。

    为什么软删：审计记录与用量统计要保留归属，物理删除会让历史记录失去
    会话关联。
    """
    from django.db import transaction

    with transaction.atomic():
        session = (
            AgentSession.objects.select_for_update()
            .filter(pk=session_id, user=user)
            .first()
        )
        if session is None:
            raise NotFound(f"会话不存在: {session_id}")
        if int(session.version or 1) != int(expected_version):
            raise VersionConflict("会话已被修改，请刷新后重试")
        if AgentRun.objects.filter(session=session,status__in=(RunStatus.QUEUED,RunStatus.RUNNING,RunStatus.WAITING_APPROVAL)).exists():
            raise VersionConflict("会话仍在运行，请结束后再删除")
        from django.utils import timezone
        session.shares.filter(revoked_at__isnull=True).update(revoked_at=timezone.now())
        session.state = SessionState.DELETED
        session.version = F("version") + 1
        session.save()
        session.refresh_from_db()
    return session


def list_messages(
    user,
    session_id,
    *,
    limit: int = 100,
    before_seq: int | None = None,
    through_seq: int | None = None,
) -> list[AgentMessage]:
    """读取会话消息（正序）。

    Parameters
    ----------
    user:
        当前用户；先校验会话归属再读消息，避免跨用户读取。
    session_id:
        会话主键。
    limit:
        条数上限。
    before_seq:
        仅返回序号小于该值的消息，用于向前翻页。
    through_seq:
        限制本页快照的最高序号，避免读取期间的新消息越过重放水位。

    Returns
    -------
    list[AgentMessage]
        消息列表。
    """
    _require_owned_session(user, session_id)
    query = AgentMessage.objects.filter(session_id=session_id)
    if through_seq is not None:
        query = query.filter(seq__lte=through_seq)
    if before_seq is not None:
        query = query.filter(seq__lt=before_seq)
    rows = list(query.order_by("-seq", "-id")[:max(1, min(limit, MAX_PAGE_SIZE))])
    rows.reverse()
    return rows


def append_message(
    session_id,
    *,
    role: str,
    content: str = "",
    run_id=None,
    tool_calls: object = None,
    tool_call_id: str = "",
    metadata: dict | None = None,
    idempotency_key: str | None = None,
) -> AgentMessage:
    """追加一条消息。

    `seq` 由数据库侧原子递增：并发追加时若各自读最大值再写，会撞上
    `(session, seq)` 唯一约束。这里用 `SELECT max(seq)` 在事务内加锁读取。

    Parameters
    ----------
    session_id:
        会话主键；**调用方必须已完成归属校验**（此方法不做 user 过滤，
        因为它也被流式任务等系统路径调用）。
    role:
        system / user / assistant / tool。
    content:
        已脱敏内容。
    run_id:
        所属运行；可为空。
    tool_calls:
        助手消息内联的工具调用（含参数、结果、状态）。这是历史投影恢复
        工具卡的唯一来源——不写它，刷新后工具卡就消失。结构与实时事件
        一致：`{tool_call_id, tool_name, args, result, status, risk_level, source_plugin_id}`。
    tool_call_id:
        工具结果对应的调用标识。
    metadata:
        附加信息。
    idempotency_key:
        幂等键；重复投递返回已有行。

    Returns
    -------
    AgentMessage
        新追加的消息。
    """
    from django.db import transaction
    from django.db.models import Max

    if idempotency_key:
        existing = AgentMessage.objects.filter(idempotency_key=idempotency_key).first()
        if existing is not None:
            return existing

    with transaction.atomic():
        session = AgentSession.objects.select_for_update().filter(pk=session_id).first()
        if session is None:
            raise NotFound(f"会话不存在: {session_id}")
        current = AgentMessage.objects.filter(session_id=session_id).aggregate(
            top=Max("seq"),
        )["top"]
        next_seq = int(current or 0) + 1
        return AgentMessage.objects.create(
            session_id=session_id,
            run_id=run_id or None,
            role=str(role),
            content_redacted=str(content or ""),
            tool_calls=tool_calls if tool_calls is not None else None,
            tool_call_id=str(tool_call_id or ""),
            seq=next_seq,
            metadata=dict(metadata or {}),
            idempotency_key=idempotency_key,
        )


def messages_after(user, session_id, *, last_seq: int) -> list[AgentMessage]:
    """读取序号大于 `last_seq` 的消息，用于断线重放。

    事件表已并入消息表（生命周期事实由消息行 + 运行状态推导），重放因此
    改为按消息序号增量补发：客户端带 `last_seq`（已处理水位），服务端把
    之后落库的消息补发，运行终态随之收敛。

    Parameters
    ----------
    user:
        当前用户；先校验会话归属。
    session_id:
        会话主键。
    last_seq:
        客户端已处理到的序号。

    Returns
    -------
    list[AgentMessage]
        待重放消息，按序号升序。
    """
    _require_owned_session(user, session_id)
    return list(
        AgentMessage.objects.filter(session_id=session_id, seq__gt=int(last_seq or 0))
        .order_by("seq", "id")[:1000]
    )


def latest_message_seq(session_id) -> int:
    """会话当前的最大消息序号（系统内部路径使用）。

    这也是断线重放的水位：消息序号取代了原事件序号，客户端与服务端
    用同一个数对齐「已处理到哪里」。
    """
    from django.db.models import Max

    value = AgentMessage.objects.filter(session_id=session_id).aggregate(top=Max("seq"))["top"]
    return int(value or 0)


@dataclass(frozen=True)
class ContextHistoryView:
    """压缩摘要和所有尚未折叠消息组成的上下文窗口。"""

    messages:tuple[AgentMessage,...]
    metadata:dict[str,object]


def context_history(user,session_id:int,*,limit:int=10000)->ContextHistoryView:
    """按压缩边界读取上下文，不先截取最近页而遗漏中间历史。"""
    session=get_session(user,session_id)
    metadata=dict(session.metadata or {})
    try:
        boundary=int(metadata.get("compaction_boundary_seq") or 0)
        summary_id=int(metadata.get("compaction_summary_message_id") or 0)
    except (ValueError,TypeError):
        boundary=summary_id=0
    if boundary>0 and not AgentMessage.objects.filter(pk=summary_id,session=session,metadata__compaction_summary=True).exists():
        boundary=summary_id=0
        metadata={**metadata,"compaction_boundary_seq":0,"compaction_summary_message_id":0}
    normal=Q(metadata__compaction_summary__isnull=True)|~Q(metadata__compaction_summary=True)
    query=AgentMessage.objects.filter(session=session)
    if boundary>0: query=query.filter(Q(pk=summary_id)|(Q(seq__gt=boundary)&normal))
    records=tuple(query.order_by("seq","id")[:limit+1])
    if len(records)>limit:
        raise ValueError("尚未整理的历史过长，请继续压缩上下文后重试")
    return ContextHistoryView(records,metadata)


def search_session_titles(user_id: int, needle: str, *, limit: int = 20) -> list[AgentSession]:
    """按归属查询全部可见会话，限制命中结果而不截断待搜索范围。"""
    return list(AgentSession.objects.filter(user_id=user_id,state__in=(SessionState.OPEN,SessionState.ARCHIVED),title__icontains=needle).order_by("-created_at", "-id")[:max(1, min(limit, 50))])


def search_user_messages(user_id: int, needle: str, *, limit: int = 20) -> list[AgentMessage]:
    """在数据库中检索当前用户全部可见消息，返回有界结果。"""
    matches=AgentMessage.objects.filter(session__user_id=user_id,session__state__in=(SessionState.OPEN,SessionState.ARCHIVED),content_redacted__icontains=needle)
    latest_ids=matches.order_by().values("session_id").annotate(latest_id=Max("id")).order_by("-latest_id").values("latest_id")[:max(1,min(limit,50))]
    return list(matches.filter(pk__in=Subquery(latest_ids)).select_related("session").order_by("-id"))


def search_messages(
    user,
    session_ids: Sequence[int],
    needle: str,
    *,
    limit: int = 20,
) -> list[AgentMessage]:
    """在指定会话的消息里做内容子串搜索。

    为什么限定 `session_ids` 而不是全库搜索：全表 `icontains` 会随数据量
    线性变慢，而搜索入口只展示最近几十个会话的结果。限定范围让单次请求
    有界，代价是更早的会话不参与搜索。

    Parameters
    ----------
    user:
        当前用户；用于再次校验会话归属（防止调用方漏校验）。
    session_ids:
        参与搜索的会话主键（整数）。
    needle:
        搜索词；大小写不敏感。
    limit:
        返回条数上限。

    Returns
    -------
    list[AgentMessage]
        命中的消息，按创建时间倒序。
    """
    if not session_ids:
        return []
    requested = [int(item) for item in session_ids]
    owned = set(
        _visible_sessions(user).filter(pk__in=requested).values_list("pk", flat=True)
    )
    allowed = [pk for pk in requested if pk in owned]
    if not allowed:
        return []
    return list(
        AgentMessage.objects.filter(
            session_id__in=allowed,
            content_redacted__icontains=str(needle),
        ).order_by("-created_at", "-id")[:max(1, min(limit, 200))]
    )


def latest_user_message(user, session_id) -> AgentMessage | None:
    """取会话里最后一条用户消息。

    编辑入口只对最后一条开放：编辑中间某条必须连带丢弃其后整段对话，
    破坏性远超"改个错字"，这里用查询把范围钉死在最新一条。

    Parameters
    ----------
    user:
        当前用户；先校验会话归属。
    session_id:
        会话主键。

    Returns
    -------
    AgentMessage | None
        最后一条用户消息；会话里没有用户消息时为 None。
    """
    _require_owned_session(user, session_id)
    return (
        AgentMessage.objects.filter(session_id=session_id, role="user")
        .order_by("-seq", "-id")
        .first()
    )


def truncate_from_message(user, session_id, *, message_id: int) -> dict[str, object]:
    """删除指定消息及其之后的全部消息与运行记录。

    编辑用户消息的语义是"回到那一轮重新提问"：该轮的助手回复、工具调用
    以及之后所有轮次都不再成立，必须一并删除，否则历史会出现"提问已改、
    回答还基于旧提问"的矛盾。

    Parameters
    ----------
    user:
        当前用户；先校验会话归属。
    session_id:
        会话主键。
    message_id:
        编辑目标的用户消息主键。

    Returns
    -------
    dict[str, object]
        被删除的范围统计：`deleted_messages` / `deleted_runs` /
        `truncated_from_seq`。

    Raises
    ------
    NotFound
        消息不存在或不属于该会话。
    """
    _require_owned_session(user, session_id)
    target = AgentMessage.objects.filter(
        pk=int(message_id), session_id=session_id, role="user",
    ).first()
    if target is None:
        raise NotFound("消息不存在")
    since_seq = int(target.seq or 0)
    # 该轮及之后的消息先收集 run id，再一并删 run：run 上有级联关系，
    # 直接按 id 范围猜会误删其它会话或漏掉更早建、更晚用的 run。
    message_rows = AgentMessage.objects.filter(session_id=session_id, seq__gte=since_seq)
    run_ids = set(
        message_rows.exclude(run_id=None).values_list("run_id", flat=True),
    )
    deleted_messages, _ = message_rows.delete()
    deleted_runs = 0
    if run_ids:
        deleted_runs, _ = AgentRun.objects.filter(
            session_id=session_id, id__in=run_ids,
        ).delete()
    return {
        "deleted_messages": int(deleted_messages),
        "deleted_runs": int(deleted_runs),
        "truncated_from_seq": since_seq,
    }


def create_run(session_id, *, user_message: str = "", request_id: str = "", idempotency_key: str | None = None) -> AgentRun:
    """创建一次运行。

    Parameters
    ----------
    session_id:
        会话主键；调用方须已完成归属校验。
    user_message:
        用户消息原文（用于上下文重建）。
    request_id:
        请求标识。
    idempotency_key:
        幂等键；重复提交返回已有运行。

    Returns
    -------
    AgentRun
        新运行。
    """
    from django.db import transaction
    from django.utils import timezone

    with transaction.atomic():
        session=AgentSession.objects.select_for_update().filter(pk=session_id).first()
        if session is None or session.state!=SessionState.OPEN:
            raise ValueError("会话已归档或删除，不能开始运行")
        if idempotency_key:
            existing=AgentRun.objects.filter(session=session,idempotency_key=idempotency_key).first()
            if existing is not None:
                if existing.user_message!=str(user_message or ""): raise VersionConflict("相同请求标识对应不同运行内容")
                return existing
        return AgentRun.objects.create(session=session,status=RunStatus.RUNNING,user_message=str(user_message or ""),request_id=str(request_id or ""),started_at=timezone.now(),idempotency_key=idempotency_key)


def complete_run(run_id, *, token_usage: dict | None = None) -> None:
    """把运行置为完成并写入用量。

    回答正文不在这里存：只在 `AgentMessage` 里存一份（历史投影、搜索、
    导出全部走消息表）。本表曾另存一份 `response_redacted`，没有任何
    读取方，只是每次运行把同一段正文多写一遍。

    Parameters
    ----------
    run_id:
        运行主键。
    token_usage:
        用量快照（含 `context` 子键）；传 None 时保留已写入的值，避免
        无快照的运行把之前的用量清成空字典。
    """
    from django.utils import timezone

    fields: dict[str, object] = {
        "status": RunStatus.COMPLETED,
        "completed_at": timezone.now(),
        "version": F("version") + 1,
    }
    if token_usage is not None:
        fields["token_usage"] = dict(token_usage)
    AgentRun.objects.filter(pk=run_id).update(**fields)


def fail_run(run_id, *, error: str) -> None:
    """把运行置为失败。"""
    from django.utils import timezone

    AgentRun.objects.filter(pk=run_id).update(
        status=RunStatus.FAILED,
        error_message=str(error or ""),
        completed_at=timezone.now(),
        version=F("version") + 1,
    )


def cancel_run(run_id, *, reason: str = "") -> bool:
    """把运行置为取消（幂等）。

    为什么必须幂等：中止可能由两个地方同时触发——HTTP 工具卡端点与持有
    流式任务的 consumer（收到广播后走 `CancelledError` 分支）。两处都调
    本函数时，无条件 update 会让 `version` 加两次、并写出两条
    `run.cancelled` 事件，前端会看到重复的终止事件。

    因此只在运行仍处于活跃状态时才更新，并返回是否真的推进了状态。

    Parameters
    ----------
    run_id:
        运行主键。
    reason:
        取消原因，写入 `error_message`。

    Returns
    -------
    bool
        真正推进了状态返回 True；运行已是终态返回 False。
    """
    from django.utils import timezone

    updated = AgentRun.objects.filter(
        pk=run_id,
        status__in=(RunStatus.QUEUED, RunStatus.RUNNING, RunStatus.WAITING_APPROVAL),
    ).update(
        status=RunStatus.CANCELLED,
        error_message=str(reason or ""),
        completed_at=timezone.now(),
        version=F("version") + 1,
    )
    return bool(updated)


def get_run(run_id) -> AgentRun | None:
    """按主键取运行（内部路径）。"""
    return AgentRun.objects.filter(pk=run_id).first()


def list_stale_runs(*, before, limit: int = 100) -> list[AgentRun]:
    """取出超时未完成的运行，供回收任务收敛。

    Parameters
    ----------
    before:
        创建时间早于此值视为超时。
    limit:
        单批上限。

    Returns
    -------
    list[AgentRun]
        待收敛的运行。
    """
    return list(
        AgentRun.objects.filter(
            status__in=(RunStatus.QUEUED, RunStatus.RUNNING, RunStatus.WAITING_APPROVAL),
            created_at__lt=before,
        ).order_by("id")[:max(1, limit)]
    )


def create_tool_call(
    run_id,
    *,
    tool_name: str,
    operation_id: str = "",
    args_redacted: dict | None = None,
    risk_level: str = "write",
    source_plugin_id: str = "",
    user_id=None,
    session_id=None,
    call_id: str = "",
    metadata: dict | None = None,
    status: str | None = None,
    error: str = "",
    idempotency_key: str | None = None,
) -> AgentToolCall:
    """记录一次工具调用。

    本表既是渲染/恢复工具卡的数据源之一，也是审计聚合的底座，因此写入方
    必须带齐归属（`user_id` / `session_id`）与模型侧调用标识（`call_id`）：

    - 缺归属时审计页按用户过滤会漏掉这些行；
    - 缺 `call_id` 时消息表里的内联 `tool_calls` 与本表无法互相定位。

    Parameters
    ----------
    run_id:
        所属运行；系统路径（无运行上下文）可为 None。
    tool_name:
        工具名。
    operation_id:
        operation module 的动作标识（业务标识，非主键）。
    args_redacted:
        已脱敏参数。
    risk_level:
        风险等级。
    source_plugin_id:
        来源模块；宿主内置工具传 "host"。
    user_id:
        归属用户主键。
    session_id:
        归属会话主键。
    call_id:
        模型侧调用标识。
    metadata:
        附加信息（如工具分类）。
    status:
        初始状态；默认由模型决定（planned），需要直接落终态时显式传入。
    error:
        初始错误信息（拒绝类记录用）。
    idempotency_key:
        幂等键；重复写入返回已有行。

    Returns
    -------
    AgentToolCall
        新记录或已存在的幂等行。
    """
    if idempotency_key:
        existing = AgentToolCall.objects.filter(idempotency_key=idempotency_key).first()
        if existing is not None:
            return existing
    return AgentToolCall.objects.create(
        run_id=run_id or None,
        user_id=user_id or None,
        session_id=session_id or None,
        call_id=str(call_id or "")[:100],
        tool_name=str(tool_name),
        operation_id=str(operation_id or ""),
        args_redacted=dict(args_redacted or {}),
        risk_level=str(risk_level or "write"),
        source_plugin_id=str(source_plugin_id or ""),
        status=str(status) if status else ToolCallStatus.PLANNED,
        error_message=str(error or "")[:2000],
        metadata=dict(metadata or {}),
        idempotency_key=idempotency_key,
    )


def set_tool_call_status(
    tool_call_id,
    *,
    status: str,
    result: dict | list | None = None,
    error: str = "",
    metadata: dict | None = None,
) -> None:
    """推进工具调用状态并落结果。

    状态机会话由 `apps.agent.models.ToolCallStatus` 定义；这里只做写入，
    合法性由调用方（service）判断，避免仓储层承担业务规则。

    Parameters
    ----------
    tool_call_id:
        工具调用主键。
    status:
        目标状态。
    result:
        脱敏后的结果；`None` 表示本次不更新结果字段（与"结果为空"区分）。
    error:
        错误信息。
    metadata:
        需要合并进原 metadata 的键（浅合并，不覆盖已有键之外的字段）。
    """
    fields: dict[str, object] = {"status": str(status), "version": F("version") + 1}
    if result is not None:
        fields["result_redacted"] = result if isinstance(result, list) else dict(result)
    if error:
        fields["error_message"] = str(error)[:2000]
    AgentToolCall.objects.filter(pk=tool_call_id).update(**fields)
    if metadata:
        record = AgentToolCall.objects.filter(pk=tool_call_id).only("id", "metadata").first()
        if record is not None:
            merged = {**dict(record.metadata or {}), **dict(metadata)}
            AgentToolCall.objects.filter(pk=tool_call_id).update(metadata=merged)


def create_approval(
    *,
    tool_call_id,
    approver,
    run_id=None,
    session_id=None,
    idempotency_key: str | None = None,
    metadata: dict | None = None,
) -> AgentApproval:
    """创建审批请求（**无过期时间**——审批一直等到用户决策）。

    Parameters
    ----------
    tool_call_id:
        待审批的工具调用主键。
    approver:
        审批人。
    run_id / session_id:
        关联记录，便于按会话查待审批。
    idempotency_key:
        幂等键；重复创建返回已有行。
    metadata:
        附加信息；`requires_step_up` 放在这里，供广播时提示前端需要 OTP。
    """
    if idempotency_key:
        existing = AgentApproval.objects.filter(idempotency_key=idempotency_key).first()
        if existing is not None:
            return existing
    return AgentApproval.objects.create(
        tool_call_id=tool_call_id,
        approver=approver,
        run_id=run_id or None,
        session_id=session_id or None,
        idempotency_key=idempotency_key,
        metadata=dict(metadata or {}),
    )


def get_pending_approval_for_user(user, approval_id) -> AgentApproval | None:
    """取一条属于该用户的待审批。

    必须按 `approver` 过滤：否则任何登录用户都能用别人的 approval_id
    决策他人的高危操作。
    """
    return AgentApproval.objects.filter(
        pk=approval_id, approver=user,
    ).first()


def decide_approval(
    *,
    approver,
    approval_id,
    status: str,
    otp_verified: bool = False,
    reason: str = "",
) -> AgentApproval:
    """记录审批决策。

    Parameters
    ----------
    approver:
        当前用户；必须与记录上的 approver 一致。
    approval_id:
        审批主键。
    status:
        approved / rejected / cancelled。
    otp_verified:
        是否已通过二次验证。
    reason:
        决策理由。

    Returns
    -------
    AgentApproval
        更新后的审批。

    Raises
    ------
    NotFound
        审批不存在或不属于该用户。
    VersionConflict
        审批已被决策过（已终态）。
    """
    from django.db import transaction
    from django.utils import timezone

    if status not in ApprovalStatus.TERMINAL:
        raise ValueError(f"不是终态: {status}")

    # 审批**无限等待**：没有 TTL，也就没有"过期后仍可批准"的竞态窗口。
    # 待审批的消亡只有三条路：用户决策（这里）、用户拒绝、会话删除（级联）。

    with transaction.atomic():
        approval = (
            AgentApproval.objects.select_for_update()
            .filter(pk=approval_id, approver=approver)
            .first()
        )
        if approval is None:
            raise NotFound(f"审批不存在: {approval_id}")
        if approval.status in ApprovalStatus.TERMINAL:
            raise VersionConflict("该审批已被决策")
        approval.status = str(status)
        approval.otp_verified = bool(otp_verified)
        approval.reason = str(reason or "")
        approval.decision_at = timezone.now()
        approval.version = F("version") + 1
        approval.save()
        approval.refresh_from_db()
    return approval


__all__ = [
    "NotFound",
    "SessionView",
    "VersionConflict",
    "append_message",
    "cancel_run",
    "complete_run",
    "create_approval",
    "create_run",
    "create_session",
    "create_tool_call",
    "decide_approval",
    "delete_session",
    "fail_run",
    "get_pending_approval_for_user",
    "get_run",
    "get_session",
    "latest_message_seq",
    "list_messages",
    "list_sessions",
    "list_stale_runs",
    "messages_after",
    "rename_session_if_untitled",
    "search_messages",
    "search_session_titles",
    "search_user_messages",
    "set_tool_call_status",
    "update_session",
]
