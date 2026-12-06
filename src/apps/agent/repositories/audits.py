"""用量与审计的数据访问。

存储分工（见 `models.py` 的说明）：
- `AgentActivity` 记「花了多少」，每次 LLM 请求一行；
- `AgentToolCall` 记「做了什么」，每次工具调用一行，同时是可聚合的审计投影；
- `AgentAuditRecord` 记「对模型说了什么」，与活动行 1:1，正文经内容寻址存对象存储。

读路径按用户过滤：用量与正文都是用户级数据，管理员身份不扩大数据作用域
（与原插件 `audits` handler 的口径一致）。
"""
from __future__ import annotations

from decimal import Decimal
from datetime import datetime
from typing import Sequence

from django.db.models import Count, Q, Sum

from src.apps.agent.models import (
    AgentActivity,
    AgentAuditRecord,
    AgentModelPricing,
    AgentSession,
    AgentToolCall,
    ActivityStatus,
)


def create_activity(
    *,
    user_id: int | None = None,
    user=None,
    session_id=None,
    run_id=None,
    purpose: str = "chat",
    provider_key: str = "",
    model_name: str = "",
    connector_id: str = "",
    input_tokens: int = 0,
    output_tokens: int = 0,
    cached_tokens: int = 0,
    cache_creation_tokens: int = 0,
    reasoning_tokens: int = 0,
    duration_ms: int = 0,
    first_token_ms: int = -1,
    streamed: bool = False,
    status: str = ActivityStatus.SUCCESS,
    error_class: str = "",
    client_ip: str = "",
    request_finished_at:datetime | None = None,
    request_started_at:datetime | None = None,
) -> AgentActivity:
    """写入一行请求用量。

    单价从 `AgentModelPricing` 读取后估算成本。找不到定价时成本记 0 且
    `cost_estimated=True`——绝不假装"免费"，前端可以据此隐藏金额。

    参数同时接受 `user_id` 与 `user`：
    - `user_id` 供模型层的计量出口使用（那里只有一个 id，没有用户对象）；
    - `user` 供业务代码使用，与其它仓储的调用惯例一致。
    两者都给时以 `user` 为准（它是更具体的实体）。

    Parameters
    ----------
    user_id:
        发起请求的最终用户主键；系统路径（如定时摘要）可为 None。
    user:
        用户实例；与 `user_id` 二选一。
    session_id / run_id:
        关联会话与运行。
    purpose:
        用途，决定统计维度。
    provider_key / model_name / connector_id:
        供应商、模型与协议标识。
    input_tokens / output_tokens / cached_tokens / cache_creation_tokens / reasoning_tokens:
        token 明细。
    duration_ms / first_token_ms:
        耗时；`first_token_ms` 为 -1 表示上游未提供可信首字边界。
    streamed:
        是否流式。
    status / error_class:
        结果状态与错误类别。
    client_ip:
        来源 IP。

    Returns
    -------
    AgentActivity
        新写入的活动行。
    """
    estimated = estimate_cost(model_name, input_tokens, output_tokens, cached_tokens)
    resolved_user_id = int(user.pk) if user is not None else user_id
    return AgentActivity.objects.create(
        request_finished_at=request_finished_at,
        request_started_at=request_started_at,
        user_id=resolved_user_id,
        session_id=session_id,
        run_id=run_id,
        purpose=str(purpose or "chat"),
        provider_key=str(provider_key or "")[:100],
        model_name=str(model_name or "")[:200],
        connector_id=str(connector_id or "")[:100],
        input_tokens=max(0, int(input_tokens)),
        output_tokens=max(0, int(output_tokens)),
        cached_tokens=max(0, int(cached_tokens)),
        cache_creation_tokens=max(0, int(cache_creation_tokens)),
        reasoning_tokens=max(0, int(reasoning_tokens)),
        duration_ms=max(0, int(duration_ms)),
        first_token_ms=int(first_token_ms),
        streamed=bool(streamed),
        status=str(status),
        error_class=str(error_class or "")[:64],
        estimated_cost=estimated,
        cost_estimated=True,
        client_ip=str(client_ip or "")[:45],
    )


def estimate_cost(
    model_name: str,
    input_tokens: int,
    output_tokens: int,
    cached_tokens: int = 0,
) -> Decimal:
    """按定价表估算成本。

    Parameters
    ----------
    model_name:
        模型名；定价表按它查。
    input_tokens / output_tokens / cached_tokens:
        token 明细。缓存命中部分按 `cache_read_per_million` 计价，
        **从输入里扣除**，避免同一批 token 被算两次。

    Returns
    -------
    Decimal
        估算金额；无定价时为 0。
    """
    pricing = AgentModelPricing.objects.filter(model_name=str(model_name)).first()
    if pricing is None:
        return Decimal("0")

    cached = max(0, min(int(cached_tokens), int(input_tokens)))
    billable_input = max(0, int(input_tokens) - cached)
    million = Decimal(1_000_000)
    cost = (
        Decimal(billable_input) * pricing.input_per_million
        + Decimal(cached) * pricing.cache_read_per_million
        + Decimal(max(0, int(output_tokens))) * pricing.output_per_million
    ) / million
    return cost.quantize(Decimal("0.00000001"))


def list_activities(
    user,
    *,
    purpose: str = "",
    provider_key: str = "",
    session_id=None,
    status: str = "",
    model_name: str = "",
    search: str = "",
    audit_only: bool = False,
    limit: int = 100,
    offset: int = 0,
) -> tuple[list[AgentActivity], int]:
    """列出当前用户的用量明细。

    Parameters
    ----------
    user:
        当前用户。
    purpose / provider_key / status / model_name / search / audit_only:
        过滤条件；空串/False 表示不过滤。
    session_id:
        按会话过滤；None 表示不限制。审计页要按会话看"这次对话发了哪些
        请求"，以便逐个查看请求/响应正文。
    limit / offset:
        分页参数。

    Returns
    -------
    tuple[list[AgentActivity], int]
        明细与总数。
    """
    query = AgentActivity.objects.filter(user=user).select_related("audit_record", "session")
    if purpose:
        query = query.filter(purpose=purpose)
    if provider_key:
        query = query.filter(provider_key=provider_key)
    if session_id is not None:
        query = query.filter(session_id=session_id)
    if status:
        query = query.filter(status=status)
    if model_name:
        query = query.filter(model_name__icontains=model_name)
    if audit_only:
        query = query.filter(
            Q(audit_record__request_bytes__gt=0) | Q(audit_record__response_bytes__gt=0),
        )
    keyword = str(search or "").strip()
    if keyword:
        keyword_filter = (
            Q(model_name__icontains=keyword)
            | Q(provider_key__icontains=keyword)
            | Q(purpose__icontains=keyword)
            | Q(error_class__icontains=keyword)
            | Q(client_ip__icontains=keyword)
            | Q(session__title__icontains=keyword)
            | Q(audit_record__request_id__icontains=keyword)
        )
        if keyword.isdigit():
            keyword_filter |= Q(pk=int(keyword))
        query = query.filter(keyword_filter)
    total = query.count()
    rows = list(
        query.order_by("-created_at", "-id")[max(0, offset):max(0, offset) + max(1, min(limit, 200))]
    )
    return rows, total


def get_activity(user, activity_id: int) -> AgentActivity | None:
    """按主键读取当前用户的一条活动行（预取审计记录与会话信息）。"""
    return (
        AgentActivity.objects.filter(pk=int(activity_id), user=user)
        .select_related("audit_record", "session")
        .first()
    )


def aggregate_activity(
    user,
    *,
    since=None,
    until=None,
) -> dict[str, object]:
    """按当前用户聚合一段时间的用量。

    Parameters
    ----------
    user:
        当前用户。
    since / until:
        时间范围；None 表示不限。

    Returns
    -------
    dict[str, object]
        含 `requests` / `input_tokens` / `output_tokens` / `cached_tokens` /
        `reasoning_tokens` / `duration_ms` / `stored_bytes` / `shared_bytes` /
        `cost` / `by_model` 的汇总。
    """
    query = AgentActivity.objects.filter(user=user)
    audit_query = AgentAuditRecord.objects.filter(activity__user=user)
    if since is not None:
        query = query.filter(created_at__gte=since)
        audit_query = audit_query.filter(activity__created_at__gte=since)
    if until is not None:
        query = query.filter(created_at__lte=until)
        audit_query = audit_query.filter(activity__created_at__lte=until)
    summary = query.aggregate(
        requests=Count("id"),
        input_tokens=Sum("input_tokens"),
        output_tokens=Sum("output_tokens"),
        cached_tokens=Sum("cached_tokens"),
        reasoning_tokens=Sum("reasoning_tokens"),
        duration_ms=Sum("duration_ms"),
        cost=Sum("estimated_cost"),
    )
    storage_summary = audit_query.aggregate(
        stored_bytes=Sum("stored_bytes"),
        shared_bytes=Sum("shared_bytes"),
        with_audit=Count("id", filter=Q(request_bytes__gt=0) | Q(response_bytes__gt=0)),
    )
    by_model = list(
        query.values("provider_key", "model_name")
        .annotate(
            requests=Count("id"),
            input_tokens=Sum("input_tokens"),
            output_tokens=Sum("output_tokens"),
            cached_tokens=Sum("cached_tokens"),
            cost=Sum("estimated_cost"),
        )
        .order_by("-requests")[:50]
    )
    # `Sum("estimated_cost")` 返回 Decimal，而项目的 JSON 编码器不处理
    # Decimal——直接下发会 500。这里统一成字符串，精度也正好可读。
    normalized_by_model = [
        {
            "provider_key": str(row["provider_key"] or ""),
            "model_name": str(row["model_name"] or ""),
            "requests": int(row["requests"] or 0),
            "input_tokens": int(row["input_tokens"] or 0),
            "output_tokens": int(row["output_tokens"] or 0),
            "cached_tokens": int(row["cached_tokens"] or 0),
            "cost": str(row["cost"] or Decimal("0")),
        }
        for row in by_model
    ]
    return {
        "requests": int(summary["requests"] or 0),
        "input_tokens": int(summary["input_tokens"] or 0),
        "output_tokens": int(summary["output_tokens"] or 0),
        "cached_tokens": int(summary["cached_tokens"] or 0),
        "reasoning_tokens": int(summary["reasoning_tokens"] or 0),
        "duration_ms": int(summary["duration_ms"] or 0),
        "stored_bytes": int(storage_summary["stored_bytes"] or 0),
        "shared_bytes": int(storage_summary["shared_bytes"] or 0),
        "with_audit": int(storage_summary["with_audit"] or 0),
        "cost": str(summary["cost"] or Decimal("0")),
        "by_model": normalized_by_model,
    }


def aggregate_session_usage(user, session_id) -> dict[str, object] | None:
    """按当前用户与会话汇总该会话内全部 LLM 请求的累积用量与存储统计。"""
    if session_id is None:
        return None
    query = AgentActivity.objects.filter(user=user, session_id=session_id)
    summary = query.aggregate(
        request_count=Count("id"),
        input_tokens=Sum("input_tokens"),
        output_tokens=Sum("output_tokens"),
        cached_tokens=Sum("cached_tokens"),
        reasoning_tokens=Sum("reasoning_tokens"),
        duration_ms=Sum("duration_ms"),
        cost=Sum("estimated_cost"),
    )
    storage = AgentAuditRecord.objects.filter(
        activity__user=user, activity__session_id=session_id,
    ).aggregate(
        stored_bytes=Sum("stored_bytes"),
        shared_bytes=Sum("shared_bytes"),
        request_bytes=Sum("request_bytes"),
        response_bytes=Sum("response_bytes"),
    )
    return {
        "request_count": int(summary["request_count"] or 0),
        "input_tokens": int(summary["input_tokens"] or 0),
        "output_tokens": int(summary["output_tokens"] or 0),
        "cached_tokens": int(summary["cached_tokens"] or 0),
        "reasoning_tokens": int(summary["reasoning_tokens"] or 0),
        "duration_ms": int(summary["duration_ms"] or 0),
        "cost": str(summary["cost"] or Decimal("0")),
        "stored_bytes": int(storage["stored_bytes"] or 0),
        "shared_bytes": int(storage["shared_bytes"] or 0),
        "request_bytes": int(storage["request_bytes"] or 0),
        "response_bytes": int(storage["response_bytes"] or 0),
    }


def list_activity_events(user, *, activity: AgentActivity) -> list[dict[str, object]]:
    """读取与本次模型请求关联的工具调用与审批审计事件（严格限定在当前用户）。"""
    from src.apps.agent.models import AgentApproval

    if activity.run_id:
        calls = list(
            AgentToolCall.objects.filter(user=user, run_id=activity.run_id)
            .order_by("created_at", "id")[:100]
        )
    elif activity.session_id:
        recent = list(
            AgentToolCall.objects.filter(user=user, session_id=activity.session_id)
            .order_by("-created_at", "-id")[:50]
        )
        calls = list(reversed(recent))
    else:
        calls = []
    if not calls:
        return []

    approvals_by_call: dict[int, AgentApproval] = {}
    for approval in AgentApproval.objects.filter(
        approver=user,
        tool_call_id__in=[call.pk for call in calls],
    ).order_by("-id"):
        if approval.tool_call_id not in approvals_by_call:
            approvals_by_call[approval.tool_call_id] = approval

    events: list[dict[str, object]] = []
    for call in calls:
        approval = approvals_by_call.get(call.pk)
        events.append({
            "id": str(call.pk),
            "call_id": str(call.call_id or ""),
            "tool_name": str(call.tool_name or ""),
            "operation_id": str(call.operation_id or ""),
            "risk_level": str(call.risk_level or ""),
            "status": str(call.status or ""),
            "source_plugin_id": str(call.source_plugin_id or ""),
            "error_message": str(call.error_message or ""),
            "args_redacted": call.args_redacted if isinstance(call.args_redacted, dict) else {},
            "approval": (
                {
                    "id": str(approval.pk),
                    "status": str(approval.status or ""),
                    "otp_verified": bool(approval.otp_verified),
                    "reason": str(approval.reason or ""),
                    "decision_at": approval.decision_at.isoformat() if approval.decision_at else "",
                }
                if approval is not None else None
            ),
            "created_at": call.created_at.isoformat() if call.created_at else "",
        })
    return events


def create_audit_record(
    *,
    activity: AgentActivity,
    session_id=None,
    request_id: str = "",
    request_hash: str = "",
    response_hash: str = "",
    request_blocks: Sequence[str] = (),
    response_blocks: Sequence[str] = (),
    request_bytes: int = 0,
    response_bytes: int = 0,
    stored_bytes: int = 0,
    shared_bytes: int = 0,
    complete: bool = False,
    retention_expires_at=None,
) -> AgentAuditRecord:
    """写入或升级一条审计记录（与活动行 1:1）。

    Parameters
    ----------
    activity:
        对应的活动行；`OneToOneField` 保证不会重复挂两条。
    session_id:
        会话主键。
    request_id:
        请求标识，便于与上游日志对齐。
    request_hash / response_hash:
        正文块哈希；单块时是该块哈希，多块时是清单哈希。空串表示该侧无内容。
    request_blocks / response_blocks:
        块哈希清单；清理时按它逐个释放引用。缺了它多块场景会泄漏对象。
    request_bytes / response_bytes:
        原始字节数。
    stored_bytes / shared_bytes:
        本次新增存储量与去重复用量。
    complete:
        正文两侧是否都已落块。
    retention_expires_at:
        保留到期时间；到期由清理任务删块并递减引用计数。

    Returns
    -------
    AgentAuditRecord
        记录（新建或已升级的占位）。
    """
    # 与活动行 1:1：`usage._attach_audit` 在记账时先落一条占位
    # （`complete=False`、无块），正文随后补写。因此这里必须 **upsert**
    # 而不是 create——直接 INSERT 会撞 `activity_id` 唯一约束，导致
    # "对象存储短暂故障后正文永久无法补写"（真机上实测到该失败）。
    record = AgentAuditRecord.objects.filter(activity=activity).first()
    if record is None:
        return AgentAuditRecord.objects.create(
            activity=activity,
            session_id=session_id,
            request_id=str(request_id or "")[:64],
            request_hash=str(request_hash or "")[:64],
            response_hash=str(response_hash or "")[:64],
            request_blocks=[str(item) for item in request_blocks],
            response_blocks=[str(item) for item in response_blocks],
            request_bytes=max(0, int(request_bytes)),
            response_bytes=max(0, int(response_bytes)),
            stored_bytes=max(0, int(stored_bytes)),
            shared_bytes=max(0, int(shared_bytes)),
            complete=bool(complete),
            retention_expires_at=retention_expires_at,
        )
    record.session_id = session_id or record.session_id
    record.request_id = str(request_id or "")[:64] or record.request_id
    record.request_hash = str(request_hash or "")[:64]
    record.response_hash = str(response_hash or "")[:64]
    record.request_blocks = [str(item) for item in request_blocks]
    record.response_blocks = [str(item) for item in response_blocks]
    record.request_bytes = max(0, int(request_bytes))
    record.response_bytes = max(0, int(response_bytes))
    record.stored_bytes = max(0, int(stored_bytes))
    record.shared_bytes = max(0, int(shared_bytes))
    record.complete = bool(complete)
    record.retention_expires_at = retention_expires_at or record.retention_expires_at
    record.save(update_fields=[
        "session", "request_id", "request_hash", "response_hash",
        "request_blocks", "response_blocks", "request_bytes", "response_bytes",
        "stored_bytes", "shared_bytes", "complete", "retention_expires_at",
    ])
    return record


def list_audit_logs(
    user,
    *,
    tool_name: str = "",
    risk_level: str = "",
    limit: int = 50,
    offset: int = 0,
) -> tuple[list[AgentToolCall], int]:
    """列出当前用户的工具调用级审计。

    Parameters
    ----------
    user:
        当前用户；管理员身份**不**扩大数据作用域。
    tool_name / risk_level:
        过滤条件。
    limit / offset:
        分页参数。

    Returns
    -------
    tuple[list[AgentToolCall], int]
        审计行与总数。
    """
    query = AgentToolCall.objects.filter(user=user)
    if tool_name:
        query = query.filter(tool_name=str(tool_name))
    if risk_level:
        query = query.filter(risk_level=str(risk_level))
    total = query.count()
    rows = list(
        query.order_by("-created_at", "-id")[max(0, offset):max(0, offset) + max(1, min(limit, 200))]
    )
    return rows, total


def list_session_audit_logs(user, session_id, *, limit: int = 200) -> list[AgentToolCall]:
    """列出某个会话的审计行。

    直接在查询里按 `session_id` 过滤，不先取一页再在内存里筛：那样要么
    漏行（分页外的记录看不到），要么把整表读进内存。

    Parameters
    ----------
    user:
        当前用户；同时按 `user` 过滤，避免越权。
    session_id:
        会话主键。
    limit:
        条数上限。

    Returns
    -------
    list[AgentToolCall]
        按创建时间倒序。
    """
    return list(
        AgentToolCall.objects.filter(user=user, session_id=session_id)
        .order_by("-created_at", "-id")[:max(1, min(limit, 500))]
    )


#: 风险等级的排序权重：用于在会话摘要里取"最高风险"。
_RISK_WEIGHTS = {"critical": 5, "danger": 4, "high": 3, "warning": 2, "medium": 2, "low": 1}


def aggregate_audit_sessions(
    user,
    *,
    limit: int = 50,
    offset: int = 0,
) -> tuple[list[dict[str, object]], int]:
    """按会话聚合工具调用，供审计页的会话列表使用。

    审计页按"一次会话做了什么"来展示，而审计表是逐条工具调用。聚合在
    数据库侧完成（`values("session_id").annotate(...)`），不把明细读进
    内存再统计——会话多、调用多时那样会拖垮页面。

    计数语义（此前有过混淆，这里明确）：
    - `event_count` 是**工具调用总次数**（含被拒绝的尝试）；
    - `tool_call_count` 是其中真正执行过的次数（status 非 planned/denied）；
    - `approval_count` 是走过审批的次数（`Approval` 表按会话数）。
      原先按 action 含 "approve" 过滤恒为 0——审批不是工具调用的 status，
      而是一张独立的表。

    Parameters
    ----------
    user:
        当前用户；管理员身份**不**扩大数据作用域。
    limit / offset:
        分页参数（按会话计）。

    Returns
    -------
    tuple[list[dict[str, object]], int]
        会话摘要列表与会话总数。每项含 `session_id` / `session_title` /
        `event_count` / `tool_call_count` / `approval_count` /
        `highest_risk_level` / `latest_action` / `latest_status` /
        `last_event_at`。
    """
    from django.db.models import Count, Max, Q

    from src.apps.agent.models import AgentApproval, ToolCallStatus

    base = AgentToolCall.objects.filter(user=user).exclude(session_id=None)
    total = base.values("session_id").distinct().count()
    executed_statuses = [
        ToolCallStatus.COMPLETED, ToolCallStatus.FAILED,
        ToolCallStatus.TIMEOUT, ToolCallStatus.CANCELLED,
    ]
    grouped = list(
        base.values("session_id")
        .annotate(
            event_count=Count("id"),
            tool_call_count=Count(
                "id",
                filter=Q(status__in=executed_statuses),
            ),
            last_event_at=Max("created_at"),
        )
        .order_by("-last_event_at")[max(0, offset):max(0, offset) + max(1, min(limit, 200))]
    )
    if not grouped:
        return [], 0

    session_ids = [item["session_id"] for item in grouped]
    # 标题与最新一条明细单独取：annotate 无法同时取"最新行的某个字段"。
    titles = {
        row.pk: row.title
        for row in AgentSession.objects.filter(pk__in=session_ids).only("pk", "title")
    }
    # 审批计数按会话一次性聚合：走审批的调用才有 AgentApproval 行。
    approval_counts = {
        row["session_id"]: int(row["total"] or 0)
        for row in AgentApproval.objects.filter(
            session_id__in=session_ids, approver=user,
        )
        .values("session_id")
        .annotate(total=Count("id"))
    }
    latest: dict[object, AgentToolCall] = {}
    highest_risk: dict[object, str] = {}
    for row in AgentToolCall.objects.filter(
        user=user, session_id__in=session_ids,
    ).order_by("-created_at", "-id"):
        if row.session_id not in latest:
            latest[row.session_id] = row
        current = highest_risk.get(row.session_id)
        if current is None or _RISK_WEIGHTS.get(
            str(row.risk_level or "").lower(), 0,
        ) > _RISK_WEIGHTS.get(current, 0):
            highest_risk[row.session_id] = str(row.risk_level or "")

    summaries = []
    for item in grouped:
        session_id = item["session_id"]
        latest_row = latest.get(session_id)
        summaries.append({
            "id": str(session_id),
            "session_id": str(session_id),
            "session_title": str(titles.get(session_id) or ""),
            "event_count": int(item["event_count"] or 0),
            "tool_call_count": int(item["tool_call_count"] or 0),
            "approval_count": int(approval_counts.get(session_id, 0)),
            "highest_risk_level": highest_risk.get(session_id, ""),
            "latest_action": str(latest_row.tool_name) if latest_row else "",
            "latest_status": str(latest_row.status) if latest_row else "",
            "last_event_at": (
                latest_row.created_at.isoformat() if latest_row and latest_row.created_at else ""
            ),
        })
    return summaries, total


__all__ = [
    "aggregate_activity",
    "aggregate_audit_sessions",
    "aggregate_session_usage",
    "create_activity",
    "create_audit_record",
    "estimate_cost",
    "get_activity",
    "list_activities",
    "list_activity_events",
    "list_audit_logs",
    "list_session_audit_logs",
]
