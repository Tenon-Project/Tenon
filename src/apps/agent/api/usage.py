"""审计与用量 API。

口径与原插件保持一致：**管理员身份不扩大数据作用域**。管理页看到的是
"当前管理员自己"的用量与审计，而不是所有人的。跨用户查看属于宿主审计
模块的能力（`apps/audit`），不应该在 Agent 端点里重开一个入口。
"""
from __future__ import annotations

from datetime import timedelta

from django.utils import timezone
from rest_framework.request import Request

from src.apps.agent import repositories as repo
from src.apps.agent.api.common import current_user, not_found, page_bounds
from src.util.response_serializers import api_success


def _audit_record_of(activity):
    """安全读取活动行关联的一对一审计记录（无占位记录时返回 None）。"""
    from src.apps.agent.models import AgentAuditRecord

    try:
        return activity.audit_record
    except AgentAuditRecord.DoesNotExist:
        return None


def _activity_payload(activity) -> dict[str, object]:
    """用量与 LLM 请求审计明细投影。"""
    record = _audit_record_of(activity)
    req_blocks = list(record.request_blocks or []) if record is not None else []
    resp_blocks = list(record.response_blocks or []) if record is not None else []
    return {
        "id": str(activity.pk),
        "session_id": str(activity.session_id) if activity.session_id else "",
        "session_title": str(activity.session.title) if activity.session else "",
        "run_id": str(activity.run_id) if activity.run_id else "",
        "purpose": activity.purpose,
        "provider_key": activity.provider_key,
        "model_name": activity.model_name,
        "connector_id": activity.connector_id,
        "input_tokens": activity.input_tokens,
        "output_tokens": activity.output_tokens,
        "cached_tokens": activity.cached_tokens,
        "cache_creation_tokens": activity.cache_creation_tokens,
        "reasoning_tokens": activity.reasoning_tokens,
        "duration_ms": activity.duration_ms,
        "first_token_ms": activity.first_token_ms,
        "streamed": activity.streamed,
        "status": activity.status,
        "error_class": activity.error_class,
        "client_ip": str(activity.client_ip or ""),
        "estimated_cost": str(activity.estimated_cost),
        "cost_estimated": activity.cost_estimated,
        "request_started_at": activity.request_started_at.isoformat() if activity.request_started_at else "",
        "request_finished_at": activity.request_finished_at.isoformat() if activity.request_finished_at else "",
        "created_at": activity.created_at.isoformat() if activity.created_at else "",
        "request_id": str(record.request_id) if record is not None else f"activity:{activity.pk}",
        "has_request_body": bool(req_blocks),
        "has_response_body": bool(resp_blocks),
        "has_audit": bool(req_blocks or resp_blocks),
        "audit_complete": bool(record.complete) if record is not None else False,
        "request_bytes": int(record.request_bytes) if record is not None else 0,
        "response_bytes": int(record.response_bytes) if record is not None else 0,
        "stored_bytes": int(record.stored_bytes) if record is not None else 0,
        "shared_bytes": int(record.shared_bytes) if record is not None else 0,
        "retention_expires_at": (
            record.retention_expires_at.isoformat()
            if record is not None and record.retention_expires_at else ""
        ),
    }


def activities(request: Request):
    """列出当前用户的用量与 LLM 请求审计明细。"""
    user = current_user(request)
    data = request.validated_data
    limit, offset = page_bounds(request, default_size=50)
    # 按会话过滤：审计页要列出"这次对话发了哪些请求"，再逐个查看正文。
    raw_session = data.get("session_id")
    rows, total = repo.list_activities(
        user,
        purpose=str(data.get("purpose") or ""),
        provider_key=str(data.get("provider_key") or ""),
        session_id=(
            int(raw_session)
            if raw_session not in (None, "") and str(raw_session).isdigit()
            else None
        ),
        status=str(data.get("status") or ""),
        model_name=str(data.get("model_name") or ""),
        search=str(data.get("search") or ""),
        audit_only=bool(data.get("audit_only")),
        limit=limit,
        offset=offset,
    )
    return api_success({
        "list": [_activity_payload(item) for item in rows],
        "maxPage": max(1, (total + limit - 1) // limit),
        "currentPage": int(data.get("currentPage") or 1),
        "total": total,
    })


def usage_summary(request: Request):
    """当前用户近 N 天的用量汇总。"""
    user = current_user(request)
    days = int(request.validated_data.get("days") or 7)
    since = timezone.now() - timedelta(days=max(1, min(days, 365)))
    return api_success(repo.aggregate_activity(user, since=since))


def audits(request: Request):
    """按会话列出当前用户的审计摘要。

    审计页按「一次会话做了什么」展示（会话标题 + 事件/工具/审批计数 +
    最高风险），而审计表是逐条工具调用。这里返回**会话聚合**：直接把明细行
    丢给前端会让计数恒为 0、标题为空（字段对不上）。
    """
    user = current_user(request)
    data = request.validated_data
    limit, offset = page_bounds(request, default_size=50)
    summaries, total = repo.aggregate_audit_sessions(user, limit=limit, offset=offset)
    return api_success({
        "list": summaries,
        "maxPage": max(1, (total + limit - 1) // limit),
        "currentPage": int(data.get("currentPage") or 1),
        "total": total,
    })


def session_audits(request: Request, session_id: str):
    """读取某个会话的审计摘要。

    只查当前用户自己的会话；不存在的会话与不属于自己的会话返回同一响应，
    避免通过状态码差异探测会话存在性。
    """
    user = current_user(request)
    try:
        session = repo.get_session(user, session_id)
    except repo.NotFound:
        return not_found("会话不存在")

    rows = repo.list_session_audit_logs(user, session.pk)
    return api_success({
        "list": [
            {
                "id": str(row.pk),
                # 工具调用级审计的「动作」就是工具名（原审计表的 action 列
                # 固定为 agent.tool.execute，前端展示工具名才有信息量）。
                "action": row.tool_name,
                "tool_name": row.tool_name,
                "status": row.status,
                # 明细表要展示风险等级与时间；缺了前端会显示成 "-"。
                "risk_level": row.risk_level,
                "created_at": row.created_at.isoformat() if row.created_at else "",
                "error_message": str(row.error_message or ""),
                "tool_call_id": str(row.pk),
                "run_id": str(row.run_id) if row.run_id else "",
                "metadata": dict(row.metadata or {}),
            }
            for row in rows
        ],
        "maxPage": 1,
        "currentPage": 1,
    })


def audit_body(request: Request, activity_id: str):
    """读取一次 LLM 请求的审计正文（请求侧或响应侧）。

    正文经内容寻址存对象存储，读取要解压与下载，属于重 IO——因此只在
    用户**主动点开某一条**时按需读取，列表接口不带正文。

    Parameters
    ----------
    request:
        GET 请求，查询参数 `side` 为 request（默认）或 response。
    activity_id:
        活动行主键（审计记录与它 1:1）。

    Returns
    -------
    Response
        正文投影；记录不存在、无归属或正文未落块时返回 404（三种情况
        同一个响应，避免通过状态码差异探测他人请求）。
    """
    from src.apps.agent.services import audit as audit_service

    user = current_user(request)
    side = str(request.validated_data.get("side") or "request")
    try:
        identifier = int(activity_id)
    except (TypeError, ValueError):
        return not_found("请求记录不存在")
    try:
        payload = audit_service.read_request_body(
            user=user, activity_id=identifier, side=side,
        )
    except ValueError as error:
        return not_found(str(error))
    if payload is None:
        return not_found("请求记录不存在或正文已过期")
    return api_success(payload)


def activity_detail(request: Request, activity_id: str):
    """读取单次 LLM 请求的完整审计对话详情（元数据 + 双方正文 + 工具审计事件）。"""
    from src.apps.agent.services import audit as audit_service

    user = current_user(request)
    raw_id = str(activity_id or "").strip()
    if not raw_id.isdigit():
        return not_found("请求记录不存在")
    detail = audit_service.read_activity_conversation(user=user, activity_id=int(raw_id))
    if detail is None:
        return not_found("请求记录不存在")
    return api_success({
        "activity": _activity_payload(detail["activity"]),
        "audit": detail["audit"],
        "request_body": detail["request_body"],
        "request_body_status": detail["request_body_status"],
        "response_body": detail["response_body"],
        "response_body_status": detail["response_body_status"],
        "session_stats": detail["session_stats"],
        "events": detail["events"],
    })


__all__ = ["activities", "activity_detail", "audit_body", "audits", "session_audits", "usage_summary"]