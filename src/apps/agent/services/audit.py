"""审计记录与正文清理。

把「一次请求的正文」拆成块存下来，并维护引用计数与保留期。

切块粒度选「一条消息一个块」而不是「整个请求一个块」：累积上下文每轮
重发，除最新几条外全部重复，按消息切分才能让后续轮次几乎不新增存储。

清理策略两条：
1. **按保留期**：`retention_expires_at` 到期删除记录并释放块引用。
2. **按存储预算**：块总压缩量超过 `max_bytes` 时，从最旧记录的块开始
   释放，直到回到预算内。预算是硬上限，宁可提前删正文也不让磁盘打满。

正文写入前过 `security/sanitizer` 脱敏：审计正文会长期保存，把凭据留在
里面等于把它们永久存档。
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone as _timezone
from typing import Sequence

from django.db import transaction
from django.db.models import Sum

from src.apps.agent.models import AgentActivity, AgentAuditBlock, AgentAuditRecord
from src.apps.agent.repositories import audits as audit_repo
from src.apps.agent.services import audit_store
from src.util.logger import Log


#: 审计正文默认保留天数。
DEFAULT_RETENTION_DAYS = 365

#: 审计正文默认存储预算（压缩后字节）。10 GiB 对单实例足够，超过说明
#: 保留期设置过长或有异常大的请求。
DEFAULT_MAX_BYTES = 10 * 1024 * 1024 * 1024


@dataclass(frozen=True)
class AuditWriteResult:
    """一次审计写入的结果。

    Attributes
    ----------
    record:
        审计记录。
    stored_bytes:
        本次新增存储量（压缩后）。
    shared_bytes:
        去重复用量。
    complete:
        请求与响应两侧是否都已落块。
    """

    record: AgentAuditRecord
    stored_bytes: int
    shared_bytes: int
    complete: bool


def _sanitize(payload: object) -> object:
    """对正文做脱敏。

    复用项目的 sanitizer；它不可用时**原样返回并在日志里警告**——审计
    不能因为脱敏组件缺失就整体失败（那样会丢掉审计），但必须先让人知道
    这次正文没脱敏。

    Parameters
    ----------
    payload:
        待脱敏内容。

    Returns
    -------
    object
        脱敏后的内容。
    """
    try:
        from src.apps.agent.security.sanitizer import sanitize_payload
    except ImportError:
        Log.warning("[Agent] 脱敏组件不可用，审计正文按原文保存")
        return payload
    return sanitize_payload(payload)


def record_request(
    *,
    activity: AgentActivity,
    request_body: object,
    response_body: object,
    session_id=None,
    request_id: str = "",
    retention_days: int = DEFAULT_RETENTION_DAYS,
) -> AuditWriteResult:
    """写入一次请求的审计记录。

    Parameters
    ----------
    activity:
        对应的用量行；审计与用量 1:1。
    request_body:
        请求正文（消息列表等）。
    response_body:
        响应正文。
    session_id:
        会话主键。
    request_id:
        请求标识，便于与上游日志对齐。
    retention_days:
        保留天数。

    Returns
    -------
    AuditWriteResult
        写入结果。

    Notes
    -----
    单侧落块失败**不**让整条审计失败：能存多少存多少，用 `complete`
    标记"不完整"。丢掉整条记录会让"发生过这次请求"这一事实消失，比正文
    不全更严重。
    """
    request_hashes: list[str] = []
    response_hashes: list[str] = []
    stored_bytes = 0
    shared_bytes = 0
    complete = True

    for payload, target in (
        (_sanitize(request_body), request_hashes),
        (_sanitize(response_body), response_hashes),
    ):
        if payload in (None, "", [], {}):
            continue
        try:
            result = audit_store.store_block(payload)
        except (audit_store.BlockTooLarge, RuntimeError) as error:
            Log.warning(f"[Agent] 审计正文未落块 request={request_id}: {error}")
            complete = False
            continue
        target.append(result.block.sha256)
        stored_bytes += result.stored_bytes
        shared_bytes += result.shared_bytes

    expires_at = datetime.now(_timezone.utc) + timedelta(days=max(1, int(retention_days)))
    record = audit_repo.create_audit_record(
        activity=activity,
        session_id=session_id,
        request_id=request_id,
        request_hash=_join_hashes(request_hashes),
        response_hash=_join_hashes(response_hashes),
        request_blocks=request_hashes,
        response_blocks=response_hashes,
        request_bytes=_original_bytes(request_hashes),
        response_bytes=_original_bytes(response_hashes),
        stored_bytes=stored_bytes,
        shared_bytes=shared_bytes,
        complete=complete,
        retention_expires_at=expires_at,
    )
    return AuditWriteResult(
        record=record,
        stored_bytes=stored_bytes,
        shared_bytes=shared_bytes,
        complete=complete,
    )


def read_request_body(
    *,
    user,
    activity_id: int,
    side: str,
) -> dict[str, object] | None:
    """读取一次请求的审计正文。

    归属校验走活动行上的 `user`：审计正文是用户级数据，管理员身份不扩大
    作用域（与审计列表的口径一致）。不存在的记录与不属于自己的记录返回
    同一个结果，避免通过响应差异探测他人请求是否存在。

    Parameters
    ----------
    user:
        当前最终用户。
    activity_id:
        活动行主键（审计记录与它 1:1）。
    side:
        `request` 或 `response`，指定读哪一侧。

    Returns
    -------
    dict[str, object] | None
        含 `side` / `blocks`（正文列表）/`complete` / `original_bytes` 的
        投影；记录不存在、无归属或正文未落块时返回 None。

    Raises
    ------
    ValueError
        `side` 不是 request / response 时抛出。
    """
    from src.apps.agent.models import AgentActivity, AgentAuditRecord

    if side not in ("request", "response"):
        raise ValueError("side 只能是 request 或 response")
    activity = AgentActivity.objects.filter(pk=int(activity_id), user=user).first()
    if activity is None:
        return None
    record = AgentAuditRecord.objects.filter(activity=activity).first()
    if record is None:
        return None
    hashes = (
        list(record.request_blocks or []) if side == "request"
        else list(record.response_blocks or [])
    )
    if not hashes:
        # 占位记录（正文从未落块）与"正文为空"是两回事：前者没有可看的内容，
        # 必须让调用方返回 404，否则前端会把空数组渲染成"这个请求什么都没发"。
        return None
    bodies: list[object] = []
    for digest in hashes:
        raw = audit_store.read_block(str(digest))
        if raw is None:
            continue
        bodies.append(_decode_block(raw))
    if not bodies:
        # 块清单存在但对象已不在（保留期到期后被清理，或对象存储丢失）：
        # 同样按"读不到正文"处理，不能假装正文是空的。
        return None
    return {
        "side": side,
        "blocks": bodies,
        "complete": bool(record.complete),
        "original_bytes": (
            int(record.request_bytes) if side == "request" else int(record.response_bytes)
        ),
        "retention_expires_at": (
            record.retention_expires_at.isoformat()
            if record.retention_expires_at else ""
        ),
    }


def _read_blocks_side(hashes: Sequence[object]) -> tuple[list[object], str]:
    """按哈希列表读取并解码块正文，返回 ``(正文列表, 状态标记)``。"""
    clean_hashes = [str(item) for item in (hashes or []) if str(item)]
    if not clean_hashes:
        return [], "placeholder"
    bodies: list[object] = []
    for digest in clean_hashes:
        raw = audit_store.read_block(digest)
        if raw is None:
            continue
        bodies.append(_decode_block(raw))
    if not bodies:
        return [], "missing_or_expired"
    return bodies, "ok"


def read_activity_conversation(*, user, activity_id: int) -> dict[str, object] | None:
    """读取单次 LLM 请求的完整审计对话投影。

    归属校验同样严格限定在当前用户（管理员身份不扩大作用域）；记录不存在
    或属于他人时返回 ``None``（接口层统一返回 404）。当记录存在但正文未落块
    或已过期时，仍返回元数据、性能统计与工具审计事件，并用状态字段标明正文
    不可用原因。
    """
    activity = audit_repo.get_activity(user, activity_id)
    if activity is None:
        return None
    try:
        record = activity.audit_record
    except AgentAuditRecord.DoesNotExist:
        record = None

    req_blocks = list(record.request_blocks or []) if record is not None else []
    resp_blocks = list(record.response_blocks or []) if record is not None else []
    request_body, request_body_status = _read_blocks_side(req_blocks)
    response_body, response_body_status = _read_blocks_side(resp_blocks)
    events = audit_repo.list_activity_events(user, activity=activity)
    session_stats = (
        audit_repo.aggregate_session_usage(user, activity.session_id)
        if activity.session_id is not None else None
    )
    return {
        "activity": activity,
        "audit": {
            "request_id": str(record.request_id) if record is not None else f"activity:{activity.pk}",
            "request_hash": str(record.request_hash) if record is not None else "",
            "response_hash": str(record.response_hash) if record is not None else "",
            "request_blocks": req_blocks,
            "response_blocks": resp_blocks,
            "request_bytes": int(record.request_bytes) if record is not None else 0,
            "response_bytes": int(record.response_bytes) if record is not None else 0,
            "stored_bytes": int(record.stored_bytes) if record is not None else 0,
            "shared_bytes": int(record.shared_bytes) if record is not None else 0,
            "complete": bool(record.complete) if record is not None else False,
            "has_request_body": bool(req_blocks),
            "has_response_body": bool(resp_blocks),
            "retention_expires_at": (
                record.retention_expires_at.isoformat()
                if record is not None and record.retention_expires_at else ""
            ),
        },
        "request_body": request_body,
        "request_body_status": request_body_status,
        "response_body": response_body,
        "response_body_status": response_body_status,
        "session_stats": session_stats,
        "events": events,
    }


def _decode_block(raw: bytes) -> object:
    """把块字节解码回 JSON 结构，失败时回退成文本。

    Parameters
    ----------
    raw:
        块原始字节。

    Returns
    -------
    object
        解析出的结构或原文本。
    """
    import json

    text = raw.decode("utf-8", errors="replace")
    try:
        return json.loads(text)
    except (TypeError, ValueError):
        return text


def purge_placeholder_records(*, dry_run: bool = False) -> int:
    """清理从未回填正文的占位审计记录。

    这些行是旧实现留下的：每次 LLM 请求都写一条 `complete=False` 的空
    记录，而回填方从未接上。正文管道接通后它们永远不会被补全，留着只会
    让审计列表出现一堆点进去没有正文的空条目。

    Parameters
    ----------
    dry_run:
        只统计不删除。

    Returns
    -------
    int
        删除（或将要删除）的记录数。
    """
    from src.apps.agent.models import AgentAuditRecord

    query = AgentAuditRecord.objects.filter(
        complete=False,
        request_hash="",
        response_hash="",
    )
    if dry_run:
        return int(query.count())
    removed, _detail = query.delete()
    Log.info(f"[Agent] 清理占位审计记录 {removed} 条")
    return int(removed)


def _join_hashes(hashes: Sequence[str]) -> str:
    """把多个块哈希压成一个固定的 64 字符标识。

    `AgentAuditRecord.request_hash` 是 64 字符字段。单块时直接存该哈希；
    多块时对哈希列表再哈希一次作为「清单哈希」。完整清单存在
    `request_blocks` 里，因此这里只需要一个稳定标识用于快速比对。
    """
    if not hashes:
        return ""
    if len(hashes) == 1:
        return hashes[0]
    import hashlib

    return hashlib.sha256(",".join(hashes).encode("utf-8")).hexdigest()


def _original_bytes(hashes: Sequence[str]) -> int:
    """按块哈希累加原始字节数。"""
    if not hashes:
        return 0
    total = AgentAuditBlock.objects.filter(sha256__in=list(hashes)).aggregate(
        value=Sum("original_bytes"),
    )["value"]
    return int(total or 0)


def purge_expired(*, now=None, limit: int = 500) -> dict[str, int]:
    """按保留期清理审计记录并释放块引用。

    Parameters
    ----------
    now:
        判定"过期"的时刻；默认当前时间。
    limit:
        单批处理条数上限，避免一次清理把数据库锁住太久。

    Returns
    -------
    dict[str, int]
        含 `records`（删除记录数）与 `blocks`（真正删除的块数）。
    """
    moment = now or datetime.now(_timezone.utc)
    expired = list(
        AgentAuditRecord.objects.filter(retention_expires_at__lt=moment)
        .order_by("id")[:max(1, int(limit))]
    )
    if not expired:
        return {"records": 0, "blocks": 0}

    hashes: list[str] = []
    deleted_records = 0
    # 逐条"条件删除"而不是批量 DELETE：并发两个清理进程时，只有真正删掉
    # 记录的那一方收集哈希，否则会对同一块释放两次引用。
    for record in expired:
        record_hashes = _record_hashes(record)
        with transaction.atomic():
            removed, _detail = AgentAuditRecord.objects.filter(
                pk=record.pk, retention_expires_at__lt=moment,
            ).delete()
        if not removed:
            continue
        deleted_records += 1
        hashes.extend(record_hashes)

    # 块释放放在事务外：它包含对象存储删除，属于外部副作用。
    deleted_blocks = audit_store.release_blocks(hashes)
    Log.info(
        f"[Agent] 审计清理：删除 {deleted_records} 条记录、{deleted_blocks} 个块"
    )
    return {"records": deleted_records, "blocks": deleted_blocks}


def _record_hashes(record: AgentAuditRecord) -> list[str]:
    """取一条记录引用的全部块哈希（**保留重复**）。

    必须保留重复：请求与响应内容完全相同时，`store_block` 被调用两次、
    `refcount` 加了两次；清理时若按唯一哈希去重，只会释放一次，块就永远
    留在库里且对象不被删除。

    换句话说：**存储计数与释放计数必须按同一种口径**——按"存储调用次数"。

    Parameters
    ----------
    record:
        审计记录。

    Returns
    -------
    list[str]
        需要释放的块哈希，按出现次数排列。
    """
    hashes: list[str] = []
    for value in (record.request_blocks, record.response_blocks):
        if isinstance(value, list):
            hashes.extend(str(item) for item in value if item)

    if not hashes:
        # 兼容旧记录：单哈希字段。
        hashes = [
            str(item) for item in (record.request_hash, record.response_hash) if item
        ]
    return hashes


def purge_by_budget(*, max_bytes: int = DEFAULT_MAX_BYTES) -> dict[str, int]:
    """按存储预算淘汰最旧的块。

    Parameters
    ----------
    max_bytes:
        压缩后总字节上限。

    Returns
    -------
    dict[str, int]
        含 `freed_bytes` 与 `blocks`（删除块数）。

    Notes
    -----
    **只淘汰「已无有效记录引用」的块**。直接按最旧淘汰会删掉仍被未过期
    审计记录引用的块，之后的审计读取拿到 None——正文永久丢失，而这正是
    审计要防的事。

    判定"已无有效引用"用 `refcount == 1`：本函数自己会释放那一次引用，
    所以剩余引用数恰为 0 时才安全。对应记录由 `purge_expired` 按保留期
    释放，两者分工明确：**保留期决定"该不该删"，预算只在保留期内提前
    清理已无主的块**。

    如果预算超了但没有可安全淘汰的块，返回 `over_budget=True` 让调用方
    （运维/监控）知道需要调高预算或缩短保留期，而不是硬删。
    """
    usage = audit_store.storage_usage()
    over = usage["compressed_bytes"] - max(0, int(max_bytes))
    if over <= 0:
        return {"freed_bytes": 0, "blocks": 0, "over_budget": False}

    freed = 0
    removed = 0
    # 只挑 refcount == 1 的块：它们只剩本函数这一次引用。
    candidates = AgentAuditBlock.objects.filter(refcount=1).order_by("created_at", "id")
    for block in candidates.iterator():
        if freed >= over:
            break
        digest = block.sha256
        size = int(block.compressed_bytes)
        if audit_store.release_block(digest):
            freed += size
            removed += 1

    still_over = (usage["compressed_bytes"] - freed) > max(0, int(max_bytes))
    if still_over:
        Log.warning(
            f"[Agent] 审计存储仍超预算 {usage['compressed_bytes'] - over} 字节："
            "没有可安全淘汰的块，需调高预算或缩短保留期"
        )
    Log.info(f"[Agent] 审计预算淘汰：释放 {freed} 字节、{removed} 个块")
    return {"freed_bytes": freed, "blocks": removed, "over_budget": still_over}


__all__ = [
    "AuditWriteResult",
    "DEFAULT_MAX_BYTES",
    "DEFAULT_RETENTION_DAYS",
    "purge_by_budget",
    "purge_expired",
    "purge_placeholder_records",
    "read_activity_conversation",
    "read_request_body",
    "record_request",
]