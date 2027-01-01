"""面向插件的类型化业务日志客户端（ctx.business_logs）。

插件仅传递业务参数，宿主网关负责绑定可信 ``owner=plugin_id`` 与 ``scope_id``，
禁止插件传入原生 SQL / LogsQL 或越权访问其他插件/项目的作用域。
"""
from __future__ import annotations

from typing import Any, Mapping, Sequence


class BusinessLogsClient:
    """插件上下文中的统一业务日志门面。"""

    def __init__(self, gateway: Any) -> None:
        self._gateway = gateway

    def capabilities(self) -> dict[str, Any]:
        """读取当前全局日志后端能力（不包含连接信息或凭证）。"""
        return dict(self._gateway.call("business_logs.capabilities") or {})

    def append_batch(
        self,
        *,
        scope_id: str,
        events: Sequence[Mapping[str, Any]],
        prefer_queue: bool = False,
    ) -> dict[str, Any]:
        """批量写入本插件授权范围内的业务日志事件。"""
        if not scope_id or not isinstance(scope_id, str):
            raise ValueError("scope_id is required")
        return dict(
            self._gateway.call(
                "business_logs.append_batch",
                scope_id=scope_id,
                events=list(events),
                prefer_queue=bool(prefer_queue),
            )
            or {}
        )

    def query(
        self,
        *,
        scope_id: str,
        kind: str | None = None,
        resource_type: str | None = None,
        resource_id: str | None = None,
        execution_id: str | None = None,
        stream: str | None = None,
        seq_from: int | None = None,
        seq_to: int | None = None,
        direction: str = "older",
        cursor: str | None = None,
        limit: int = 100,
    ) -> dict[str, Any]:
        """结构化分页查询本插件授权范围内的业务日志。"""
        return dict(
            self._gateway.call(
                "business_logs.query",
                scope_id=scope_id,
                kind=kind,
                resource_type=resource_type,
                resource_id=resource_id,
                execution_id=execution_id,
                stream=stream,
                seq_from=seq_from,
                seq_to=seq_to,
                direction=direction,
                cursor=cursor,
                limit=max(1, min(int(limit), 1000)),
            )
            or {}
        )

    def context(
        self,
        *,
        scope_id: str,
        execution_id: str,
        stream: str | None,
        byte_start: int,
        before: int = 20,
        after: int = 20,
    ) -> dict[str, Any]:
        """按受保护正文偏移读取上下文片段。"""
        return dict(
            self._gateway.call(
                "business_logs.context",
                scope_id=scope_id,
                execution_id=execution_id,
                stream=stream,
                byte_start=int(byte_start),
                before=int(before),
                after=int(after),
            )
            or {}
        )

    def search(
        self,
        *,
        scope_id: str,
        execution_id: str,
        keyword: str,
        stream: str | None = None,
        limit: int = 100,
    ) -> dict[str, Any]:
        """按执行范围执行跨帧字面量关键词检索（拒绝原生查询语法）。"""
        return dict(
            self._gateway.call(
                "business_logs.search",
                scope_id=scope_id,
                execution_id=execution_id,
                keyword=str(keyword),
                stream=stream,
                limit=max(1, min(int(limit), 1000)),
            )
            or {}
        )

    def execution_commit_gap(self, *, outbox_id: str) -> dict[str, Any]:
        return dict(self._gateway.call("business_logs.execution_commit_gap",outbox_id=outbox_id))

    def execution_commit_batch(self, *, batch_id: str, bodies: tuple[bytes,...]) -> list[dict[str,Any]]:
        return list(self._gateway.call("business_logs.execution_commit_batch",batch_id=batch_id,bodies=bodies))

    def execution_commit_platform(self, *, intent_id: str, body: bytes) -> dict[str, Any]:
        return dict(self._gateway.call("business_logs.execution_commit_platform", intent_id=intent_id, body=body))

    def execution_commit_frame(self, *, receipt_id: str, body: bytes) -> dict[str, Any]:
        return dict(self._gateway.call("business_logs.execution_commit_frame", receipt_id=receipt_id, body=body))

    def execution_export_fence(self, *, job_id: str) -> dict[str, Any]:
        return dict(self._gateway.call("business_logs.execution_export_fence",job_id=job_id))

    def execution_read_export_range(self, *, job_id: str, execution_id: str, start: int, end: int, stream: str) -> dict[str, Any]:
        return dict(self._gateway.call("business_logs.execution_read_export_range",job_id=job_id,execution_id=execution_id,
                                       start=start,end=end,stream=stream))

    def execution_read_history(self, *, job_id: str, execution_id: str, stream: str, limit: int, max_bytes: int) -> dict[str, Any]:
        return dict(self._gateway.call("business_logs.execution_read_history",job_id=job_id,execution_id=execution_id,
                                       stream=stream,limit=limit,max_bytes=max_bytes))

    def execution_read_frame(self, *, job_id: str, reference: str) -> dict[str, Any]:
        return dict(self._gateway.call("business_logs.execution_read_frame", job_id=job_id, reference=reference))

    def execution_pending_metric_cursors(self, *, limit: int, after_id: str = "") -> dict[str, Any]:
        return dict(self._gateway.call("business_logs.execution_pending_metric_cursors", limit=limit, after_id=after_id))

    def execution_read_confirmed_range(self, *, cursor_id: str, start: int, end: int) -> dict[str, Any]:
        return dict(self._gateway.call("business_logs.execution_read_confirmed_range", cursor_id=cursor_id, start=start, end=end))

    def execution_delete_output(self, *, outbox_id: str) -> dict[str, Any]:
        return dict(self._gateway.call("business_logs.execution_delete_output", outbox_id=outbox_id))

    def execution_search(self, *, job_id: str, action: str, **params):
        """Create, cancel, or receive a host-owned authorized incremental search."""
        return self._gateway.call("business_logs.execution_search", job_id=job_id, action=action, **params)

    def execution_view(self, *, job_id: str, action: str, **params) -> dict[str, Any]:
        """读取已授权训练任务的元数据、历史搜索或上下文。"""
        return dict(self._gateway.call("business_logs.execution_view", job_id=job_id, action=action, **params))

    def delete_scope(
        self,
        *,
        scope_id: str,
        kind: str,
        selector_type: str,
        resource_ref: str | None = None,
        event_id: str | None = None,
        cutoff_at: str | None = None,
    ) -> dict[str, Any]:
        """提交本插件授权范围内的类型化逻辑删除规则。"""
        return dict(
            self._gateway.call(
                "business_logs.delete_scope",
                scope_id=scope_id,
                kind=kind,
                selector_type=selector_type,
                resource_ref=resource_ref,
                event_id=event_id,
                cutoff_at=cutoff_at,
            )
            or {}
        )
