"""注册式审计动作发布辅助函数。"""
from __future__ import annotations

from django.http import HttpRequest
from rest_framework.request import Request as DRFRequest


def write_registered_audit(
    *,
    action_id: str,
    actor,
    content: str = "",
    request: HttpRequest | DRFRequest | None = None,
    payload: dict | None = None,
    publish: bool = True,
    **snapshots,
):
    """写入已注册审计动作。

    该函数只承载业务代码的轻量调用语义；真正的 action_id 校验、快照构建、
    事务提交后发布和落库仍由 AuditPublisher 负责。
    新写入应优先传 payload/content_key/content_params，content 只作为历史兼容快照。
    """
    from src.apps.core.audit.publisher import default_audit_publisher

    return default_audit_publisher.write(
        action_id=action_id,
        actor=actor,
        content=content,
        request=request,
        payload=payload or {},
        publish=publish,
        **snapshots,
    )
