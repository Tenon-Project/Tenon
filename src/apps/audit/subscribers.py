"""审计事件订阅。"""
from __future__ import annotations

from src.apps.core.events.bus import default_event_bus
from src.util.logger import Log

_REGISTERED = False


def register_audit_subscribers() -> None:
    """注册核心 ``AuditPublisher`` 事件的落库订阅消费者。"""
    global _REGISTERED
    if _REGISTERED:
        return
    from src.apps.audit.services.write_service import handle_audit_write

    default_event_bus.subscribe("audit.write", handle_audit_write)
    _REGISTERED = True
