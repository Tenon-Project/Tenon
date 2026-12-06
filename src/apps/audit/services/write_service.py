"""审计事件写入服务。"""
from __future__ import annotations

from src.apps.audit.repositories.audit_repository import AuditRepository
from src.apps.core.contracts.audit import AuditRecord
from src.apps.core.contracts.events import DomainEvent
from src.apps.core.modules.registry import default_module_registry


def handle_audit_write(event: DomainEvent):
    """处理 core AuditPublisher 发布的 audit.write 事件。"""
    record = event.payload
    if not isinstance(record, AuditRecord):
        return None
    if record.category!="operation" and (
        record.category in {"access","system","file","session"}
        or record.category not in {item.id for item in default_module_registry.audit_categories()}
    ):
        return None
    return AuditRepository.create_operation(record)
