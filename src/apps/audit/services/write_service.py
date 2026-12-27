"""审计事件写入服务。"""
from __future__ import annotations

from src.apps.audit.repositories.audit_repository import AuditRepository
from src.apps.core.contracts.audit import AuditRecord
from src.apps.core.contracts.events import DomainEvent
from src.apps.core.modules.registry import default_module_registry


def handle_audit_write(event: DomainEvent):
    """处理 ``AuditPublisher`` 发布的 ``audit.write`` 领域事件。

    Args:
        event: 载荷预期为 ``AuditRecord`` 的领域事件。

    Returns:
        操作类审计记录创建后的 ``Audit`` 实例；载荷非法或属于非操作分类时返回 ``None``。
    """
    record = event.payload
    if not isinstance(record, AuditRecord):
        return None
    if record.category!="operation" and (
        record.category in {"access","system","file","session"}
        or record.category not in {item.id for item in default_module_registry.audit_categories()}
    ):
        return None
    return AuditRepository.create_operation(record)
