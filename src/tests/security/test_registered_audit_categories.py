"""模块声明的审计分类不会被操作审计订阅丢弃。"""
from datetime import datetime,timezone
from unittest.mock import patch
from uuid import uuid4

import pytest

from src.apps.audit.models import Audit
from src.apps.audit.services.write_service import handle_audit_write
from src.apps.core.contracts.audit import AuditRecord
from src.apps.core.contracts.events import DomainEvent
from src.apps.core.contracts.modules import AuditCategorySpec
from src.apps.core.modules.registry import default_module_registry


@pytest.mark.django_db
def test_registered_custom_category_reaches_generic_audit_storage():
    """注册分类写入通用表，未知分类和未解析载荷拒绝。"""
    def event(payload):
        """构造宿主审计事件。"""
        return DomainEvent(event_id=str(uuid4()),event_type="audit.write",occurred_at=datetime.now(timezone.utc),actor=None,payload=payload)
    category=AuditCategorySpec(id="sample-category",label_key="sample.category")
    with patch.object(default_module_registry,"audit_categories",return_value=(category,)):
        row=handle_audit_write(event(AuditRecord(category="sample-category",action_id="sample.change",content="已更新")))
        assert row.category=="sample-category"
        assert Audit.objects.filter(action_id="sample.change").count()==1
        assert handle_audit_write(event(AuditRecord(category="unregistered"))) is None
        assert handle_audit_write(event({"category":"sample-category"})) is None
