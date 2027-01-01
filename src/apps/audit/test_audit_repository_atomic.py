"""审计主记录与结构化扩展必须在同一数据库事务持久化。"""
from unittest.mock import patch

import pytest
from django.db import connection
from django.test.utils import CaptureQueriesContext

from src.apps.audit.models import Audit, AuditExtension
from src.apps.audit.repositories.audit_repository import AuditRepository
from src.apps.core.business_logs.models import LogDelivery, LogPendingPayload
from src.apps.core.contracts.audit import AuditRecord


@pytest.mark.django_db(transaction=True)
def test_operation_with_extension_is_one_transaction():
    """主记录与结构化扩展在同一条 BEGIN/COMMIT 事务内提交。"""
    record = AuditRecord(
        action_id="plugin.system_service.invoke",
        action="service read",
        content="scoped read",
        payload={"operation": "users.get_summaries"},
        target_type="system_service",
        target_id="users.get_summaries",
    )
    assert connection.get_autocommit()
    with CaptureQueriesContext(connection) as captured:
        audit = AuditRepository.create_operation(record)
    statements = [item["sql"].strip().upper() for item in captured]
    inserts = [item for item in statements if item.startswith("INSERT")]
    assert len(inserts) == 4
    for model in (Audit, AuditExtension, LogDelivery, LogPendingPayload):
        assert any(connection.ops.quote_name(model._meta.db_table).upper() in sql for sql in inserts)
    assert sum(item.startswith("BEGIN") for item in statements) == 1
    assert sum(item == "COMMIT" for item in statements) == 1
    assert Audit.objects.filter(pk=audit.pk, action_id=record.action_id).exists()
    assert AuditExtension.objects.get(audit=audit).payload == record.payload


@pytest.mark.django_db(transaction=True)
def test_extension_failure_cannot_commit_partial_operation():
    """扩展写入失败时整个操作回滚，不留下部分提交的主记录。"""
    count = Audit.objects.count()
    record = AuditRecord(action_id="plugin.system_service.invoke", action="read", payload={"operation": "users.get_summaries"})
    with patch.object(AuditExtension.objects, "create", side_effect=RuntimeError("extension fault")):
        with pytest.raises(RuntimeError, match="extension fault"):
            AuditRepository.create_operation(record)
    assert Audit.objects.count() == count
