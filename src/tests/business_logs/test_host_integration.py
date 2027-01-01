"""Milestone 4 宿主业务集成测试：manifest 校验、审计跨后端详情、终端 S3 回退与集群命令 >500 行历史。"""
from __future__ import annotations

from datetime import datetime, timezone
import json
from unittest.mock import patch
import uuid

import pytest

from src.apps.audit.services.events import detail as audit_event_detail
from src.apps.core.business_logs.contracts import (
    LogDeletionSelector,
    LogEventV1,
    LogQueryFilter,
    LogScope,
)
from src.apps.core.business_logs.deletion import create_deletion_rule
from src.apps.core.business_logs.routing import ensure_default_routing
from src.apps.core.business_logs.service import BusinessLogService
from src.apps.core.modules.registry import default_module_registry
from src.apps.group.commandExecution.utils.group_command_manager import _persist_command_chunk

pytestmark = pytest.mark.django_db


def test_module_manifest_business_log_kinds_valid():
    violations = default_module_registry.validate()
    bl_violations = [v for v in violations if "BUSINESS_LOG" in v.code or "I18N_KEY_INVALID" in v.code]
    assert bl_violations == []
    kinds = {(s.owner, s.kind) for s in default_module_registry.business_log_kind_specs()}
    assert ("audit", "operation") in kinds
    assert ("command_execution", "command_output") in kinds
    assert ("container_image", "build_output") in kinds


def test_audit_detail_resolves_uuid_via_business_logs_and_respects_deletion():
    ensure_default_routing()
    scope = LogScope(owner="audit", scope_id="global", kinds=("operation",), is_system=True)
    eid = str(uuid.uuid4())
    now = datetime(2026, 12, 30, 10, 0, 0, tzinfo=timezone.utc)
    ev = LogEventV1(
        event_id=eid,
        owner="audit",
        scope_id="global",
        kind="operation",
        occurred_at=now,
        accepted_at=now,
        resource_type="node",
        resource_id="n-1",
        body=b"restarted service",
        attrs={"module_id": "node_manager", "action_id": "node.restart", "message": "restarted service"},
    )
    BusinessLogService().append_batch(scope, [ev])

    doc = audit_event_detail(f"operation-{eid}", "zh")
    assert doc is not None
    assert doc["eventId"] == f"operation-{eid}"
    assert doc["isLegacy"] is False
    assert doc["message"] == "restarted service"

    create_deletion_rule(
        scope,
        LogDeletionSelector(selector_type="event", kind="operation", event_id=eid),
        created_by="admin",
    )
    assert audit_event_detail(f"operation-{eid}", "zh") is None


def test_command_execution_persists_over_500_lines():
    ensure_default_routing()
    task_uuid = str(uuid.uuid4())
    node_uuid = str(uuid.uuid4())
    for seq in range(520):
        _persist_command_chunk(
            task_uuid=task_uuid,
            node_uuid=node_uuid,
            stream="stdout",
            line=f"line-{seq}",
            seq=seq,
            raw_timestamp=1735550000 + seq,
        )
    scope = LogScope(owner="command_execution", scope_id=task_uuid, is_system=True)
    page = BusinessLogService().query(
        scope,
        LogQueryFilter(execution_id=f"{task_uuid}:{node_uuid}", direction="newer"),
        limit=600,
    )
    assert len(page.items) == 520
    assert page.items[0].body.strip() == b"line-0"
    assert page.items[-1].body.strip() == b"line-519"


def test_terminal_recording_s3_fallback_loader():
    import io
    from src.apps.node_manager.api.terminal_record import _load_recording_from_s3

    cast_sample = json.dumps({"version": 2, "width": 80, "height": 24}).encode("utf-8")
    with patch("src.util.s3Utils.open_s3_read_stream", return_value=io.BytesIO(cast_sample)):
        data = _load_recording_from_s3("node-a", "00000000-0000-4000-8000-000000000099")
    assert data == cast_sample
