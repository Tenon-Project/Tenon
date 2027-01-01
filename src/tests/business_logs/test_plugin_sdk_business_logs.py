"""Milestone 5 测试：Plugin SDK ctx.business_logs 绑定可信 owner、防越权与字面量搜索。"""
from __future__ import annotations

from datetime import datetime, timezone
from types import SimpleNamespace
import uuid

import pytest

from src.apps.core.business_logs.contracts import LogEventV1
from src.apps.core.business_logs.routing import ensure_default_routing
from src.apps.plugin.core.sdk_adapter import PluginCapabilityGateway
from src.plugin_sdk.business_logs import BusinessLogsClient

pytestmark = pytest.mark.django_db


def test_plugin_sdk_business_logs_binds_owner_and_blocks_cross_owner(monkeypatch):
    ensure_default_routing()
    plugin = SimpleNamespace(plugin_id="training-core", context=None)
    gw = PluginCapabilityGateway(plugin, {})
    client = BusinessLogsClient(gw)

    with pytest.raises(PermissionError):
        client.query(scope_id="proj-a")
    monkeypatch.setattr(PluginCapabilityGateway, "_trusted_invocation_identity", lambda self: SimpleNamespace(
        project_ids=("proj-a",), final_user_id=2, caller_plugin_id=self._plugin.plugin_id,
    ))
    with pytest.raises(PermissionError):
        client.query(scope_id="proj-b")
    now = datetime(2026, 12, 30, 11, 0, 0, tzinfo=timezone.utc)
    ev = LogEventV1(
        event_id=str(uuid.uuid4()),
        owner="training-core",
        scope_id="proj-a",
        kind="output",
        occurred_at=now,
        accepted_at=now,
        resource_type="training_job",
        resource_id="job-1",
        execution_id="exec-1",
        stream="stdout",
        seq=0,
        source_offset=0,
        stored_offset=0,
        record_type="fragment",
        body=b"epoch=1 loss=0.42\n",
    )
    res = client.append_batch(scope_id="proj-a", events=[ev.to_envelope_dict()])
    assert res["items"][0]["status"] == "accepted"

    # 伪造其他 owner 必须被拒绝
    evil_ev = ev.to_envelope_dict()
    evil_ev["owner"] = "audit"
    with pytest.raises(PermissionError):
        client.append_batch(scope_id="proj-a", events=[evil_ev])

    # 其他插件无法读取 training-core 的日志
    other_plugin = SimpleNamespace(plugin_id="other-plugin", context=None)
    other_client = BusinessLogsClient(PluginCapabilityGateway(other_plugin, {}))
    other_page = other_client.query(scope_id="proj-a", execution_id="exec-1")
    assert other_page["items"] == []

    # 本插件查询与搜索正常命中
    page = client.query(scope_id="proj-a", execution_id="exec-1")
    assert len(page["items"]) == 1
    hits = client.search(scope_id="proj-a", execution_id="exec-1", keyword="loss=0.42")
    assert hits["matched_count"] == 1
